#!/usr/bin/env python3
"""Resolve and launch executables inside Windows Store (MSIX) packages across app updates.

Windows Store packages are installed under versioned directories inside WindowsApps
that are deleted whenever the Store updates the package. Pinning a full versioned
path in MCP server configs, CLI wrappers, or editor settings breaks on every update.

This zero-dependency helper queries the official Win32 kernel32 package APIs
(`GetPackagesByPackageFamily` and `GetPackagePathByFullName`) for packages registered
to the current user, selects the newest matching version, validates target path
confinement, and launches the target with inherited stdio pipes.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

MORE_SPACE = 122  # ERROR_INSUFFICIENT_BUFFER
_FAMILY_RE = re.compile(r"^[A-Za-z0-9._-]+_[a-z0-9]{13}$")
_VERSION_RE = re.compile(r"^\d+(?:\.\d+){1,3}$")


def validate_package_family(family: str) -> str:
    """Validate a Windows MSIX Package Family Name (e.g. Publisher.App_13charid)."""
    cleaned = family.strip()
    if not _FAMILY_RE.match(cleaned):
        raise ValueError(
            f"Invalid MSIX package family name {family!r} "
            "(expected '<Name>_<13-char-publisher-id>')"
        )
    return cleaned


def parse_package_version(full_name: str) -> tuple[int, ...]:
    """Extract a sortable numeric version tuple from a Package Full Name.

    Package Full Names follow `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`.
    """
    parts = full_name.split("_")
    if len(parts) < 2 or not _VERSION_RE.match(parts[1]):
        return (0, 0, 0, 0)
    nums = tuple(int(p) for p in parts[1].split("."))
    return nums + (0,) * max(0, 4 - len(nums))


def resolve_relative_target(package_root: pathlib.Path, rel_target: str) -> pathlib.Path:
    """Resolve a relative executable path strictly inside `package_root`."""
    cleaned = rel_target.strip()
    if not cleaned:
        raise ValueError("Target executable path must not be empty")
    if "\0" in cleaned:
        raise ValueError("Target executable path contains a NUL byte")
    # Reject absolute or drive-qualified paths on any platform.
    if (
        cleaned.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", cleaned)
        or pathlib.PurePosixPath(cleaned).is_absolute()
        or pathlib.PureWindowsPath(cleaned).is_absolute()
    ):
        raise ValueError(f"Target path must be relative to the package root: {rel_target!r}")

    parts = [p for p in re.split(r"[\\/]+", cleaned) if p]
    if any(part in (".", "..") for part in parts):
        raise ValueError(f"Target path must not contain '.' or '..' segments: {rel_target!r}")

    root_resolved = package_root.resolve()
    candidate = root_resolved.joinpath(*parts)
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root_resolved)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Target path escapes package root: {rel_target!r}") from exc
    return resolved


def query_registered_package_roots(family: str) -> list[tuple[str, pathlib.Path]]:
    """Query Win32 kernel32 for all installed package roots matching `family`."""
    family = validate_package_family(family)
    if sys.platform != "win32":
        raise RuntimeError("Win32 MSIX package lookup requires Windows (win32)")

    from ctypes import WinDLL, WinError, byref, c_uint32, c_wchar_p, create_unicode_buffer

    api = WinDLL("kernel32", use_last_error=True)
    count = c_uint32(0)
    buf_len = c_uint32(0)
    status = api.GetPackagesByPackageFamily(family, byref(count), None, byref(buf_len), None)
    if status == 0 or count.value == 0:
        return []
    if status != MORE_SPACE:
        raise WinError(status)

    names = (c_wchar_p * count.value)()
    buffer = create_unicode_buffer(buf_len.value)
    status = api.GetPackagesByPackageFamily(family, byref(count), names, byref(buf_len), buffer)
    if status != 0:
        raise WinError(status)

    found: list[tuple[str, pathlib.Path]] = []
    for full_name in names[: count.value]:
        if not full_name:
            continue
        path_len = c_uint32(0)
        p_status = api.GetPackagePathByFullName(full_name, byref(path_len), None)
        if p_status != MORE_SPACE or path_len.value == 0:
            continue
        path_buf = create_unicode_buffer(path_len.value)
        if api.GetPackagePathByFullName(full_name, byref(path_len), path_buf) == 0:
            found.append((full_name, pathlib.Path(path_buf.value)))
    return found


def resolve_package_target(
    family: str,
    rel_target: str,
    *,
    query_fn: Callable[[str], list[tuple[str, pathlib.Path]]] = query_registered_package_roots,
) -> tuple[pathlib.Path, pathlib.Path]:
    """Return `(package_root, target_path)` for the newest registered package containing `rel_target`."""
    family = validate_package_family(family)
    packages = query_fn(family)
    if not packages:
        raise FileNotFoundError(f"No registered MSIX package found for family {family!r}")

    ordered = sorted(packages, key=lambda item: parse_package_version(item[0]), reverse=True)
    for _full_name, root in ordered:
        target = resolve_relative_target(root, rel_target)
        if target.is_file():
            return root.resolve(), target

    raise FileNotFoundError(
        f"None of the {len(ordered)} registered package(s) for {family!r} contain {rel_target!r}"
    )


def build_launch_env(
    base_env: Mapping[str, str],
    *,
    package_root: pathlib.Path,
    target_path: pathlib.Path,
    env_overrides: Sequence[str] = (),
    append_path_vars: Sequence[str] = (),
) -> dict[str, str]:
    """Build subprocess environment with safe `{package_root}` / `{target_dir}` expansion."""
    env = dict(base_env)
    tokens = {
        "{package_root}": str(package_root),
        "{target_dir}": str(target_path.parent),
        "{target_path}": str(target_path),
    }

    def expand(value: str) -> str:
        out = value
        for placeholder, replacement in tokens.items():
            out = out.replace(placeholder, replacement)
        return out

    for entry in env_overrides:
        if "=" not in entry:
            raise ValueError(f"Invalid --env entry (expected KEY=VALUE): {entry!r}")
        key, val = entry.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Empty environment variable name in {entry!r}")
        env[key] = expand(val)

    for entry in append_path_vars:
        if "=" not in entry:
            raise ValueError(f"Invalid --append-path-var entry (expected KEY=VALUE): {entry!r}")
        key, val = entry.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Empty environment variable name in {entry!r}")
        expanded = expand(val)
        existing = env.get(key, "")
        env[key] = os.pathsep.join(filter(None, [existing, expanded]))

    return env


def launch(
    family: str,
    rel_target: str,
    target_args: Sequence[str] = (),
    *,
    env_overrides: Sequence[str] = (),
    append_path_vars: Sequence[str] = (),
    query_fn: Callable[[str], list[tuple[str, pathlib.Path]]] = query_registered_package_roots,
    runner: Callable[..., Any] = subprocess.call,
) -> int:
    """Resolve the newest MSIX target and execute it with inherited stdio pipes."""
    root, target = resolve_package_target(family, rel_target, query_fn=query_fn)
    env = build_launch_env(
        os.environ,
        package_root=root,
        target_path=target,
        env_overrides=env_overrides,
        append_path_vars=append_path_vars,
    )
    return int(runner([str(target), *target_args], env=env))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Resolve and launch executables inside Windows Store (MSIX) packages across updates."
    )
    ap.add_argument(
        "--family",
        required=True,
        help="MSIX Package Family Name (e.g. Publisher.App_abcdefghijklm)",
    )
    ap.add_argument(
        "--target",
        required=True,
        help="Relative path to executable inside the MSIX package root",
    )
    ap.add_argument(
        "--resolve-only",
        action="store_true",
        help="Print the resolved executable path to stdout and exit without launching",
    )
    ap.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Set env var for child process (supports {package_root}, {target_dir}, {target_path})",
    )
    ap.add_argument(
        "--append-path-var",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Append a path entry (os.pathsep-joined) to an env var (supports placeholders)",
    )
    ap.add_argument(
        "target_args",
        nargs=argparse.REMAINDER,
        help="Arguments passed through to the target executable (prefix with --)",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    extra = list(args.target_args)
    if extra and extra[0] == "--":
        extra = extra[1:]

    try:
        if args.resolve_only:
            _root, target = resolve_package_target(args.family, args.target)
            sys.stdout.write(f"{target}\n")
            return 0
        return launch(
            args.family,
            args.target,
            extra,
            env_overrides=args.env,
            append_path_vars=args.append_path_var,
        )
    except (ValueError, FileNotFoundError, RuntimeError, OSError) as exc:
        sys.stderr.write(f"[msix-package-launcher] {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
