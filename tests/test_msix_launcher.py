"""Unit tests for msix-package-launcher."""
from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

import msix_launcher as ml


class MsixLauncherTests(unittest.TestCase):
    def test_validate_package_family(self) -> None:
        self.assertEqual(
            ml.validate_package_family("Example.Tool_1234567890abc"),
            "Example.Tool_1234567890abc",
        )
        for bad in ("", "no-publisher", "Example_short", "Bad Space_1234567890abc", "../evil_1234567890abc"):
            with self.assertRaises(ValueError):
                ml.validate_package_family(bad)

    def test_parse_package_version_orders_numerically(self) -> None:
        v_old = ml.parse_package_version("Example.Tool_1.2.9.0_x64__1234567890abc")
        v_new = ml.parse_package_version("Example.Tool_1.10.0.0_x64__1234567890abc")
        self.assertGreater(v_new, v_old)
        self.assertEqual(ml.parse_package_version("malformed"), (0, 0, 0, 0))

    def test_resolve_picks_highest_version_containing_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            v1 = base / "pkg_1.2.0.0"
            v2 = base / "pkg_1.10.0.0"
            v3_incomplete = base / "pkg_1.11.0.0"
            for root in (v1, v2):
                exe = root / "app" / "bin" / "tool.exe"
                exe.parent.mkdir(parents=True, exist_ok=True)
                exe.write_text("stub", encoding="utf-8")
            v3_incomplete.mkdir(parents=True, exist_ok=True)

            fake_packages = [
                ("Example.Tool_1.2.0.0_x64__1234567890abc", v1),
                ("Example.Tool_1.11.0.0_x64__1234567890abc", v3_incomplete),
                ("Example.Tool_1.10.0.0_x64__1234567890abc", v2),
            ]
            root, target = ml.resolve_package_target(
                "Example.Tool_1234567890abc",
                "app/bin/tool.exe",
                query_fn=lambda _f: fake_packages,
            )
            self.assertEqual(root, v2.resolve())
            self.assertEqual(target, (v2 / "app" / "bin" / "tool.exe").resolve())

    def test_resolve_rejects_traversal_and_absolute_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "pkg"
            root.mkdir()
            for bad in ("../escape.exe", "app/../../escape.exe", "/etc/passwd", "C:\\Windows\\cmd.exe", "a\0b"):
                with self.assertRaises(ValueError, msg=bad):
                    ml.resolve_relative_target(root, bad)

    def test_resolve_rejects_symlink_escaping_package_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            outside = base / "outside.exe"
            outside.write_text("nope", encoding="utf-8")
            pkg = base / "pkg"
            pkg.mkdir()
            link = pkg / "link.exe"
            try:
                os.symlink(outside, link)
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this host")
            with self.assertRaises(ValueError):
                ml.resolve_relative_target(pkg, "link.exe")

    def test_build_launch_env_expands_placeholders_and_appends_paths(self) -> None:
        root = pathlib.Path("/opt/pkg")
        target = root / "app" / "bin" / "tool.exe"
        env = ml.build_launch_env(
            {"EXISTING": "1", "TRUSTED": "/already"},
            package_root=root,
            target_path=target,
            env_overrides=["CLI_PATH={package_root}/cli.exe", "BIN_DIR={target_dir}"],
            append_path_vars=["TRUSTED={target_dir}/modules", "NEW_PATH={package_root}/lib"],
        )
        self.assertEqual(env["EXISTING"], "1")
        self.assertEqual(env["CLI_PATH"], f"{root}/cli.exe")
        self.assertEqual(env["BIN_DIR"], str(target.parent))
        self.assertEqual(env["TRUSTED"], f"/already{os.pathsep}{target.parent}/modules")
        self.assertEqual(env["NEW_PATH"], f"{root}/lib")

    def test_launch_passes_args_and_returns_child_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td) / "pkg"
            exe = root / "bin" / "helper.exe"
            exe.parent.mkdir(parents=True)
            exe.write_text("stub", encoding="utf-8")

            seen: dict[str, object] = {}

            def fake_runner(cmd: list[str], env: dict[str, str]) -> int:
                seen["cmd"] = cmd
                seen["env"] = env
                return 42

            rc = ml.launch(
                "Example.Tool_1234567890abc",
                "bin/helper.exe",
                ["--flag", "value"],
                env_overrides=["PKG_ROOT={package_root}"],
                query_fn=lambda _f: [("Example.Tool_2.0.0.0_x64__1234567890abc", root)],
                runner=fake_runner,
            )
            self.assertEqual(rc, 42)
            self.assertEqual(seen["cmd"], [str(exe.resolve()), "--flag", "value"])
            self.assertEqual(seen["env"]["PKG_ROOT"], str(root.resolve()))  # type: ignore[index]

    @unittest.skipUnless(sys.platform == "win32", "Requires Windows kernel32 MSIX APIs")
    def test_win32_kernel32_lookup_returns_empty_for_unknown_family(self) -> None:
        roots = ml.query_registered_package_roots("NonExistent.ExamplePkg_aaaaaaaaaaaaa")
        self.assertEqual(roots, [])


if __name__ == "__main__":
    unittest.main()
