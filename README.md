# msix-package-launcher

Zero-dependency Python launcher that resolves Windows Store (MSIX) executables dynamically via official Win32 `kernel32.dll` APIs (`GetPackagesByPackageFamily` + `GetPackagePathByFullName`) so MCP server configs, CLI wrappers, and editor helpers never break when the Microsoft Store updates an app and deletes the old `WindowsApps\<Name>_<Version>` directory.

## Why

Microsoft Store apps install under versioned directories inside `C:\Program Files\WindowsApps\`. Whenever a Store update lands, Windows deletes the previous version directory. Any configuration that pins an executable inside a versioned Store folder immediately fails with `ENOENT` / `FileNotFoundError`.

`msix-package-launcher` resolves the newest installed package registered to the current user at launch time, enforces strict relative path confinement inside the package root, expands optional `{package_root}` / `{target_dir}` environment placeholders, and executes the target with inherited stdio pipes (keeping MCP JSON-RPC `stdout` completely clean).

## Usage

```bash
# Print the resolved executable path without launching
python msix_launcher.py \
  --family Publisher.App_abcdefghijklm \
  --target app/resources/bin/helper.exe \
  --resolve-only

# Launch a Store-packaged helper with dynamic env vars and passthrough arguments
python msix_launcher.py \
  --family Publisher.App_abcdefghijklm \
  --target app/resources/bin/helper.exe \
  --env APP_ROOT={package_root} \
  --append-path-var TRUSTED_MODULES={target_dir}/node_modules \
  -- --stdio
```

## Security Properties

- Queries only MSIX packages registered to the current user and exact Package Family Name via Win32 `kernel32.dll` (no shell parsing, no globbing across `WindowsApps`).
- Rejects absolute paths, drive-qualified paths, `..` traversal, NUL bytes, and symlinks escaping the resolved package root.
- Writes launcher errors strictly to `stderr` so `stdout` remains clean for JSON-RPC / MCP transports.

## Testing

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
