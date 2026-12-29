# Security Policy

- Only resolves packages registered to the current Windows user and exact Package Family Name via Win32 `kernel32.dll`.
- Refuses target paths containing `..`, absolute paths, NUL bytes, or symlinks pointing outside the resolved package root.
- Report security issues via GitHub Security Advisories on this repository.
