# SafeDiskCleaner

An open-source, MIT-licensed freeware Windows storage cleaner **designed for safety** — built to reclaim gigabytes of disk space cleanly without breaking Windows or deleting personal data.

## Safety Architecture

1. **Allowlist-First + Immutable Blocklist:** Only paths explicitly matched by a rule under resolved Windows Known Folders (`SHGetKnownFolderPath`) may be cleaned. An immutable blocklist (`WinSxS`, `Installer`, `System32`, `SysWOW64`, `Documents`, `Desktop`, browser `Login Data` / `Bookmarks` / `Cookies`) serves as a second non-overridable guardrail.
2. **Path Canonicalization:** Resolves 8.3 short names (`PROGRA~1`), trailing dots/spaces, case, and `\\?\` long prefixes (`GetFullPathNameW` + `GetLongPathNameW`) before every guardrail check.
3. **Reparse-Point & Cloud Placeholder Safety:** Uses `FILE_FLAG_OPEN_REPARSE_POINT` and skips junctions/symlinks and OneDrive/Dropbox/iCloud placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `RECALL_ON_OPEN`, `OFFLINE`) so scans never hydrate cloud files and deletions never traverse links.
4. **Hardened UAC Admin Helper (`SafeDiskCleaner-helper.exe`):** The main GUI/CLI runs as a standard user. Elevated actions use a Named Pipe restricted via SDDL to `SYSTEM`, `Administrators`, and the launching user's SID, accepting **only fixed action enums** (never file paths over IPC).
5. **Native Tooling & Accurate Accounting:** Runs `npm`, `pip`, `pnpm`, `yarn`, `go`, `dotnet`, `pacman`, and `conda` native commands where available, uses `GetCompressedFileSizeW` + hardlink deduplication, and identifies locked-file processes via the Windows Restart Manager API (`RmGetList`).

## Executables

- `SafeDiskCleaner.exe` — Native Windows WebView2 Desktop GUI
- `SafeDiskCleaner-cli.exe` — Scriptable CLI (`scan`, `clean --dry-run`, `analyze`, `recycle-bin`, `rules`, `verify-guardrails`)
- `SafeDiskCleaner-helper.exe` — On-demand UAC Admin helper for Tier 3 system actions (`DISM /StartComponentCleanup`, `Windows.old`, `SoftwareDistribution\Download`, `powercfg /h /type reduced`, etc.)

## Building (x64 & ARM64)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

This runs all Go tests (`go test -v ./...`) and builds standalone `windows/amd64` and `windows/arm64` binaries + portable `.zip` archives into `dist\`.

## CLI Quick Reference

```powershell
# Scan drives and preview reclaimable Tier 1/2/3 space against a 15 GB goal
.\SafeDiskCleaner-cli.exe scan --target-gb 15

# Dry-run Tier 1 safe caches
.\SafeDiskCleaner-cli.exe clean --tier 1 --dry-run

# Clean Tier 1 safe caches
.\SafeDiskCleaner-cli.exe clean --tier 1 --yes

# Read-only "What's Using My Space" (Downloads, node_modules, .vhdx guidance)
.\SafeDiskCleaner-cli.exe analyze

# Verify blocklist guardrails
.\SafeDiskCleaner-cli.exe verify-guardrails
```
