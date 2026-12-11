# SafeDiskCleaner

An open-source, MIT-licensed freeware Windows storage cleaner **designed for safety** — built in Go with native Windows Win32 APIs and Edge WebView2 to reclaim gigabytes of space without breaking Windows or deleting personal data.

---

## Core Design Philosophy

Most Windows disk cleaners either clean too little (`%TEMP%` + Recycle Bin) or clean too aggressively (deleting `C:\Windows\Installer`, `WinSxS` files, or browser logins). **SafeDiskCleaner** takes a transparent, goal-oriented approach:

- **Honest Goal Tracking:** Set a target (for example, *15 GB*). If Tier 1 safe caches cannot meet the goal, the app states the shortfall honestly and points you to Tier 2, Tier 3, or the read-only **What's Using My Space** view. It **never** silently escalates into riskier items just to hit a target number.
- **No Hardcoded `C:\`:** Resolves all system and user directories dynamically through Windows Known Folders (`SHGetKnownFolderPath`) and `%SystemRoot%`, supporting non-English Windows, redirected user folders, and OS installations on any drive letter.
- **Accurate On-Disk Accounting:** Uses `GetCompressedFileSizeW` (actual allocated bytes) and `GetFileInformationByHandle` hardlink deduplication so hardlinked stores are not double-counted.

---

## Safety & Security Architecture

### 1. Allowlist-First + Immutable Blocklist
- Every deletion must match an explicit rule under an approved root (`%LOCALAPPDATA%`, `%APPDATA%`, `%TEMP%`, `%USERPROFILE%`, `%SystemRoot%`, `%ProgramData%`, `%ProgramFiles%`, or `%SystemDrive%`).
- An immutable, code-enforced blocklist serves as a non-overridable second guardrail protecting:
  - Windows OS directories: `WinSxS`, `Installer`, `System32`, `SysWOW64`, `Boot`, `servicing`, `SystemApps`, `SystemResources`, `Fonts`, `INF`, `Microsoft.NET`, `assembly`, `Globalization`, `PolicyDefinitions`
  - Personal user folders: `Documents`, `Desktop`, `Pictures`, `Videos`, `Music`
  - Root directories themselves (`C:\`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`, `%SystemRoot%`, `%ProgramFiles%`, `%TEMP%` directory itself)
  - Sensitive browser & system files: `Login Data`, `Bookmarks`, `Cookies`, `Web Data`, `History`, `Favicons`, `Top Sites`, `places.sqlite`, `logins.json`, `key4.db`, `cert9.db`, `cookies.sqlite`, `NTUSER.DAT`, `UsrClass.dat`, `bootmgr`, `pagefile.sys`, `swapfile.sys`, `hiberfil.sys`

### 2. Path Canonicalization & Reparse-Point Safety
- Every path is canonicalized via `GetFullPathNameW` and `GetLongPathNameW` before matching, resolving 8.3 short names (such as `PROGRA~1`), case variations, `\\?\` extended prefixes, trailing dots/spaces, and long paths (>260 characters).
- Traversals and deletions inspect attributes via `FILE_FLAG_OPEN_REPARSE_POINT` and **skip** junctions, symlinks, and WSL links so deletion never traverses out of scope.
- **Cloud Placeholder Protection:** Files/folders with `FILE_ATTRIBUTE_OFFLINE`, `FILE_ATTRIBUTE_RECALL_ON_OPEN`, `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, or OneDrive/cloud reparse tags are skipped and opened only with zero data access (`dwDesiredAccess = 0`) so scanning never triggers background downloads.

### 3. Hardened UAC Helper (Zero Paths Over IPC)
- The GUI (`SafeDiskCleaner.exe`) and CLI (`SafeDiskCleaner-cli.exe`) always run as a **standard user** by default.
- Tier 3 elevated actions run via `SafeDiskCleaner-helper.exe`, communicating over a Named Pipe secured with a strict SDDL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<USER_SID>)`) allowing only `SYSTEM`, `Administrators`, and the launching user's SID.
- **No file paths are ever sent over IPC.** The helper accepts only fixed `ActionID` enums, resolves target folders locally from Known Folders, and re-verifies attributes immediately before deletion. Multiple selected Tier 3 actions batch into a **single UAC prompt** (while Tier 3 `--dry-run` previews run locally with **zero UAC prompts**).

### 4. Native CLI Tooling & Lock Identification
- Uses native cleanup commands when available (`npm cache clean --force`, `pip cache purge`, `pnpm store prune`, `yarn cache clean`, `dotnet nuget locals http-cache --clear`, `pacman -Sc --noconfirm`, `go clean -modcache`, `go clean -cache`, `conda clean --all -y`). Rules like `pnpm-store-prune` never fall back to manual file deletion so hardlinked stores stay intact.
- Queries the Windows Restart Manager API (`RmGetList`) to identify the exact process name and PID holding any locked file.

---

## 3-Tier Cleanup Model

| Tier | Description | Privileges | Covered Rules |
| :--- | :--- | :--- | :--- |
| **Tier 1** | Safe, regenerable caches (checked by default) | Standard User | Generic Chromium caches (Chrome, Edge, Brave, Vivaldi, Opera across all profiles), Firefox `cache2`, VS Code & forks (`Code`, `Cursor`, `Windsurf`, `VSCodium`, `Antigravity IDE`), `vscode-cpptools\ipch`, GPU shader caches (DirectX, NVIDIA, AMD), `npm`, `pip`, `pnpm`, `yarn`, NuGet, MSYS2 pacman cache, `%TEMP%` files **older than 48 hours**, `CrashDumps`, RDP cache, app updaters, Explorer thumbnail cache |
| **Tier 2** | App-specific or offline-impacting items (unchecked by default, with warnings) | Standard User | Chromium `Service Worker\CacheStorage`, Chrome `Snapshots`, `go clean -modcache`, `go clean -cache`, Dart/Flutter `Pub\Cache`, Gradle/Maven/Cargo caches, JetBrains caches, Conda cache, Classic Teams leftovers (checks if Classic Teams is still installed), Squirrel old `app-*` versions (protects newest, running, and active versions; cleans leftover `.nupkg` while keeping `RELEASES`), Playwright browsers, WPS downloads, VS Code `workspaceStorage` (strong warning: contains extension state & AI chat history) |
| **Tier 3** | Windows system & OEM actions | Administrator (UAC) | `DISM /StartComponentCleanup` (without `/ResetBase`), `Windows.old` / `$WINDOWS.~BT`, Windows Update downloads (`SoftwareDistribution\Download` with `wuauserv` stop/restart), Delivery Optimization cache, Windows Error Reporting & memory dumps, Hibernation reduced mode (`powercfg /h /type reduced`) or disable (`powercfg -h off`), optional OEM folders (`SWSetup`, `DRIVERS`), leftover `chrome_Unpacker_BeginUnzipping*` folders in `Program Files` |

### Read-Only "What's Using My Space" Analyzer
Never deletes anything automatically. Inspects `Downloads`, `Videos`, `Desktop`, Docker/WSL/Android directories, user dev folders, and an optional custom path (`--path`) for:
- Large files (`>= 100 MB` by default)
- Old `node_modules` and `target` directories (`>= 50 MB`)
- `.vhdx` virtual disks (Docker Desktop / WSL2), providing exact `wsl --shutdown` + `Optimize-VHD` / `diskpart compact vdisk` compaction instructions.

---

## Executables & Usage

### Desktop GUI (`SafeDiskCleaner.exe`)
Native Windows WebView2 desktop application running heavy scan, analyze, and cleanup jobs asynchronously in the background so the window stays responsive:
- **3-Tier Cleanup:** Drive cards with per-drive Recycle Bin metrics, Goal (GB) input, expandable matched path preview per rule, mutually exclusive hibernation toggles, Dry-Run Preview, and Clean Selected Items.
- **What's Using My Space (Read-Only):** Large files, old `node_modules`/`target`, `.vhdx` compaction guidance, plus an optional custom folder input.
- **Safety Model & Blocklist:** Displays resolved Windows Known Folders on the current machine and the immutable protected subtree list.
- **Last Report & Logs:** Cleanup/dry-run results table (including Restart Manager locking processes) and saved JSON audit log history.

### CLI (`SafeDiskCleaner-cli.exe`)
```powershell
# Scan drives and list Tier 1/2/3 reclaimable space against a 15 GB target
.\SafeDiskCleaner-cli.exe scan --target-gb 15

# Output full scan report as JSON
.\SafeDiskCleaner-cli.exe scan --target-gb 15 --json

# Dry-run preview (no files deleted; Tier 3 dry-run requires no UAC)
.\SafeDiskCleaner-cli.exe clean --tier 1 --dry-run
.\SafeDiskCleaner-cli.exe clean --tier 2 --dry-run
.\SafeDiskCleaner-cli.exe clean --tier 3 --dry-run

# Execute cleanup on Tier 1 safe caches
.\SafeDiskCleaner-cli.exe clean --tier 1 --yes

# Execute specific rule IDs explicitly
.\SafeDiskCleaner-cli.exe clean --rules chromium-caches,vscode-forks-caches --yes

# Read-only space analyzer (default folders + optional custom folder)
.\SafeDiskCleaner-cli.exe analyze --min-mb 100 --path "D:\Laravel"

# Per-drive Recycle Bin inspection or emptying
.\SafeDiskCleaner-cli.exe recycle-bin
.\SafeDiskCleaner-cli.exe recycle-bin --empty "C:\"

# Inspect declarative rules manifest or run guardrail self-check
.\SafeDiskCleaner-cli.exe rules
.\SafeDiskCleaner-cli.exe verify-guardrails
```

### Elevated Helper (`SafeDiskCleaner-helper.exe`)
Invoked automatically via UAC (`ShellExecute` `"runas"`) by the GUI or CLI when executing live Tier 3 actions:
```text
SafeDiskCleaner-helper.exe --pipe <pipe> --sid <user-sid> [--batch]
```
Refuses to run when not elevated (exit code `5`) and rejects any IPC payload outside the fixed `ActionID` enum allowlist.

---

## Project Structure

```text
SafeDiskCleaner/
├── cmd/
│   ├── cli/main.go                 # SafeDiskCleaner-cli.exe entrypoint
│   ├── gui/
│   │   ├── main.go                 # SafeDiskCleaner.exe WebView2 host & async RPC bindings
│   │   └── ui/index.html           # Embedded single-file desktop UI
│   └── helper/main.go              # SafeDiskCleaner-helper.exe UAC Named Pipe server
├── internal/
│   ├── analyzer/analyzer.go        # Read-only space analyzer & .vhdx compaction guidance
│   ├── cleaner/
│   │   ├── cleaner.go              # Scan, Clean, batch UAC orchestration, audit logger
│   │   └── cleaner_test.go         # Restart Manager, Space Analyzer, Tier 3 dry-run tests
│   ├── helperexec/actions.go       # Fixed ActionID executor for Tier 3 system actions
│   ├── ipc/
│   │   ├── actions.go              # Strict ActionID allowlist & batch structs
│   │   ├── pipe_windows.go         # User-SID SDDL Named Pipe server/client
│   │   ├── actions_test.go         # Action enum & SDDL verification tests
│   │   └── pipe_test.go            # Single & batch Named Pipe IPC round-trip tests
│   ├── rules/
│   │   ├── types.go                # Declarative rule & target types
│   │   ├── discovery.go            # Multi-profile browser, IDE, Squirrel, Teams discovery
│   │   └── squirrel_test.go        # Squirrel version protection tests
│   ├── safety/
│   │   ├── blocklist.go            # Immutable OS/user/credential blocklist
│   │   ├── guardrails.go           # Allowlist-first & fast-walk validation engine
│   │   └── guardrails_test.go      # Short-name, junction, age, long-path, hardlink tests
│   └── winapi/
│       ├── drives.go               # Fixed drive enumeration & SHQuery/SHEmptyRecycleBinW
│       ├── elevation.go            # Token elevation check, user SID, ShellExecute("runas")
│       ├── fs.go                   # Cloud placeholder, reparse-point, compressed size, safe delete
│       ├── paths.go                # SHGetKnownFolderPath & GetLongPathNameW canonicalization
│       └── restartmgr.go           # Windows Restart Manager (RmGetList) lock detector
├── rules/
│   ├── default_rules.json          # Embedded 3-tier rule manifest (39 rules)
│   └── embed.go                    # go:embed wrapper
├── scripts/
│   └── build.ps1                   # Test runner + x64 & ARM64 build + zip packager
├── go.mod
├── go.sum
├── LICENSE                         # MIT License
└── README.md
```

---

## Building & Testing

### Prerequisites
- **Go 1.26+** (`CGO_ENABLED=0` — no C compiler required)
- **Windows 10 / 11** with **Microsoft Edge WebView2 Runtime** (pre-installed on modern Windows 10/11; required for the GUI executable)

### Run Tests
```powershell
go test -count=1 -v ./...
```

### Build `win-x64` & `win-arm64` Distributions
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```
Artifacts are generated in `dist\win-x64\`, `dist\win-arm64\`, `dist\SafeDiskCleaner-win-x64.zip`, and `dist\SafeDiskCleaner-win-arm64.zip`.

---

## Audit Logs & License

- Every dry-run and cleanup execution writes a timestamped JSON audit log to:
  `%LOCALAPPDATA%\SafeDiskCleaner\logs\cleanup-YYYYMMDD-HHMMSS.json`
- Licensed under the **MIT License** — see [LICENSE](LICENSE).
