<p align="left">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner icon" width="72" height="72">
</p>

# K-Trash Cleaner (ktc)

Single-binary Windows CLI for 7-layer scanning and safe uninstallation of Korean banking and government security software.

[한국어 README](README.md)

## Overview

| Item | Spec |
|---|---|
| Binary | `dist/ktc.exe` standalone console executable (embedded multi-size icon) |
| Checksum | `dist/SHA256SUMS.txt` SHA-256 verification file |
| Built-in signatures | 51 entries across 10 vendor groups and 7 categories |
| Scan privileges | Standard user (read-only, no elevation) |
| Default clean mode | Dry-run (no system changes) |
| Remnant pruning | Opt-in via `--prune-remnants` (default OFF) |
| False-positive guards | V3 antivirus exclusions, `AhnLab` root exclusion, Hancom Office exclusions, word-boundary token matching |
| Outputs | Terminal table, JSON, fully offline single HTML report |
| External runtime | None (no network, Electron, WebView2, .NET, or CDN) |

## Comparison

| Tool | OS | Mode | Scan Layers | Exit Codes / Automation | Offline HTML |
|---|---|---|---|---|---|
| Gura Remover | Windows | GUI manual | Installed list & partial remnants | None | None |
| `gura-remover-mac` | macOS | CLI | macOS only | macOS only | None |
| `ikillyou.bat` | Windows | Batch kill | Process focus | Limited | None |
| K-Trash Cleaner (ktc) | Windows | Single Rust CLI | 7 integrated layers | JSON + `0`/`2`/`1` | Built-in (0 external requests) |

## 7-Layer Scan Scope

| Layer | Source | Fields Collected |
|---|---|---|
| 1. Installed programs | `HKLM`, `HKLM\WOW6432Node`, `HKCU` `Uninstall` | Display name, publisher, version, install date, uninstall commands |
| 2. Running processes | `CreateToolhelp32Snapshot`, `K32GetProcessMemoryInfo` | PID, image name, WorkingSet RAM |
| 3. Windows services | `EnumServicesStatusExW`, `QueryServiceConfigW` | Service name, display name, state, start type |
| 4. Auto-start entries | `HKLM`/`HKCU` `Run`, `RunOnce`, Startup folders | Entry name, command/path, location |
| 5. Browser bridges | Chrome, Edge, Whale, Brave `NativeMessagingHosts` | Browser, host name, manifest path |
| 6. Vendor remnant folders | `ProgramFiles`, `ProgramFiles(x86)`, `ProgramData`, `LOCALAPPDATA` | Path, file count, total size (MB), empty/truncated flags |
| 7. Vendor registry keys | `HKLM\SOFTWARE`, `HKLM\SOFTWARE\WOW6432Node`, `HKCU\SOFTWARE` | Key path, subkey count, value count |

## Real-World Validation & Safety Boundaries

| Guard | Behavior | Effect |
|---|---|---|
| Unique bridge attribution | Host-name match > manifest-path match > longest pattern, assigned to 1 signature max | Prevents double attribution such as `kr.co.raon.touchenex` |
| Plan deduplication | Deduplicates identical registry keys, values, and paths across the entire clean plan | Eliminates duplicate delete actions |
| Already-absent handling | Win32 `ERROR_FILE_NOT_FOUND(2)`, `ERROR_PATH_NOT_FOUND(3)`, and file `NotFound` report `ok: true` ("이미 제거됨") | Avoids false failures when an uninstaller removes remnants first |
| Post-scan exit-code reconciliation | Checks `after_scan` after `clean --apply`; if target `Uninstall` key disappeared, flips non-zero exit code to `ok: true` | Handles uninstallers like `CKSetup32.exe` returning exit code `1` on success |
| Remnant folder guards | Verifies known root prefix, strict K-security vendor allowlist, and non-reparse-point status before delete | Hard-blocks `AhnLab` root, `V3*`, `Hancom`, and junctions/symlinks |
| Bounded folder traversal | Caps depth at `8` and entries at `5,000` without following reparse points | Prevents excessive disk walks and symlink loops |
| Vendor registry guards | Hard-blocks empty paths, `SOFTWARE` root, `AhnLab` root, `V3*`, and disallowed hives in code | Limits `RegDeleteTreeW` strictly to allowlisted vendor keys |
| Detailed text output | Prints `- 자동:`, `- 폴더:`, and `- 레지스트리:` detail lines under detected rows | Surfaces hidden auto-start entries and remnants in default `scan` |

- For `AhnLab`, layers 6 and 7 only allow `AhnLab\ASP\Safe Transaction`, `AhnLab\Safe Transaction`, and `AhnLab\Online Security`; the `AhnLab` root and any `V3*` path are never matched or deleted.
- The `Hancom` root is excluded from layers 6 and 7; only dedicated `SoftForum` and `YettieSoft` paths are checked.
- If a target `Uninstall` key is still present in `after_scan`, a non-zero uninstaller exit code remains `ok: false`.

## Exit Codes

| Command | Code | Meaning |
|---|---|---|
| `scan` | `0` | Clean (0 findings) |
| `scan` | `2` | 1 or more matches detected |
| `scan` | `1` | Runtime error |
| `clean` (dry-run) | `0` | Plan printed |
| `clean --apply` | `1` | Non-admin blocked (without `--elevate`) or error |

## Categories

| Slug | Korean Label | Examples |
|---|---|---|
| `keyboard_security` | 키보드 보안 | TouchEn nxKey, nProtect KeyCrypt, AhnLab E2E, SCKeyboard |
| `integrated_security` | 통합 보안 | AhnLab ASTx, AOS, nProtect Online Security, XecureWeb |
| `certificate` | 공동인증 | AnySign4PC, VestCert, Delfino, KeySharp, MagicLine4NX, UniCRS |
| `firewall` | 방화벽 | TouchEn nxFirewall, nProtect Netizen, INISAFE SFilter |
| `document_security` | 문서 보안 | ePageSafer, ContentSafer, MaWebSAFER, EPSBroker, WebDRM |
| `endpoint_collector` | 단말 수집 | IPinside LWS, IPinside Agent |
| `browser_bridge` | 브라우저 브리지 | VeraPort, Wizvera Process Manager, CrossEX, TouchEn EX |

- Mainline antivirus products (`V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint`, `V3 Net`, `V3 Zip`) are explicitly excluded from detection.
- `Hancom Office`, `Visual Studio`, and `Windows Defender` are protected by global exclusion rules.

## Installation & Verification

- Copy `dist/ktc.exe` to any local directory (for example `C:\Tools\ktc.exe`) and run directly with no installer.
- Verify the binary hash against `dist/SHA256SUMS.txt`.

```powershell
Get-FileHash .\dist\ktc.exe -Algorithm SHA256
Get-Content .\dist\SHA256SUMS.txt
```

## Usage

- `clean` defaults to dry-run and makes no registry, service, process, or folder changes unless `--apply` is passed.
- `--apply` requires Administrator rights. Without elevation it exits with code `1`; pass `--elevate` to request a UAC relaunch.
- `--prune-remnants` defaults to OFF. When enabled, residual `NativeMessagingHosts`, `Run`, Startup, allowlisted layer 6 vendor folders, and allowlisted layer 7 vendor registry keys are removed after uninstallers finish.

```powershell
# Inspect elevation, 7-layer readiness, and config path
.\dist\ktc.exe doctor
.\dist\ktc.exe doctor --json

# List signatures
.\dist\ktc.exe catalog
.\dist\ktc.exe catalog --category keyboard_security --json

# Read-only 7-layer scan
.\dist\ktc.exe scan
.\dist\ktc.exe scan --json
.\dist\ktc.exe scan --html "$env:TEMP\ktc-report.html"
.\dist\ktc.exe scan --include-ignored

# Preview uninstall plan (dry-run)
.\dist\ktc.exe clean
.\dist\ktc.exe clean --only ahnlab-astx,wizvera-veraport --json

# Execute uninstall (requires Administrator)
.\dist\ktc.exe clean --apply --only ahnlab-astx
.\dist\ktc.exe clean --apply --exclude wizvera-veraport --yes --elevate
.\dist\ktc.exe clean --apply --prune-remnants

# Manage ignored IDs
.\dist\ktc.exe ignore list
.\dist\ktc.exe ignore add wizvera-veraport
.\dist\ktc.exe ignore remove wizvera-veraport
```

## Configuration

- Default path: `%LOCALAPPDATA%\KTrashCleaner\config.json`
- Override via `--config <PATH>` or the `KTC_CONFIG` environment variable.

```json
{
  "ignored_ids": ["wizvera-veraport"],
  "custom_rules": [
    {
      "id": "custom-agent",
      "name": "Custom Security Agent",
      "vendor": "Example",
      "category": "browser_bridge",
      "display_name_patterns": ["custom security agent"],
      "publisher_patterns": [],
      "process_names": ["customagent.exe"],
      "service_names": ["CustomAgentSvc"],
      "native_host_patterns": ["com.example.customagent"],
      "run_value_patterns": ["customagent"],
      "folder_paths": [],
      "vendor_registry_paths": [],
      "exclude_patterns": []
    }
  ]
}
```

## Uninstaller Handling

| Input Form | Output |
|---|---|
| `QuietUninstallString` | Preferred verbatim |
| `MsiExec.exe /I{GUID}` | Converted to `msiexec.exe /x {GUID} /qn /norestart` |
| `MsiExec.exe /X{GUID}` (non-quiet) | Appends `/qn /norestart` |
| Inno Setup (`uninsNNN.exe`) | Appends missing `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` |
| InstallShield (`isuninst.exe`) | Appends missing `-a` |
| Unknown uninstaller | Executed verbatim from `UninstallString` |
| Non-zero exit code | Reconciled to `ok: true` if target `Uninstall` key disappeared in `after_scan` |

## TouchDeck 1-Tile Examples

```powershell
# Tile 1: 7-layer scan and open offline HTML report only when exit code is 2
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"

# Tile 2: preview dry-run plan
powershell -NoProfile -NoExit -Command "& 'C:\Tools\ktc.exe' clean"
```

## Build & Test

- Release profile: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`
- Crates: `clap` (builder API), `serde`, `serde_json`, `windows-sys`, `embed-resource` (build)

```powershell
# Regenerate icon assets (requires Pillow)
python scripts/gen_icon.py

# Unit tests and release build
cargo test --offline
cargo build --release --offline
```
