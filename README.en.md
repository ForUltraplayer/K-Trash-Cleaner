<p align="center">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner" width="96" height="96">
</p>

<h1 align="center">K-Trash Cleaner (ktc)</h1>

<p align="center">
  <strong>Standalone Windows CLI to detect and remove Korean banking &amp; government security modules and leftovers</strong>
</p>

<p align="center">
  <a href="https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest"><img src="https://img.shields.io/github/v/release/ForUltraplayer/K-Trash-Cleaner?label=Release&color=22c55e" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/Language-Rust-orange" alt="Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License"></a>
</p>

<p align="center">
  <a href="README.md">한국어</a> · English<br>
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#usage-examples">Usage</a> ·
  <a href="#reference">Reference</a> ·
  <a href="#building-from-source">Build</a>
</p>

---

Korean banking and public-sector websites often install keyboard-security drivers, certificate bridges, local firewalls, and document-DRM agents that leave behind folders, registry keys, and browser bridges. **K-Trash Cleaner (`ktc.exe`, ~751 KB)** detects and cleans them from a single executable with no installer or background daemon.

```powershell
# 1. Scan only (no changes)
ktc scan

# 2. Review the list and press y to clean
ktc clean
```

Running `ktc clean` in a terminal shows what will be removed first and proceeds only when you enter `y`. (The body lines below are copied from an actual run on a test Windows PC with no personal paths; Enter, any other text, and EOF cancel safely.)

```text
> ktc clean
K-Trash Cleaner (ktc) 정리 계획 [apply] | 대상 7건 | 서비스 정지 0건 | 프로세스 종료 0건 | 제거 명령 0건 | 잔여물 정리 12건 (보류 0건)

[ahnlab-astx] AhnLab Safe Transaction (AhnLab)
  4) 잔여물 정리 [disk_folder]: C:\Program Files\AhnLab\Safe Transaction

[hancom-anysign4pc] AnySign4PC (Hancom WITH / SoftForum)
  4) 잔여물 정리 [vendor_registry_key]: HKCU\SOFTWARE\SoftForum
  4) 잔여물 정리 [disk_folder]: C:\Program Files (x86)\SoftForum

[inca-nos] nProtect Online Security (INCA Internet)
  4) 잔여물 정리 [vendor_registry_key]: HKLM\SOFTWARE\WOW6432Node\INCAInternet
  4) 잔여물 정리 [disk_folder]: C:\Program Files (x86)\INCAInternet

[iniline-crossex] CrossEX (IniLine)
  4) 잔여물 정리 [vendor_registry_key]: HKLM\SOFTWARE\WOW6432Node\iniLINE
  4) 잔여물 정리 [disk_folder]: C:\Program Files (x86)\iniLINE

[interezen-ipinside-lws] IPinside LWS (Interezen)
  4) 잔여물 정리 [vendor_registry_key]: HKCU\SOFTWARE\Interezen
  4) 잔여물 정리 [disk_folder]: C:\Program Files (x86)\IPinside_LWS

[raon-touchen-nxkey] TouchEn nxKey (RaonSecure)
  4) 잔여물 정리 [disk_folder]: C:\Program Files (x86)\RaonSecure

[wizvera-veraport] VeraPort (Wizvera)
  4) 잔여물 정리 [vendor_registry_key]: HKCU\SOFTWARE\Wizvera
  4) 잔여물 정리 [disk_folder]: C:\ProgramData\Wizvera

삭제한 항목은 되돌릴 수 없습니다.
흔적 12곳(폴더 7개 10.45 MB, 레지스트리 키 5개)을 지울까요? [y/N]
```

> [!NOTE]
> `ktc scan` changes nothing. Items removed by `ktc clean` cannot be undone, and when security programs are installed, `ktc clean` also stops their services/processes and runs their official uninstallers. You may need to reinstall security modules the next time you visit a banking or government site. Mainline antivirus products (`V3 Lite`, etc.), Hancom Office, and Windows Defender are never touched.

## Installation

1. Download `ktc.exe` from [GitHub Releases](https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest).
2. Place it in a folder such as `C:\Tools\ktc.exe`.

To run `ktc` from any folder, add that folder to your user `Path`:

1. Open the Start menu, search for **Edit environment variables for your account** (`계정의 환경 변수 편집`), and open it.
2. Under **User variables**, select `Path` and click **Edit**.
3. Click **New** and add the folder containing `ktc.exe` (for example, `C:\Tools`).
4. Click **OK** to close all dialogs.
5. **Close any open terminal and open a new terminal** so the updated `Path` takes effect.

Verify the download against `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\ktc.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

## Quick Start

```powershell
# Scan your PC (read-only, standard user)
ktc scan

# Review the plan and clean (includes leftover folders & registry keys; runs only on y)
ktc clean

# Preview the plan only (no changes)
ktc clean --dry-run

# Keep leftovers and remove only installed programs, processes, and services
ktc clean --keep-remnants
```

Double-clicking `ktc.exe` in Explorer (no arguments, sole console owner) displays help and waits for `Enter` so the window does not close immediately.

## Usage Examples

### Selective cleanup & ignore list

```powershell
# Clean specific signature IDs only
ktc clean --only ahnlab-astx,raon-touchen-nxkey

# Exclude specific IDs for a single run
ktc clean --exclude wizvera-veraport

# Manage permanently ignored IDs
ktc ignore add wizvera-veraport
ktc ignore list
ktc ignore remove wizvera-veraport
```

### Offline HTML report, JSON, and catalog

```powershell
# Generate a standalone offline HTML report (zero external requests)
ktc scan --html "$env:TEMP\ktc-report.html"

# Machine-readable JSON output
ktc scan --json

# List all 51 built-in signatures
ktc catalog
```

### Scripted automation (preserves v0.1.0 `--apply` behavior)

Long automation flags keep the exact v0.1.0 semantics:

```powershell
# Unattended official uninstall + leftover pruning + UAC elevation when needed
ktc clean --apply --yes --prune-remnants --elevate

# Unattended cleanup of a single ID including leftovers
ktc clean --apply --yes --only ahnlab-astx --prune-remnants
```

### One-click launcher integration (e.g. TouchDeck)

`ktc scan` exits with `2` when anything is detected and `0` when clean:

```powershell
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"
```

## Reference

<details>
<summary><strong>7-layer scan scope &amp; protected software</strong></summary>

Checks the 7 Windows layers below against **51 built-in signatures** (AhnLab ASTx/AOS/E2E, nProtect NOS, TouchEn nxKey/nxWeb/nxFirewall, INISAFE, VeraPort, Delfino, AnySign4PC, MagicLine4NX, IPinside LWS, MarkAny, and more):

| Layer | Targets | Notes |
|---|---|---|
| 1. Installed programs | `HKLM`, `WOW6432Node`, `HKCU` `Uninstall` | Display name, version, official uninstall strings |
| 2. Running processes | Active processes, WorkingSet RAM, and executable path | Totals occupied memory |
| 3. Windows services | Service status &amp; start type | Detects running and auto-start services |
| 4. Auto-start entries | `Run`, `RunOnce`, Startup folders | Includes orphaned keys pointing to missing binaries |
| 5. Browser bridges | Chrome, Edge, Whale, Brave `NativeMessagingHosts` | Single-owner attribution per key |
| 6. Vendor remnant folders | `Program Files`, `Program Files (x86)`, `ProgramData`, `%LOCALAPPDATA%` | Skips symlinks/junctions; built-in allowlist only |
| 7. Vendor registry keys | Allowlisted `HKLM/HKCU\SOFTWARE` &amp; `WOW6432Node` keys | Built-in allowlist only |

- **Always protected**: Mainline antivirus software (`V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint`), the `AhnLab` root folder/key, Hancom Office, Visual Studio, and Windows Defender.
- **AhnLab scope**: Only `AhnLab\Safe Transaction`, `AhnLab\ASP\Safe Transaction`, and `AhnLab\Online Security` subpaths are checked.

</details>

<details>
<summary><strong>Safety guarantees &amp; elevation verification</strong></summary>

- **Non-TTY, `--json`, and `--dry-run`**: When stdin/stdout is not a terminal, or `--json` / `--dry-run` is passed, `ktc clean` prints the plan only and makes no changes.
- **Prompt wording**: Lists every non-zero action (stopping services, terminating processes, uninstalling programs, pruning leftover folders/registry keys/startup entries) right below the irreversibility notice and proceeds only on `y`.
- **Post-elevation plan verification**: When UAC elevation is needed, the approved plan's SHA-256 hash is passed to the elevated window so you are not prompted twice. If only a process's PID changed while its image name and executable path stayed identical, it is treated as unchanged. Any other difference aborts deletion, shows the added/removed items (`+` / `-`), and tells you to re-run `ktc clean` in the original window (exit code `1`).
- **Result relay &amp; pause**: The elevated window relays output and exit code back to the original window and waits for `Enter` before closing interactively.
- **Remnant defaults**: Interactive `ktc clean` includes leftovers by default (`--keep-remnants` skips them). Explicit `--apply` keeps v0.1.0 defaults by excluding leftovers unless `--prune-remnants` is passed.

</details>

<details>
<summary><strong>Exit codes &amp; custom configuration</strong></summary>

| Command | Exit Code | Meaning |
|---|---:|---|
| `ktc scan` | `0` | Clean (0 findings) |
| `ktc scan` | `2` | 1 or more matches found |
| `ktc scan` / `clean` | `1` | Runtime error or non-admin block |
| `ktc clean` (non-TTY / `--json` / `--dry-run`) | `0` | Plan printed (no changes) |
| `ktc clean` (interactive) | `0` | Cleanup finished, nothing to clean, or cancelled |
| `ktc clean` (post-UAC plan mismatch) | `1` | Plan changed after elevation; aborted with diff and re-run guidance |

Config path defaults to `%LOCALAPPDATA%\KTrashCleaner\config.json` (override with `--config <PATH>` or `KTC_CONFIG`):

> **Custom rule scope**: `folder_paths` and `vendor_registry_paths` only apply to paths already in the built-in vendor allowlist. Adding third-party folders or registry keys (such as `Valve` or `Discord`) to the user-writable config file will not scan or delete them.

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

</details>

<details>
<summary><strong>Comparison with alternatives</strong></summary>

| Tool | Platform | Mode | Strengths |
|---|---|---|---|
| Gura Remover (구라제거기) | Windows | GUI | Familiar point-and-click interface |
| `gura-remover-mac` | macOS | CLI | Open-source macOS CLI with backup sessions |
| **K-Trash Cleaner (`ktc`)** | Windows | Single Rust CLI | Standalone ~751 KB binary, 7-layer scan, JSON/exit-code automation, offline HTML report |

</details>

## Building from Source

Requires the Rust Windows MSVC toolchain:

```powershell
cargo test
cargo build --release
# Output: target\release\ktc.exe
```

## License

[MIT License](LICENSE)
