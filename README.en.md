<p align="center">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner" width="96" height="96">
</p>

<h1 align="center">K-Trash Cleaner (ktc)</h1>

<p align="center">
  <strong>Fast, standalone Windows CLI to detect and safely clean Korean banking &amp; government security modules</strong>
</p>

<p align="center">
  <a href="https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest"><img src="https://img.shields.io/github/v/release/ForUltraplayer/K-Trash-Cleaner?label=Release&color=22c55e" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/Language-Rust-orange" alt="Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License"></a>
</p>

<p align="center">
  <a href="README.md">한국어</a> · English<br>
  <a href="#highlights">Highlights</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#usage-examples">Usage</a> ·
  <a href="#reference">Reference</a> ·
  <a href="#building-from-source">Build</a>
</p>

---

Korean banking and public-sector websites commonly require installing background keyboard-security drivers, certificate bridges, local firewalls, and document-DRM agents—many of which leave behind startup entries, browser native messaging hosts, folders, and registry keys long after you finish.

**K-Trash Cleaner (`ktc.exe`)** is a **732 KB single executable** with no installer, no background daemon, and no runtime dependencies. It scans 7 Windows layers in ~90 ms and shows a cleanup plan (including leftovers) before removing anything.

```text
> ktc scan
K-Trash Cleaner (ktc) 스캔 결과 | 탐지 3건 | RAM 0.00 MB | 실행 서비스 0건 | 자동 시작 1건 | 잔여 폴더 2건 (10.45 MB) | 벤더 키 2건 | 90 ms | 권한: 일반

ID                       분류               설치   프로세스    서비스     자동    브리지     폴더      키   RAM(MB)
---------------------------------------------------------------------------------------------------------
raon-touchen-nxkey       키보드 보안            1      0      0      0      0      1      0      0.00
  - 설치: TouchEn nxKey with E2E for 32bit (1.0.0.90)
  - 폴더: C:\Program Files (x86)\RaonSecure (0개 파일, 0.00 MB, 빈 폴더)
interezen-ipinside-lws   단말 수집             0      0      0      1      0      1      1      0.00
  - 자동: HKLM32\Run | ipinside-lws -> ...
  - 폴더: C:\Program Files (x86)\IPinside_LWS (1개 파일, 10.45 MB)
  - 레지스트리: HKCU\SOFTWARE\Interezen (하위 1개, 값 0개)
raon-touchen-ex          브라우저 브리지          0      0      0      0      1      0      0      0.00
  - 브리지: Chrome | kr.co.raon.touchenex
```

> [!NOTE]
> **Safe by default**: `ktc scan` runs read-only without admin rights. In an interactive terminal, `ktc clean` prints the full plan (including leftover folders and registry keys), asks `지울까요? [y/N]`, and proceeds only on `y`. When elevation is required, it re-launches via UAC without prompting twice and verifies the approved plan SHA-256 hash before deleting. Non-TTY stdin/stdout, `--json`, and `--dry-run` print the plan only with no changes. Mainline antivirus products (`V3 Lite`, etc.), Hancom Office, and Windows Defender are always excluded.

## Highlights

- **7-layer scan in ~90 ms**: Inspects installed apps (`Uninstall`), running processes & RAM usage, Windows services, Run/Startup entries, browser `NativeMessagingHosts`, vendor leftover folders, and vendor-specific registry keys in one pass.
- **51 built-in signatures**: Covers major Korean banking/government modules including AhnLab ASTx/AOS, nProtect NOS, TouchEn nxKey/nxWeb/nxFirewall, INISAFE, VeraPort, Delfino, AnySign4PC, MagicLine4NX, IPinside LWS, and MarkAny.
- **Official uninstallers first, one command**: Runs registered quiet/standard uninstallers first, then removes leftover browser bridges, startup entries, allowlisted folders, and vendor registry keys within strict safety boundaries. Interactive `ktc clean` includes leftovers by default; pass `--keep-remnants` to skip them or `--dry-run` to preview only.
- **Zero dependencies**: Single 732 KB native Rust binary—no Electron, WebView2, .NET, or network calls.
- **Built for automation**: Structured `--json` output, scriptable exit codes (`0` clean / `2` findings / `1` error), and self-contained offline HTML reports (`--html`).

## Installation

1. Download `ktc.exe` from [GitHub Releases](https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest).
2. Place it in any folder (for example `C:\Tools\ktc.exe`) and run it directly (optionally add that folder to your `PATH`).

Verify the download against `SHA256SUMS.txt` from the same release:

```powershell
Get-FileHash .\ktc.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

## Quick Start

```powershell
# 1. Scan your PC (read-only, standard user)
ktc scan

# 2. Review the plan and clean (includes leftovers; runs only on y, auto-elevates via UAC when needed)
ktc clean

# 3. Preview the plan only (no changes; same as non-TTY or --json)
ktc clean --dry-run

# 4. Keep leftover folders, bridges, startup entries, and registry keys
ktc clean --keep-remnants

# 5. Legacy automation flags (explicit --apply keeps v0.1.0 defaults; add --prune-remnants to remove leftovers)
ktc clean --apply --yes --prune-remnants --elevate
```

Double-clicking `ktc.exe` in Explorer (no arguments, sole console owner) prints help and waits for `Enter` before closing the window.

## Usage Examples

### Selective cleanup & ignore list

```powershell
# Clean specific signature IDs only (interactive confirmation, leftovers included)
ktc clean --only ahnlab-astx,raon-touchen-nxkey

# Exclude specific IDs for a single run
ktc clean --exclude wizvera-veraport

# Non-interactive automation (preserves v0.1.0 --apply semantics)
ktc clean --apply --yes --only ahnlab-astx --prune-remnants

# Persist permanently ignored IDs
ktc ignore add wizvera-veraport
ktc ignore list
ktc ignore remove wizvera-veraport
```

### Offline HTML report & JSON scripting

```powershell
# Generate a standalone offline HTML report (zero external requests)
ktc scan --html "$env:TEMP\ktc-report.html"

# Machine-readable JSON output
ktc scan --json

# List all 51 built-in signatures
ktc catalog
```

### One-click launcher integration (e.g. TouchDeck)

`ktc scan` exits with `2` when anything is detected and `0` when the system is clean:

```powershell
# Open an offline HTML report only when K-security modules are found
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"
```

## Reference

<details>
<summary><strong>7-layer scan scope &amp; safety exclusions</strong></summary>

| Layer | Targets | Notes |
|---|---|---|
| 1. Installed programs | `HKLM`, `WOW6432Node`, `HKCU` `Uninstall` | Display name, version, official uninstall strings |
| 2. Running processes | Active processes &amp; WorkingSet RAM | Totals occupied memory |
| 3. Windows services | Service status &amp; start type | Detects running and auto-start services |
| 4. Auto-start entries | `Run`, `RunOnce`, Startup folders | Includes orphaned keys pointing to missing binaries |
| 5. Browser bridges | Chrome, Edge, Whale, Brave `NativeMessagingHosts` | Single-owner attribution per key |
| 6. Vendor remnant folders | `Program Files`, `Program Files (x86)`, `ProgramData`, `%LOCALAPPDATA%` | Skips symlinks/junctions; cleaned on `ktc clean` (or `--apply --prune-remnants`); skip with `--keep-remnants` |
| 7. Vendor registry keys | Allowlisted `HKLM/HKCU\SOFTWARE` &amp; `WOW6432Node` keys | Cleaned on `ktc clean` (or `--apply --prune-remnants`); skip with `--keep-remnants` |

- **Always protected**: Mainline antivirus software (`V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint`), the `AhnLab` root folder/key, Hancom Office, Visual Studio, and Windows Defender.
- **AhnLab scope**: Only `AhnLab\Safe Transaction`, `AhnLab\ASP\Safe Transaction`, and `AhnLab\Online Security` subpaths are checked.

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
| `ktc clean` (post-UAC plan mismatch) | `1` | Plan changed after elevation; aborted and reprinted |

Config path defaults to `%LOCALAPPDATA%\KTrashCleaner\config.json` (override with `--config <PATH>` or `KTC_CONFIG`):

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
| **K-Trash Cleaner (`ktc`)** | Windows | Single Rust CLI | Zero-install ~90 ms 7-layer scan, JSON/exit-code automation, offline HTML report |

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
