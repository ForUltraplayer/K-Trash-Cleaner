<p align="center">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner" width="96" height="96">
</p>

<h1 align="center">K-Trash Cleaner (ktc)</h1>

<p align="center">
  <strong>국내 은행 · 공공기관 보안 프로그램을 0.1초 만에 찾고 안전하게 정리하는 Windows 단일 CLI</strong>
</p>

<p align="center">
  <a href="https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest"><img src="https://img.shields.io/github/v/release/ForUltraplayer/K-Trash-Cleaner?label=Release&color=22c55e" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/Language-Rust-orange" alt="Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License"></a>
</p>

<p align="center">
  한국어 · <a href="README.en.md">English</a><br>
  <a href="#특징">특징</a> ·
  <a href="#설치">설치</a> ·
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#활용-예시">활용 예시</a> ·
  <a href="#세부-레퍼런스">세부 레퍼런스</a> ·
  <a href="#소스에서-빌드">빌드</a>
</p>

---

은행 · 국세청 · 정부24 등을 이용한 뒤 PC에 남는 키보드 보안, 공동인증서 중계, 방화벽, 문서 보안 모듈과 잔여 폴더 · 레지스트리 · 브라우저 브리지를 한 번에 점검하고 정리합니다.

설치도 상주 프로세스도 필요 없는 **단일 실행 파일(`ktc.exe`, 약 732 KB)**로 동작하며, 터미널 · 배치 스크립트 · TouchDeck 같은 런처에서 바로 자동화할 수 있습니다.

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
> **안전 설계**: `ktc scan`은 관리자 권한 없이 읽기 전용으로 동작합니다. 터미널에서 `ktc clean`을 실행하면 잔여 폴더와 레지스트리까지 포함한 정리 계획을 보여 주고 `지울까요? [y/N]` 확인에서 `y`를 입력했을 때만 삭제하며, 관리자 권한이 필요하면 UAC로 승격한 뒤 같은 계획인지 SHA-256 해시로 재확인합니다. 파이프/리다이렉션(비터미널), `--json`, `--dry-run`에서는 계획만 출력하고 아무것도 바꾸지 않습니다. `V3 Lite` 등 일반 백신 본체 · 한컴오피스 · Windows Defender는 자동으로 보호합니다.

## 특징

- **0.1초대 7계층 통합 스캔**: 설치 목록, 실행 프로세스(점유 RAM), Windows 서비스, 자동 시작, 브라우저 브리지(`NativeMessagingHosts`), 벤더 잔여 폴더, 벤더 전용 레지스트리까지 한 번에 확인합니다.
- **51종 국내 보안 모듈 내장**: AhnLab ASTx/AOS, nProtect NOS, TouchEn nxKey/nxWeb/nxFirewall, INISAFE, VeraPort, Delfino, AnySign4PC, MagicLine4NX, IPinside LWS, MarkAny 등 주요 10개 벤더군을 지원합니다.
- **공식 언인스톨러 우선 + 한 줄 정리**: 먼저 등록된 공식 제거 프로그램을 실행하고, 남은 브라우저 브리지 · 자동 시작 · 빈/잔여 폴더 · 벤더 키도 안전 경계 안에서 함께 정리합니다. 터미널 `ktc clean`은 기본으로 잔여물을 포함하며, `--keep-remnants`로 제외하거나 `--dry-run`으로 계획만 볼 수 있습니다.
- **완전 로컬 · 초경량**: Electron, WebView2, .NET, 외부 네트워크 요청 없이 732 KB 단일 파일로 바로 실행됩니다.
- **자동화 친화**: `--json` 출력, 종료 코드 분기(`0` 클린 / `2` 탐지 / `1` 오류), 외부 CDN 없는 단일 오프라인 HTML 리포트(`--html`)를 지원합니다.

## 설치

1. [GitHub Releases](https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest)에서 `ktc.exe`를 내려받습니다.
2. 원하는 폴더(예: `C:\Tools\ktc.exe`)에 두고 바로 실행합니다. (선택: PATH에 폴더를 추가하면 어디서나 `ktc`로 호출할 수 있습니다.)

무결성을 확인하려면 같은 릴리스의 `SHA256SUMS.txt`와 비교하세요.

```powershell
Get-FileHash .\ktc.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

## 빠른 시작

```powershell
# 1. 현재 PC 스캔 (무권한 · 읽기 전용)
ktc scan

# 2. 계획 확인 후 바로 정리 (잔여 폴더·레지스트리 포함, y 입력 시에만 실행, 필요 시 UAC 승격)
ktc clean

# 3. 계획만 미리보기 (변경 없음; 비터미널·--json도 동일)
ktc clean --dry-run

# 4. 잔여물은 남기고 프로그램·프로세스·서비스만 정리
ktc clean --keep-remnants

# 5. 기존 자동화 방식 (명시적 --apply; 잔여물 포함 시 --prune-remnants 추가)
ktc clean --apply --yes --prune-remnants --elevate
```

인자 없이 `ktc.exe`를 탐색기에서 더블클릭하면 도움말을 표시한 뒤 바로 닫히지 않도록 `Enter` 입력을 기다립니다.

## 활용 예시

### 특정 앱만 골라 지우거나 영구 제외하기

```powershell
# 특정 ID만 정리 (터미널 확인 후 잔여물까지 포함)
ktc clean --only ahnlab-astx,raon-touchen-nxkey

# 특정 ID는 빼고 정리
ktc clean --exclude wizvera-veraport

# 자동화 스크립트에서 확인 없이 특정 ID만 제거(기존 동작 유지)
ktc clean --apply --yes --only ahnlab-astx --prune-remnants

# 앞으로 스캔·정리에서 계속 제외할 항목 등록
ktc ignore add wizvera-veraport
ktc ignore list
ktc ignore remove wizvera-veraport
```

### 오프라인 HTML 리포트 & JSON 자동화

```powershell
# 외부 요청 없는 단일 HTML 리포트 저장
ktc scan --html "$env:TEMP\ktc-report.html"

# 스크립트 · 에이전트 연동용 JSON 출력
ktc scan --json

# 지원 시그니처 51종 전체 보기
ktc catalog
```

### TouchDeck · 배치 원클릭 연동

`ktc scan`은 탐지된 항목이 있으면 종료 코드 `2`, 깨끗하면 `0`을 반환합니다.

```powershell
# 탐지된 항목이 있을 때만 오프라인 HTML 리포트 자동 열기
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"
```

## 세부 레퍼런스

<details>
<summary><strong>7계층 스캔 범위 · 오탐 보호 기준</strong></summary>

| 계층 | 검사 대상 | 비고 |
|---|---|---|
| 1. 설치 프로그램 | `HKLM` · `WOW6432Node` · `HKCU` `Uninstall` | 표시명 · 버전 · 공식 제거 명령 |
| 2. 실행 프로세스 | 실행 중 프로세스 및 WorkingSet RAM | 점유 메모리 합계 산출 |
| 3. Windows 서비스 | 등록 서비스 상태 · 시작 유형 | 실행 중 · 자동 시작 여부 |
| 4. 자동 시작 | `Run` · `RunOnce` · Startup 폴더 | 실행 파일 부재 잔여 키 포함 |
| 5. 브라우저 브리지 | Chrome · Edge · Whale · Brave `NativeMessagingHosts` | 단일 시그니처 귀속 |
| 6. 벤더 잔여 폴더 | `Program Files` · `Program Files (x86)` · `ProgramData` · `%LOCALAPPDATA%` | 심볼릭 링크/정션 제외, `ktc clean`(또는 `--apply --prune-remnants`) 시 삭제 (`--keep-remnants`로 제외) |
| 7. 벤더 레지스트리 | `HKLM/HKCU\SOFTWARE` · `WOW6432Node` 허용 키 | `ktc clean`(또는 `--apply --prune-remnants`) 시 삭제 (`--keep-remnants`로 제외) |

- **보호 대상**: `V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint` 등 일반 백신 본체와 `AhnLab` 루트, 한컴오피스, Visual Studio, Windows Defender는 탐지 · 삭제 대상에서 제외합니다.
- **AhnLab 허용 하위 경로**: `AhnLab\Safe Transaction`, `AhnLab\ASP\Safe Transaction`, `AhnLab\Online Security`만 검사합니다.

</details>

<details>
<summary><strong>종료 코드 · 커스텀 규칙 설정 파일</strong></summary>

| 명령 | 종료 코드 | 의미 |
|---|---:|---|
| `ktc scan` | `0` | 클린 (탐지 0건) |
| `ktc scan` | `2` | 1건 이상 탐지 |
| `ktc scan` / `clean` | `1` | 실행 오류 또는 비관리자 권한 차단 |
| `ktc clean` (비터미널 · `--json` · `--dry-run`) | `0` | 정리 계획 출력 완료 (변경 없음) |
| `ktc clean` (터미널 확인) | `0` | 정리 완료, 대상 없음, 또는 사용자 취소 |
| `ktc clean` (승격 후 계획 불일치) | `1` | 승격 전후 목록이 달라 삭제 중단 및 변경 목록 재출력 |

기본 설정 경로는 `%LOCALAPPDATA%\KTrashCleaner\config.json`이며 `--config <PATH>` 또는 `KTC_CONFIG` 환경 변수로 바꿀 수 있습니다.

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
<summary><strong>기존 대안과의 비교</strong></summary>

| 도구 | 환경 | 방식 | 강점 |
|---|---|---|---|
| 구라제거기 | Windows | GUI | 클릭 한 번으로 익숙하게 사용 가능 |
| `gura-remover-mac` | macOS | CLI | macOS용 오픈소스 CLI · 백업 지원 |
| **K-Trash Cleaner (`ktc`)** | Windows | Rust 단일 CLI | 무설치 0.1초 7계층 스캔 · JSON/종료 코드 자동화 · 오프라인 HTML 리포트 |

</details>

## 소스에서 빌드

Rust(Windows MSVC 툴체인)가 설치되어 있으면 바로 빌드할 수 있습니다.

```powershell
cargo test
cargo build --release
# 결과물: target\release\ktc.exe
```

## 라이선스

[MIT License](LICENSE)
