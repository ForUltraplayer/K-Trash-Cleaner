<p align="center">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner" width="96" height="96">
</p>

<h1 align="center">K-Trash Cleaner (ktc)</h1>

<p align="center">
  <strong>국내 은행 · 공공기관 보안 프로그램과 잔여 흔적을 찾고 정리하는 Windows 단일 CLI</strong>
</p>

<p align="center">
  <a href="https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest"><img src="https://img.shields.io/github/v/release/ForUltraplayer/K-Trash-Cleaner?label=Release&color=22c55e" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/Language-Rust-orange" alt="Rust">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License"></a>
</p>

<p align="center">
  한국어 · <a href="README.en.md">English</a><br>
  <a href="#설치">설치</a> ·
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#활용-예시">활용 예시</a> ·
  <a href="#세부-레퍼런스">세부 레퍼런스</a> ·
  <a href="#소스에서-빌드">빌드</a>
</p>

---

은행 · 국세청 · 정부24 등을 이용한 뒤 PC에 남는 키보드 보안, 공동인증서 중계, 방화벽, 문서 보안 모듈과 잔여 폴더 · 레지스트리 · 브라우저 브리지를 **단일 실행 파일(`ktc.exe`, 약 751 KB)** 하나로 점검하고 정리합니다.

```powershell
# 1. 검사만 하기 (아무것도 바꾸지 않음)
ktc scan

# 2. 목록을 보고 y를 누르면 정리하기
ktc clean
```

터미널에서 `ktc clean`을 실행하면 아래처럼 실제 삭제 목록을 먼저 보여 주고, `y`를 입력했을 때만 정리합니다. (아래 본문은 시험용 Windows PC에서 확인한 실제 출력이며, 엔터 · 다른 글자 · 입력 끝은 취소됩니다.)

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
> `ktc scan`은 아무것도 바꾸지 않습니다. `ktc clean`으로 지운 항목은 되돌릴 수 없으며, 설치된 보안 프로그램이 있으면 서비스 · 프로세스 중단과 공식 제거 프로그램 실행까지 진행합니다. 정리 뒤 다음에 은행 · 공공기관 사이트를 이용할 때 보안 모듈을 다시 설치해야 할 수 있습니다. 일반 백신(`V3 Lite` 등) · 한컴오피스 · Windows Defender는 건드리지 않습니다.

## 설치

1. [GitHub Releases](https://github.com/ForUltraplayer/K-Trash-Cleaner/releases/latest)에서 `ktc.exe`를 내려받습니다.
2. 원하는 폴더(예: `C:\Tools\ktc.exe`)에 둡니다.

어느 폴더에서나 `ktc`로 실행하려면 사용자 `Path`에 폴더를 추가합니다.

1. Windows 시작 메뉴에서 **`계정의 환경 변수 편집`**을 검색해 엽니다.
2. 위쪽 **사용자 변수** 목록에서 `Path`를 선택하고 **편집**을 누릅니다.
3. **새로 만들기**를 눌러 `C:\Tools`처럼 `ktc.exe`를 둔 폴더 경로를 추가합니다.
4. **확인**을 눌러 모든 창을 닫습니다.
5. **열려 있던 터미널을 닫고 새 터미널을 엽니다.** (기존 터미널에는 바뀐 `Path`가 반영되지 않습니다.)

내려받은 파일의 무결성은 같은 릴리스의 `SHA256SUMS.txt`와 대조해 확인할 수 있습니다.

```powershell
Get-FileHash .\ktc.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

## 빠른 시작

```powershell
# 현재 PC 스캔 (무권한 · 읽기 전용)
ktc scan

# 목록 확인 후 정리 (잔여 폴더 · 레지스트리 포함, y 입력 시에만 실행)
ktc clean

# 계획만 미리보기 (변경 없음)
ktc clean --dry-run

# 잔여 흔적은 남기고 설치된 프로그램 · 프로세스 · 서비스만 정리
ktc clean --keep-remnants
```

인자 없이 `ktc.exe`를 탐색기에서 더블클릭하면 도움말을 보여 준 뒤 창이 바로 닫히지 않도록 `Enter` 입력을 기다립니다.

## 활용 예시

### 특정 앱만 골라 정리하거나 영구 제외하기

```powershell
# 특정 ID만 정리
ktc clean --only ahnlab-astx,raon-touchen-nxkey

# 특정 ID는 빼고 정리
ktc clean --exclude wizvera-veraport

# 앞으로 스캔 · 정리에서 계속 제외할 항목 관리
ktc ignore add wizvera-veraport
ktc ignore list
ktc ignore remove wizvera-veraport
```

### 오프라인 HTML 리포트 · JSON · 카탈로그 조회

```powershell
# 외부 요청 없는 단일 HTML 리포트 저장
ktc scan --html "$env:TEMP\ktc-report.html"

# 스크립트 · 에이전트 연동용 JSON 출력
ktc scan --json

# 내장 시그니처 51종 전체 보기
ktc catalog
```

### 스크립트 · 자동화 실행 (기존 `--apply` 방식 유지)

자동화 스크립트에서 쓰는 긴 옵션은 기존 v0.1.0과 같은 의미로 동작합니다.

```powershell
# 확인 없이 공식 제거 + 잔여 흔적 정리 + 필요 시 UAC 승격
ktc clean --apply --yes --prune-remnants --elevate

# 확인 없이 특정 ID만 잔여 흔적까지 정리
ktc clean --apply --yes --only ahnlab-astx --prune-remnants
```

### TouchDeck · 배치 런처 연동

`ktc scan`은 탐지 항목이 있으면 종료 코드 `2`, 깨끗하면 `0`을 반환합니다.

```powershell
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"
```

## 세부 레퍼런스

<details>
<summary><strong>7계층 스캔 범위 · 보호 대상</strong></summary>

내장 시그니처 **51종**(AhnLab ASTx/AOS/E2E, nProtect NOS, TouchEn nxKey/nxWeb/nxFirewall, INISAFE, VeraPort, Delfino, AnySign4PC, MagicLine4NX, IPinside LWS, MarkAny 등)을 기준으로 아래 7계층을 검사합니다.

| 계층 | 검사 대상 | 비고 |
|---|---|---|
| 1. 설치 프로그램 | `HKLM` · `WOW6432Node` · `HKCU` `Uninstall` | 표시명 · 버전 · 공식 제거 명령 |
| 2. 실행 프로세스 | 실행 중 프로세스 및 WorkingSet RAM · 실행 경로 | 점유 메모리 합계 산출 |
| 3. Windows 서비스 | 등록 서비스 상태 · 시작 유형 | 실행 중 · 자동 시작 여부 |
| 4. 자동 시작 | `Run` · `RunOnce` · Startup 폴더 | 실행 파일 부재 잔여 키 포함 |
| 5. 브라우저 브리지 | Chrome · Edge · Whale · Brave `NativeMessagingHosts` | 단일 시그니처 귀속 |
| 6. 벤더 잔여 폴더 | `Program Files` · `Program Files (x86)` · `ProgramData` · `%LOCALAPPDATA%` | 심볼릭 링크 · 정션 제외, 내장 허용 목록만 대상 |
| 7. 벤더 레지스트리 | `HKLM/HKCU\SOFTWARE` · `WOW6432Node` 허용 키 | 내장 허용 목록만 대상 |

- **보호 대상**: `V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint` 등 일반 백신 본체와 `AhnLab` 루트, 한컴오피스, Visual Studio, Windows Defender는 탐지 · 삭제 대상에서 제외합니다.
- **AhnLab 허용 하위 경로**: `AhnLab\Safe Transaction`, `AhnLab\ASP\Safe Transaction`, `AhnLab\Online Security`만 검사합니다.

</details>

<details>
<summary><strong>안전 실행 · 관리자 승격 검증</strong></summary>

- **비터미널 · `--json` · `--dry-run`**: 표준 입력이나 출력이 터미널이 아니거나 `--json` · `--dry-run`을 지정하면 계획만 출력하고 아무것도 바꾸지 않습니다.
- **확인 질문**: 실제 수행할 작업(서비스 정지, 프로세스 종료, 프로그램 제거, 잔여 폴더 · 레지스트리 · 자동 시작 삭제) 중 0건이 아닌 항목만 모아 한 줄로 묻고, `y` 입력 시에만 진행합니다.
- **승격 후 계획 재검증**: 관리자 권한이 필요해 UAC로 다시 실행할 때는 승인한 계획의 SHA-256 해시를 넘겨 승격 창에서 두 번 묻지 않습니다. 실행 파일 이름과 경로가 같은 프로세스의 PID만 바뀐 경우는 같은 계획으로 보며, 그 외 목록이 달라지면 아무것도 삭제하지 않고 달라진 항목(`+` · `-`)과 재실행 안내를 원래 창에 돌려줍니다(종료 코드 `1`).
- **결과 중계 및 창 대기**: 승격 창은 결과와 종료 코드를 원래 창으로 반환하며, 대화형 승격 창은 작업 뒤 `Enter` 입력을 기다려 바로 닫히지 않게 합니다.
- **종료 후 제외 옵션**: `ktc clean`은 기본으로 잔여 흔적까지 포함하고 `--keep-remnants`로 제외합니다. `--apply`는 기존 자동화 호환을 위해 기본으로 잔여 흔적을 제외하며 `--prune-remnants`를 붙였을 때만 함께 지웁니다.

</details>

<details>
<summary><strong>종료 코드 · 사용자 정의 규칙 설정 파일</strong></summary>

| 명령 | 종료 코드 | 의미 |
|---|---:|---|
| `ktc scan` | `0` | 클린 (탐지 0건) |
| `ktc scan` | `2` | 1건 이상 탐지 |
| `ktc scan` / `clean` | `1` | 실행 오류 또는 비관리자 권한 차단 |
| `ktc clean` (비터미널 · `--json` · `--dry-run`) | `0` | 정리 계획 출력 완료 (변경 없음) |
| `ktc clean` (터미널 확인) | `0` | 정리 완료, 대상 없음, 또는 사용자 취소 |
| `ktc clean` (승격 후 계획 불일치) | `1` | 승격 전후 목록이 달라 삭제 중단 및 변경 항목 안내 |

기본 설정 경로는 `%LOCALAPPDATA%\KTrashCleaner\config.json`이며 `--config <PATH>` 또는 `KTC_CONFIG` 환경 변수로 바꿀 수 있습니다.

> **사용자 정의 규칙 범위**: `folder_paths`와 `vendor_registry_paths`는 **내장 허용 목록에 있는 벤더 경로만** 적용됩니다. 일반 권한으로 바꿀 수 있는 설정 파일에 다른 회사의 폴더나 레지스트리 키(예: `Valve`, `Discord`)를 적어도 스캔 · 삭제 대상이 되지 않습니다.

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
| **K-Trash Cleaner (`ktc`)** | Windows | Rust 단일 CLI | 무설치 단일 실행 파일(약 751 KB) · 7계층 통합 스캔 · JSON/종료 코드 자동화 · 오프라인 HTML 리포트 |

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
