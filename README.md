<p align="left">
  <img src="assets/icon-256.png" alt="K-Trash Cleaner 아이콘" width="72" height="72">
</p>

# K-Trash Cleaner (ktc)

Windows 한국 은행 · 공공기관 보안 프로그램 7계층 스캔 · 안전 정리 단일 실행 CLI

[English README](README.en.md)

## 개요

| 항목 | 사양 |
|---|---|
| 실행 파일 | `dist/ktc.exe` 단일 콘솔 바이너리(멀티사이즈 아이콘 포함) |
| 무결성 파일 | `dist/SHA256SUMS.txt` SHA-256 체크섬 |
| 내장 시그니처 | 51종(10개 주요 벤더군 · 7개 분류) |
| 스캔 권한 | 일반 권한(무권한 · 읽기 전용) |
| 기본 정리 모드 | Dry-run(시스템 미변경) |
| 잔여물 정리 | `--prune-remnants` 지정 시에만 수행(기본 OFF) |
| 오탐 방지 | V3 백신 본체 · `AhnLab` 루트 · 한컴오피스 · 단어 경계 매칭 제외 |
| 리포트 형식 | 터미널 표 · JSON · 완전 오프라인 단일 HTML |
| 외부 의존성 | 네트워크 · Electron · WebView2 · .NET · CDN 미사용 |

## 기존 대안 비교

| 도구 | 환경 | 방식 | 스캔 계층 | 자동화/종료 코드 | 오프라인 HTML |
|---|---|---|---|---|---|
| 구라제거기 | Windows | GUI 수동 선택 | 설치 항목 · 일부 잔여물 | 미지원 | 미지원 |
| `gura-remover-mac` | macOS | CLI | macOS 대상 | macOS 전용 | 미지원 |
| `ikillyou.bat` | Windows | 배치 강제 종료 | 프로세스 중심 | 제한적 | 미지원 |
| K-Trash Cleaner (ktc) | Windows | Rust 단일 CLI | 7계층 통합 | JSON · `0`/`2`/`1` | 내장(외부 요청 0건) |

## 7계층 스캔 범위

| 계층 | 조회 경로 | 수집 항목 |
|---|---|---|
| 1. 설치 프로그램 | `HKLM` · `HKLM\WOW6432Node` · `HKCU` `Uninstall` | 표시명 · 게시자 · 버전 · 설치일 · 제거 명령 |
| 2. 실행 프로세스 | `CreateToolhelp32Snapshot` · `K32GetProcessMemoryInfo` | PID · 이미지명 · WorkingSet RAM |
| 3. Windows 서비스 | `EnumServicesStatusExW` · `QueryServiceConfigW` | 서비스명 · 표시명 · 상태 · 시작 유형 |
| 4. 자동 시작 | `HKLM`/`HKCU` `Run` · `RunOnce` · Startup 폴더 | 항목명 · 실행 경로 · 위치 |
| 5. 브라우저 브리지 | Chrome · Edge · Whale · Brave `NativeMessagingHosts` | 브라우저 · 호스트명 · 매니페스트 경로 |
| 6. 벤더 잔여 폴더 | `ProgramFiles` · `ProgramFiles(x86)` · `ProgramData` · `LOCALAPPDATA` | 경로 · 파일 수 · 총 크기(MB) · 빈 폴더/상한 도달 여부 |
| 7. 벤더 레지스트리 | `HKLM\SOFTWARE` · `HKLM\SOFTWARE\WOW6432Node` · `HKCU\SOFTWARE` | 키 경로 · 하위 키 수 · 값 수 |

## 실전 검증 · 안전 경계

| 항목 | 적용 규칙 | 기대 효과 |
|---|---|---|
| 브리지 중복 귀속 방지 | 호스트명 매칭 > 매니페스트 경로 매칭 > 긴 패턴 순 단일 시그니처 1곳 귀속 | `kr.co.raon.touchenex` 이중 탐지 제거 |
| 정리 계획 중복 제거 | 계획 전체 기준 동일 레지스트리 키/값/경로 1회만 포함 | 중복 삭제 액션 차단 |
| 이미 제거된 대상 처리 | Win32 `ERROR_FILE_NOT_FOUND(2)` · `ERROR_PATH_NOT_FOUND(3)` · 파일 `NotFound` 반환 시 `ok: true`("이미 제거됨") | 선행 언인스톨러가 먼저 지운 잔여물 오경보 방지 |
| 비표준 종료 코드 보정 | `clean --apply` 후 `after_scan`에서 대상 `Uninstall` 키 소멸 확인 시 `ok: true`("제거 확인 (비표준 종료 코드 N)") | `CKSetup32.exe` 등 코드 `1` 정상 제거 오판 보정 |
| 잔여 폴더 안전 경계 | 알려진 기준 루트 하위 · 허용 K-보안 상대 경로 · 비리파스 포인트(정션/심볼릭 링크) 3중 검증 | `AhnLab` 루트 · `V3*` · `Hancom` · 외부 링크 삭제 하드 차단 |
| 잔여 폴더 순회 상한 | 깊이 `8` · 항목 `5,000` 상한 및 리파스 포인트 미추적 | 과도한 디스크 순회 · 루프 차단 |
| 벤더 레지스트리 안전 경계 | 빈 경로 · `SOFTWARE` 루트 · `AhnLab` 루트 · `V3*` · 비허용 하이브 코드 레벨 하드 차단 | 허용된 K-보안 전용 키 외 삭제 불가 |
| 자동 시작/잔여물 상세 출력 | `scan` 기본 표 하위 `- 자동:` · `- 폴더:` · `- 레지스트리:` 줄 출력 | 숨은 잔여물 즉시 식별 |

- `AhnLab` 계열은 6·7계층에서 `AhnLab\ASP\Safe Transaction`, `AhnLab\Safe Transaction`, `AhnLab\Online Security` 하위 경로만 허용하며 `AhnLab` 루트와 `V3*`는 절대 매칭하지 않음
- `Hancom` 루트도 6·7계층 대상에서 제외하고 `SoftForum` · `YettieSoft` 전용 경로만 검사함
- `clean --apply`의 비표준 종료 코드 보정은 실제 `Uninstall` 키가 `after_scan`에 남아 있으면 `ok: false`를 그대로 유지함

## 종료 코드 규약

| 명령 | 코드 | 의미 |
|---|---|---|
| `scan` | `0` | 탐지 0건(클린) |
| `scan` | `2` | 1건 이상 탐지 |
| `scan` | `1` | 실행 오류 |
| `clean` (Dry-run) | `0` | 계획 출력 완료 |
| `clean --apply` | `1` | 비관리자 권한 차단(`--elevate` 미지정 시) 또는 오류 |

## 시그니처 분류

| 분류 코드 | 한국어 명칭 | 포함 대표 제품 |
|---|---|---|
| `keyboard_security` | 키보드 보안 | TouchEn nxKey · nProtect KeyCrypt · AhnLab E2E · SCKeyboard |
| `integrated_security` | 통합 보안 | AhnLab ASTx · AOS · nProtect Online Security · XecureWeb |
| `certificate` | 공동인증 | AnySign4PC · VestCert · Delfino · KeySharp · MagicLine4NX · UniCRS |
| `firewall` | 방화벽 | TouchEn nxFirewall · nProtect Netizen · INISAFE SFilter |
| `document_security` | 문서 보안 | ePageSafer · ContentSafer · MaWebSAFER · EPSBroker · WebDRM |
| `endpoint_collector` | 단말 수집 | IPinside LWS · IPinside Agent |
| `browser_bridge` | 브라우저 브리지 | VeraPort · Wizvera Process Manager · CrossEX · TouchEn EX |

- `V3 Lite`, `V3 Internet Security`, `V3 365`, `V3 Endpoint`, `V3 Net`, `V3 Zip` 일반 백신 본체는 제외 규칙으로 탐지 대상에서 제외함
- 한컴오피스 본체, `Visual Studio`, `Windows Defender`는 전역 제외 규칙으로 보호함

## 설치 · 무결성 확인

- 별도 설치 없이 `dist/ktc.exe`를 원하는 경로(예: `C:\Tools\ktc.exe`)에 복사해 단독 실행함
- 내려받은 파일의 SHA-256 해시는 `dist/SHA256SUMS.txt` 값과 비교함

```powershell
Get-FileHash .\dist\ktc.exe -Algorithm SHA256
Get-Content .\dist\SHA256SUMS.txt
```

## 사용 방법

- `clean` 명령은 기본 Dry-run으로 동작하며 `--apply`를 명시하지 않으면 레지스트리 · 서비스 · 프로세스 · 폴더를 변경하지 않음
- `--apply`는 관리자 권한을 요구함. 일반 권한에서 실행하면 오류 코드 `1`을 반환하며, `--elevate` 지정 시 UAC 승격 재실행을 요청함
- `--prune-remnants`는 기본 OFF임. 지정한 경우에만 언인스톨러 실행 뒤 `NativeMessagingHosts`, `Run`, Startup, 허용된 6계층 잔여 폴더, 허용된 7계층 벤더 레지스트리 키를 삭제함

```powershell
# 권한 · 7계층 스캔 가능 여부 · 설정 상태 확인
.\dist\ktc.exe doctor
.\dist\ktc.exe doctor --json

# 카탈로그 조회
.\dist\ktc.exe catalog
.\dist\ktc.exe catalog --category keyboard_security --json

# 7계층 읽기 전용 스캔
.\dist\ktc.exe scan
.\dist\ktc.exe scan --json
.\dist\ktc.exe scan --html "$env:TEMP\ktc-report.html"
.\dist\ktc.exe scan --include-ignored

# 정리 계획 확인 (Dry-run)
.\dist\ktc.exe clean
.\dist\ktc.exe clean --only ahnlab-astx,wizvera-veraport --json

# 실제 정리 실행 (관리자 권한 필요)
.\dist\ktc.exe clean --apply --only ahnlab-astx
.\dist\ktc.exe clean --apply --exclude wizvera-veraport --yes --elevate
.\dist\ktc.exe clean --apply --prune-remnants

# 제외 목록 관리
.\dist\ktc.exe ignore list
.\dist\ktc.exe ignore add wizvera-veraport
.\dist\ktc.exe ignore remove wizvera-veraport
```

## 설정 파일

- 기본 경로는 `%LOCALAPPDATA%\KTrashCleaner\config.json`임
- `--config <PATH>` 옵션 또는 `KTC_CONFIG` 환경 변수로 경로를 재정의함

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

## 언인스톨러 처리 규칙

| 입력 형식 | 처리 결과 |
|---|---|
| `QuietUninstallString` | 최우선 사용 |
| `MsiExec.exe /I{GUID}` | `msiexec.exe /x {GUID} /qn /norestart` 자동 변환 |
| `MsiExec.exe /X{GUID}`(무인 인자 없음) | `/qn /norestart` 자동 보강 |
| Inno Setup(`uninsNNN.exe`) | `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` 누락 인자 보강 |
| InstallShield(`isuninst.exe`) | `-a` 누락 인자 보강 |
| 미식별 언인스톨러 | 원본 `UninstallString` 그대로 실행 |
| 비정상 종료 코드 반환 | `after_scan`에서 대상 `Uninstall` 키 소멸 시 `ok: true` 보정 |

## TouchDeck 1타일 등록 예시

- 스캔 타일: 종료 코드 `2` 탐지 시에만 오프라인 HTML 리포트를 생성해 브라우저로 염
- 정리 타일: Dry-run 계획을 먼저 확인하는 용도로 등록하거나, 명시 승인 후 `--apply --elevate`로 실행함

```powershell
# 타일 1: 7계층 스캔 후 탐지 시 오프라인 리포트 열기
powershell -NoProfile -Command "& 'C:\Tools\ktc.exe' scan --html '$env:TEMP\ktc.html'; if ($LASTEXITCODE -eq 2) { Start-Process '$env:TEMP\ktc.html' }"

# 타일 2: Dry-run 정리 계획 확인
powershell -NoProfile -NoExit -Command "& 'C:\Tools\ktc.exe' clean"
```

## 빌드 · 테스트

- Release 프로필: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`
- 사용 크레이트: `clap`(builder), `serde`, `serde_json`, `windows-sys`, `embed-resource`(build)

```powershell
# 아이콘 재생성 (Pillow 필요)
python scripts/gen_icon.py

# 단위 테스트 · 릴리스 빌드
cargo test --offline
cargo build --release --offline
```
