//! @file src/report.rs
//! @brief 외부 리소스 0개 완전 오프라인 단일 HTML 리포트 생성기

use crate::scanner::ScanReport;
use std::fmt::Write as _;

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_html_report(report: &ScanReport) -> String {
    let status_class = if report.detected.is_empty() {
        "badge-clean"
    } else {
        "badge-found"
    };
    let status_text = if report.detected.is_empty() {
        "탐지 0건 · 클린"
    } else {
        "정리 대상 탐지"
    };
    let priv_text = if report.elevated {
        "관리자 권한"
    } else {
        "일반 권한"
    };

    let mut layer_chips = String::new();
    for layer in &report.layers {
        let state_cls = if layer.ok { "chip-ok" } else { "chip-warn" };
        let state_txt = if layer.ok { "정상" } else { "오류" };
        let _ = write!(
            layer_chips,
            r#"<div class="layer-chip {state_cls}"><span class="chip-name">{}</span><span class="chip-meta">{state_txt} · {}건</span></div>"#,
            escape_html(&layer.label),
            layer.scanned_count
        );
    }

    let mut rows_html = String::new();
    for app in &report.detected {
        let installed_txt = if app.installed.is_empty() {
            "—".to_string()
        } else {
            app.installed
                .iter()
                .map(|i| {
                    if i.display_version.is_empty() {
                        escape_html(&i.display_name)
                    } else {
                        format!(
                            "{} ({})",
                            escape_html(&i.display_name),
                            escape_html(&i.display_version)
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let proc_txt = if app.processes.is_empty() {
            "—".to_string()
        } else {
            app.processes
                .iter()
                .map(|p| {
                    format!(
                        "{} (PID {}, {:.2} MB)",
                        escape_html(&p.image_name),
                        p.pid,
                        p.working_set_mb
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let svc_txt = if app.services.is_empty() {
            "—".to_string()
        } else {
            app.services
                .iter()
                .map(|s| {
                    format!(
                        "{} [{}/{}]",
                        escape_html(&s.name),
                        escape_html(&s.state),
                        escape_html(&s.start_type)
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let startup_txt = if app.startup_entries.is_empty() {
            "—".to_string()
        } else {
            app.startup_entries
                .iter()
                .map(|st| format!("{} ({})", escape_html(&st.name), escape_html(&st.location)))
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let nh_txt = if app.native_hosts.is_empty() {
            "—".to_string()
        } else {
            app.native_hosts
                .iter()
                .map(|nh| {
                    format!(
                        "{}: {}",
                        escape_html(&nh.browser),
                        escape_html(&nh.host_name)
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let folder_txt = if app.disk_folders.is_empty() {
            "—".to_string()
        } else {
            app.disk_folders
                .iter()
                .map(|f| {
                    let mut flags = String::new();
                    if f.is_empty {
                        flags.push_str(", 빈 폴더");
                    }
                    if f.truncated {
                        flags.push_str(", 상한 도달");
                    }
                    format!(
                        "{} ({}개 파일, {:.2} MB{})",
                        escape_html(&f.path),
                        f.file_count,
                        f.total_mb,
                        flags
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let vreg_txt = if app.vendor_registry.is_empty() {
            "—".to_string()
        } else {
            app.vendor_registry
                .iter()
                .map(|vr| {
                    format!(
                        "{} (하위 {}개, 값 {}개)",
                        escape_html(&vr.registry_key),
                        vr.subkey_count,
                        vr.value_count
                    )
                })
                .collect::<Vec<_>>()
                .join("<br>")
        };

        let ignore_tag = if app.ignored {
            r#" <span class="tag-muted">제외</span>"#
        } else {
            ""
        };

        let _ = write!(
            rows_html,
            r#"<tr>
  <th scope="row">
    <div class="app-name">{name}{ignore_tag}</div>
    <div class="app-meta">{vendor} · {category} · <code>{id}</code></div>
  </th>
  <td>{installed_txt}</td>
  <td>{proc_txt}</td>
  <td>{svc_txt}</td>
  <td>{startup_txt}</td>
  <td>{nh_txt}</td>
  <td>{folder_txt}</td>
  <td>{vreg_txt}</td>
  <td class="num">{ram:.2} MB</td>
</tr>
"#,
            name = escape_html(&app.name),
            vendor = escape_html(&app.vendor),
            category = escape_html(&app.category_label),
            id = escape_html(&app.id),
            ram = app.total_ram_mb,
        );
    }

    let table_section = if report.detected.is_empty() {
        r#"<div class="empty-state">탐지 항목 없음 · 7계층 스캔 정상</div>"#.to_string()
    } else {
        format!(
            r#"<div tabindex="0" role="region" aria-labelledby="detected-table-caption" class="table-wrapper">
  <table>
    <caption id="detected-table-caption">탐지 프로그램 7계층 흔적</caption>
    <thead>
      <tr>
        <th scope="col">프로그램</th>
        <th scope="col">설치 정보</th>
        <th scope="col">실행 프로세스</th>
        <th scope="col">서비스</th>
        <th scope="col">자동 시작</th>
        <th scope="col">NativeMessagingHosts</th>
        <th scope="col">잔여 폴더</th>
        <th scope="col">벤더 레지스트리</th>
        <th scope="col" class="num">점유 메모리</th>
      </tr>
    </thead>
    <tbody>
{rows_html}    </tbody>
  </table>
</div>"#
        )
    };

    let clean_cmd = if report.detected.is_empty() {
        "ktc scan".to_string()
    } else {
        let ids: Vec<String> = report
            .detected
            .iter()
            .filter(|a| !a.ignored)
            .map(|a| a.id.clone())
            .collect();
        if ids.is_empty() {
            "ktc clean".to_string()
        } else {
            format!(
                "ktc clean\nktc clean --only {}\nktc clean --apply --only {} --prune-remnants",
                ids.join(","),
                ids.join(",")
            )
        }
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>K-Trash Cleaner (ktc) 스캔 리포트</title>
<style>
:root {{
  color-scheme: light dark;
  --bg-light: #f4f6f9;
  --bg-dark: #0f141b;
  --surface-light: #ffffff;
  --surface-dark: #18202b;
  --surface-alt-light: #eef2f6;
  --surface-alt-dark: #202a38;
  --border-light: #d5dce6;
  --border-dark: #303d4f;
  --text-light: #17202b;
  --text-dark: #e6ecf5;
  --muted-light: #526071;
  --muted-dark: #9fb0c3;
  --accent-light: #1d4ed8;
  --accent-dark: #60a5fa;
  --ok-bg-light: #dcfce7;
  --ok-bg-dark: #143625;
  --ok-fg-light: #166534;
  --ok-fg-dark: #86efac;
  --warn-bg-light: #fee2e2;
  --warn-bg-dark: #3f1c20;
  --warn-fg-light: #991b1b;
  --warn-fg-dark: #fca5a5;
  --code-bg-light: #0f172a;
  --code-bg-dark: #0b1016;
  --code-fg-light: #e2e8f0;
  --code-fg-dark: #dbeafe;

  --bg: var(--bg-light);
  --surface: var(--surface-light);
  --surface-alt: var(--surface-alt-light);
  --border: var(--border-light);
  --text: var(--text-light);
  --muted: var(--muted-light);
  --accent: var(--accent-light);
  --ok-bg: var(--ok-bg-light);
  --ok-fg: var(--ok-fg-light);
  --warn-bg: var(--warn-bg-light);
  --warn-fg: var(--warn-fg-light);
  --code-bg: var(--code-bg-light);
  --code-fg: var(--code-fg-light);
}}

@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: var(--bg-dark);
    --surface: var(--surface-dark);
    --surface-alt: var(--surface-alt-dark);
    --border: var(--border-dark);
    --text: var(--text-dark);
    --muted: var(--muted-dark);
    --accent: var(--accent-dark);
    --ok-bg: var(--ok-bg-dark);
    --ok-fg: var(--ok-fg-dark);
    --warn-bg: var(--warn-bg-dark);
    --warn-fg: var(--warn-fg-dark);
    --code-bg: var(--code-bg-dark);
    --code-fg: var(--code-fg-dark);
  }}
}}

@supports (color: light-dark(white, black)) {{
  :root {{
    --bg: light-dark(var(--bg-light), var(--bg-dark));
    --surface: light-dark(var(--surface-light), var(--surface-dark));
    --surface-alt: light-dark(var(--surface-alt-light), var(--surface-alt-dark));
    --border: light-dark(var(--border-light), var(--border-dark));
    --text: light-dark(var(--text-light), var(--text-dark));
    --muted: light-dark(var(--muted-light), var(--muted-dark));
    --accent: light-dark(var(--accent-light), var(--accent-dark));
    --ok-bg: light-dark(var(--ok-bg-light), var(--ok-bg-dark));
    --ok-fg: light-dark(var(--ok-fg-light), var(--ok-fg-dark));
    --warn-bg: light-dark(var(--warn-bg-light), var(--warn-bg-dark));
    --warn-fg: light-dark(var(--warn-fg-light), var(--warn-fg-dark));
    --code-bg: light-dark(var(--code-bg-light), var(--code-bg-dark));
    --code-fg: light-dark(var(--code-fg-light), var(--code-fg-dark));
  }}
}}

* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px 16px 48px;
  font-family: "Segoe UI", "Malgun Gothic", system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}}
main {{
  max-width: 1240px;
  margin: 0 auto;
  display: grid;
  gap: 16px;
}}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 16px 20px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
}}
h1 {{
  margin: 0;
  font-size: 1.35rem;
  letter-spacing: -0.01em;
}}
h2 {{
  margin: 0 0 10px;
  font-size: 1rem;
}}
.meta {{
  color: var(--muted);
  font-size: 0.85rem;
  margin-top: 2px;
}}
.badge {{
  display: inline-block;
  padding: 5px 12px;
  border-radius: 999px;
  font-size: 0.85rem;
  font-weight: 700;
}}
.badge-clean {{ background: var(--ok-bg); color: var(--ok-fg); }}
.badge-found {{ background: var(--warn-bg); color: var(--warn-fg); }}

.cards {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 12px;
}}
.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 16px;
}}
.card-label {{
  color: var(--muted);
  font-size: 0.8rem;
}}
.card-value {{
  font-size: 1.45rem;
  font-weight: 700;
  margin-top: 4px;
  font-variant-numeric: tabular-nums;
}}

.panel {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 20px;
}}
.layer-grid {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}}
.layer-chip {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 10px;
  border-radius: 8px;
  font-size: 0.82rem;
  border: 1px solid var(--border);
}}
.chip-ok {{ background: var(--ok-bg); color: var(--ok-fg); border-color: transparent; }}
.chip-warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: transparent; }}
.chip-name {{ font-weight: 600; }}

.table-wrapper {{
  overflow: auto;
  max-inline-size: 100%;
  max-block-size: min(640px, 75vh);
  container-type: inline-size;
  border: 1px solid var(--border);
  border-radius: 8px;
}}
table {{
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: 0.85rem;
  --label-2: "설치 정보";
  --label-3: "실행 프로세스";
  --label-4: "서비스";
  --label-5: "자동 시작";
  --label-6: "NativeMessagingHosts";
  --label-7: "잔여 폴더";
  --label-8: "벤더 레지스트리";
  --label-9: "점유 메모리";
}}
caption {{
  text-align: left;
  font-weight: 600;
  padding: 10px 12px;
  color: var(--muted);
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}}
thead {{
  position: sticky;
  inset-block-start: 0;
  z-index: 2;
}}
thead th {{
  background: var(--surface-alt);
  color: var(--text);
  font-weight: 700;
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}}
tbody th, tbody td {{
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
tbody th {{
  position: sticky;
  inset-inline-start: 0;
  z-index: 1;
  background: var(--surface);
  text-align: left;
  min-width: 190px;
}}
tbody tr:last-child th, tbody tr:last-child td {{
  border-bottom: none;
}}
.num {{ text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }}
.app-name {{ font-weight: 700; }}
.app-meta {{ font-size: 0.78rem; color: var(--muted); font-weight: 400; margin-top: 2px; }}
.tag-muted {{
  display: inline-block;
  margin-left: 4px;
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 0.72rem;
  background: var(--surface-alt);
  color: var(--muted);
}}

@container (width < 720px) {{
  table, thead, tbody, tr, th, td {{
    display: block;
  }}
  thead {{
    display: none;
  }}
  tbody tr {{
    margin: 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  tbody th {{
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
    background: var(--surface-alt);
    border-bottom: 1px solid var(--border);
  }}
  tbody td {{
    text-align: left;
    border-bottom: 1px solid var(--border);
  }}
  td:nth-child(2)::before {{ content: var(--label-2) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(3)::before {{ content: var(--label-3) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(4)::before {{ content: var(--label-4) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(5)::before {{ content: var(--label-5) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(6)::before {{ content: var(--label-6) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(7)::before {{ content: var(--label-7) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(8)::before {{ content: var(--label-8) ": "; font-weight: 600; color: var(--muted); }}
  td:nth-child(9)::before {{ content: var(--label-9) ": "; font-weight: 600; color: var(--muted); }}
}}

.empty-state {{
  padding: 28px 16px;
  text-align: center;
  border: 1px dashed var(--border);
  border-radius: 8px;
  color: var(--ok-fg);
  background: var(--ok-bg);
  font-weight: 600;
}}
pre {{
  margin: 0;
  padding: 14px 16px;
  border-radius: 8px;
  background: var(--code-bg);
  color: var(--code-fg);
  font-family: "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 0.85rem;
  overflow-x: auto;
  user-select: all;
}}
footer {{
  color: var(--muted);
  font-size: 0.78rem;
  text-align: right;
}}
</style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>K-Trash Cleaner (ktc) 스캔 리포트</h1>
      <div class="meta">스캔 시각 {scanned_at} · {priv_text} · 외부 리소스 0개 오프라인</div>
    </div>
    <span class="badge {status_class}">{status_text}</span>
  </header>

  <section class="cards" aria-label="스캔 요약">
    <div class="card"><div class="card-label">탐지 프로그램</div><div class="card-value">{detected_apps}건</div></div>
    <div class="card"><div class="card-label">점유 메모리</div><div class="card-value">{ram_mb:.2} MB</div></div>
    <div class="card"><div class="card-label">실행 서비스</div><div class="card-value">{running_services}건</div></div>
    <div class="card"><div class="card-label">자동 시작</div><div class="card-value">{startup_entries}건</div></div>
    <div class="card"><div class="card-label">잔여 폴더</div><div class="card-value">{disk_folder_entries}건 · {disk_mb:.2} MB</div></div>
    <div class="card"><div class="card-label">벤더 레지스트리</div><div class="card-value">{vendor_registry_entries}건</div></div>
    <div class="card"><div class="card-label">스캔 시간</div><div class="card-value">{duration_ms} ms</div></div>
  </section>

  <section class="panel" aria-label="7계층 스캔 상태">
    <h2>7계층 스캔 상태</h2>
    <div class="layer-grid">{layer_chips}</div>
  </section>

  <section class="panel" aria-label="탐지 상세">
    {table_section}
  </section>

  <section class="panel" aria-label="정리 명령">
    <h2>정리 명령 (클릭 전체 선택)</h2>
    <pre>{clean_cmd}</pre>
  </section>

  <footer>K-Trash Cleaner (ktc) v{version} · exit 0=클린 / 2=탐지 / 1=오류</footer>
</main>
</body>
</html>
"#,
        scanned_at = escape_html(&report.scanned_at),
        priv_text = priv_text,
        status_class = status_class,
        status_text = status_text,
        detected_apps = report.summary.detected_apps,
        ram_mb = report.summary.total_ram_mb,
        running_services = report.summary.running_services,
        startup_entries = report.summary.startup_entries,
        disk_folder_entries = report.summary.disk_folder_entries,
        disk_mb = report.summary.total_disk_mb,
        vendor_registry_entries = report.summary.vendor_registry_entries,
        duration_ms = report.summary.duration_ms,
        layer_chips = layer_chips,
        table_section = table_section,
        clean_cmd = escape_html(&clean_cmd),
        version = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Category;
    use crate::scanner::{
        DetectedApp, DiskFolderEntry, InstalledEntry, LayerHealth, NativeHostEntry, ProcessEntry,
        ScanSummary, ServiceEntry, StartupEntry, VendorRegistryEntry,
    };

    #[test]
    fn html_report_escapes_xss_payloads_and_is_fully_offline() {
        let report = ScanReport {
            scanned_at: "2026-12-22 12:00:00".into(),
            elevated: false,
            layers: vec![LayerHealth {
                layer: "uninstall".into(),
                label: "설치 <script>alert(1)</script>".into(),
                ok: true,
                scanned_count: 1,
                error: None,
            }],
            summary: ScanSummary {
                detected_apps: 1,
                ignored_matches_hidden: 0,
                installed_entries: 1,
                process_entries: 1,
                running_services: 1,
                total_services: 1,
                startup_entries: 1,
                native_host_entries: 1,
                disk_folder_entries: 1,
                total_disk_bytes: 2 * 1024 * 1024,
                total_disk_mb: 2.0,
                vendor_registry_entries: 1,
                total_ram_bytes: 1024 * 1024,
                total_ram_mb: 1.0,
                duration_ms: 15,
            },
            detected: vec![DetectedApp {
                id: "xss\"-id".into(),
                name: "<img src=x onerror=alert(1)>".into(),
                vendor: "A&B 'Vendor'".into(),
                category: Category::BrowserBridge,
                category_label: "브라우저 브리지".into(),
                ignored: false,
                installed: vec![InstalledEntry {
                    display_name: "<script>bad()</script>".into(),
                    publisher: "Evil".into(),
                    display_version: "1.0<b>".into(),
                    install_date: "".into(),
                    quiet_uninstall_string: "".into(),
                    uninstall_string: "".into(),
                    registry_key: "HKLM\\key".into(),
                    root: "HKLM".into(),
                    view: "64".into(),
                }],
                processes: vec![ProcessEntry {
                    pid: 42,
                    image_name: "p<1>.exe".into(),
                    exe_path: String::new(),
                    working_set_bytes: 1024 * 1024,
                    working_set_mb: 1.0,
                }],
                services: vec![ServiceEntry {
                    name: "svc&name".into(),
                    display_name: "svc".into(),
                    state: "RUNNING".into(),
                    start_type: "AUTO_START".into(),
                    pid: 42,
                }],
                startup_entries: vec![StartupEntry {
                    kind: "registry".into(),
                    name: "run'item".into(),
                    command: "a.exe".into(),
                    location: "HKCU\\Run".into(),
                    root: "HKCU".into(),
                    view: "default".into(),
                    subkey: "Run".into(),
                }],
                native_hosts: vec![NativeHostEntry {
                    browser: "Chrome".into(),
                    host_name: "com.evil.<host>".into(),
                    manifest_path: "m.json".into(),
                    registry_key: "HKCU\\nmh".into(),
                    root: "HKCU".into(),
                    view: "default".into(),
                    subkey: "nmh".into(),
                }],
                disk_folders: vec![DiskFolderEntry {
                    path: "C:\\Program Files (x86)\\<Evil>".into(),
                    root_label: "ProgramFiles(x86)".into(),
                    relative_path: "RaonSecure".into(),
                    file_count: 2,
                    total_bytes: 2 * 1024 * 1024,
                    total_mb: 2.0,
                    is_empty: false,
                    truncated: false,
                }],
                vendor_registry: vec![VendorRegistryEntry {
                    vendor_key: "RaonSecure".into(),
                    registry_key: "HKLM\\SOFTWARE\\<RegKey>".into(),
                    root: "HKLM".into(),
                    view: "64".into(),
                    subkey: "SOFTWARE\\RaonSecure".into(),
                    subkey_count: 1,
                    value_count: 3,
                }],
                total_ram_bytes: 1024 * 1024,
                total_ram_mb: 1.0,
                total_disk_bytes: 2 * 1024 * 1024,
                total_disk_mb: 2.0,
                running_service_count: 1,
            }],
        };

        let html = render_html_report(&report);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("A&amp;B &#39;Vendor&#39;"));
        assert!(html.contains("xss&quot;-id"));
        assert!(html.contains("C:\\Program Files (x86)\\&lt;Evil&gt; (2개 파일, 2.00 MB)"));
        assert!(html.contains("HKLM\\SOFTWARE\\&lt;RegKey&gt; (하위 1개, 값 3개)"));
        assert!(html.contains("7계층 스캔 상태"));
        assert!(html.contains(r#"<meta name="color-scheme" content="light dark">"#));
        assert!(html.contains("color-scheme: light dark;"));
        assert!(html.contains("container-type: inline-size;"));
        assert!(html.contains("ktc clean --apply --only xss&quot;-id"));
        assert!(html.contains("<title>K-Trash Cleaner (ktc) 스캔 리포트</title>"));
        assert!(html.contains("<h1>K-Trash Cleaner (ktc) 스캔 리포트</h1>"));
        assert!(html.contains(&format!("K-Trash Cleaner (ktc) v{}", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn html_report_clean_state_renders_zero_findings() {
        let report = ScanReport {
            scanned_at: "2026-12-22 12:00:00".into(),
            elevated: false,
            layers: vec![],
            summary: ScanSummary {
                detected_apps: 0,
                ignored_matches_hidden: 0,
                installed_entries: 0,
                process_entries: 0,
                running_services: 0,
                total_services: 0,
                startup_entries: 0,
                native_host_entries: 0,
                disk_folder_entries: 0,
                total_disk_bytes: 0,
                total_disk_mb: 0.0,
                vendor_registry_entries: 0,
                total_ram_bytes: 0,
                total_ram_mb: 0.0,
                duration_ms: 8,
            },
            detected: vec![],
        };
        let html = render_html_report(&report);
        assert!(html.contains("탐지 0건 · 클린"));
        assert!(html.contains("탐지 항목 없음 · 7계층 스캔 정상"));
        assert!(html.contains("ktc scan"));
        assert!(html.contains("<title>K-Trash Cleaner (ktc) 스캔 리포트</title>"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
    }
}
