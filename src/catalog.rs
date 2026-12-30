//! @file src/catalog.rs
//! @brief K-보안 프로그램 정밀 시그니처 카탈로그 및 오탐 방지 매칭 엔진

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    KeyboardSecurity,
    IntegratedSecurity,
    Certificate,
    Firewall,
    DocumentSecurity,
    EndpointCollector,
    BrowserBridge,
}

impl Category {
    pub fn label_ko(self) -> &'static str {
        match self {
            Category::KeyboardSecurity => "키보드 보안",
            Category::IntegratedSecurity => "통합 보안",
            Category::Certificate => "공동인증",
            Category::Firewall => "방화벽",
            Category::DocumentSecurity => "문서 보안",
            Category::EndpointCollector => "단말 수집",
            Category::BrowserBridge => "브라우저 브리지",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Category::KeyboardSecurity => "keyboard_security",
            Category::IntegratedSecurity => "integrated_security",
            Category::Certificate => "certificate",
            Category::Firewall => "firewall",
            Category::DocumentSecurity => "document_security",
            Category::EndpointCollector => "endpoint_collector",
            Category::BrowserBridge => "browser_bridge",
        }
    }
}

impl FromStr for Category {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "keyboard_security" | "keyboard" | "키보드_보안" | "키보드보안" => {
                Ok(Category::KeyboardSecurity)
            }
            "integrated_security" | "integrated" | "통합_보안" | "통합보안" => {
                Ok(Category::IntegratedSecurity)
            }
            "certificate" | "cert" | "공동인증" | "인증서" => Ok(Category::Certificate),
            "firewall" | "방화벽" => Ok(Category::Firewall),
            "document_security" | "document" | "drm" | "문서_보안" | "문서보안" => {
                Ok(Category::DocumentSecurity)
            }
            "endpoint_collector" | "endpoint" | "collector" | "단말_수집" | "단말수집" => {
                Ok(Category::EndpointCollector)
            }
            "browser_bridge" | "bridge" | "browser" | "브라우저_브리지" | "브라우저브리지" => {
                Ok(Category::BrowserBridge)
            }
            _ => Err(format!(
                "알 수 없는 분류 '{}'. 허용값: keyboard_security, integrated_security, certificate, firewall, document_security, endpoint_collector, browser_bridge",
                raw
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signature {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub category: Category,
    #[serde(default)]
    pub display_name_patterns: Vec<String>,
    #[serde(default)]
    pub publisher_patterns: Vec<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub service_names: Vec<String>,
    #[serde(default)]
    pub native_host_patterns: Vec<String>,
    #[serde(default)]
    pub run_value_patterns: Vec<String>,
    #[serde(default)]
    pub folder_paths: Vec<String>,
    #[serde(default)]
    pub vendor_registry_paths: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
}

pub const ALLOWED_VENDOR_FOLDERS: &[&str] = &[
    "RaonSecure",
    "INCAInternet",
    "iniLINE",
    "IPinside_LWS",
    "Interezen",
    "Wizvera",
    "SoftForum",
    "DreamSecurity",
    "MarkAny",
    "Initech",
    "KSign",
    "CrossCert",
    "YettieSoft",
    "Teruten",
    "Softcamp",
    "AhnLab\\ASP\\Safe Transaction",
    "AhnLab\\Safe Transaction",
    "AhnLab\\Online Security",
    "Kings Online Security",
    "kdefense",
];

pub const ALLOWED_VENDOR_REGISTRY_KEYS: &[&str] = &[
    "RaonSecure",
    "INCAInternet",
    "iniLINE",
    "Wizvera",
    "Initech",
    "DreamSecurity",
    "MarkAny",
    "Interezen",
    "SoftForum",
    "KSign",
    "CrossCert",
    "YettieSoft",
    "Teruten",
    "Softcamp",
    "AhnLab\\Safe Transaction",
    "AhnLab\\ASP\\Safe Transaction",
    "AhnLab\\Online Security",
    "Kings\\Kings Online Security",
];

const GLOBAL_EXCLUDES: &[&str] = &[
    "v3 lite",
    "v3 internet security",
    "v3 365",
    "v3 endpoint",
    "v3 net",
    "v3 zip",
    "v3 mobile",
    "v3 office",
    "ahnlab v3",
    "hancom office",
    "한컴오피스",
    "한글 20",
    "visual studio",
    "windows defender",
];

const AHNLAB_EXCLUDES: &[&str] = &[
    "v3 lite",
    "v3 internet security",
    "v3 365",
    "v3 endpoint",
    "v3 net",
    "ahnlab v3",
    "v3 zip",
    "v3 mobile",
    "v3 office",
];

const HANCOM_EXCLUDES: &[&str] = &[
    "hancom office",
    "한컴오피스",
    "한글 20",
    "hancom pdf",
    "hancom taja",
];

#[allow(clippy::too_many_arguments)]
fn sig(
    id: &str,
    name: &str,
    vendor: &str,
    category: Category,
    display_name_patterns: &[&str],
    publisher_patterns: &[&str],
    process_names: &[&str],
    service_names: &[&str],
    native_host_patterns: &[&str],
    run_value_patterns: &[&str],
    exclude_patterns: &[&str],
) -> Signature {
    Signature {
        id: id.to_string(),
        name: name.to_string(),
        vendor: vendor.to_string(),
        category,
        display_name_patterns: display_name_patterns.iter().map(|s| (*s).into()).collect(),
        publisher_patterns: publisher_patterns.iter().map(|s| (*s).into()).collect(),
        process_names: process_names.iter().map(|s| (*s).into()).collect(),
        service_names: service_names.iter().map(|s| (*s).into()).collect(),
        native_host_patterns: native_host_patterns.iter().map(|s| (*s).into()).collect(),
        run_value_patterns: run_value_patterns.iter().map(|s| (*s).into()).collect(),
        folder_paths: Vec::new(),
        vendor_registry_paths: Vec::new(),
        exclude_patterns: exclude_patterns.iter().map(|s| (*s).into()).collect(),
    }
}

fn builtin_remnant_paths(id: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match id {
        "ahnlab-astx" => (
            &["AhnLab\\ASP\\Safe Transaction", "AhnLab\\Safe Transaction"],
            &["AhnLab\\Safe Transaction", "AhnLab\\ASP\\Safe Transaction"],
        ),
        "ahnlab-aos" => (&["AhnLab\\Online Security"], &["AhnLab\\Online Security"]),
        "ahnlab-e2e" => (&[], &[]),
        "yettie-vestcert" => (&["YettieSoft"], &["YettieSoft"]),
        "interezen-ipinside-lws" => (&["IPinside_LWS", "Interezen"], &["Interezen"]),
        "interezen-ipinside-agent" => (&["Interezen"], &["Interezen"]),
        "iniline-crossex" => (&["iniLINE"], &["iniLINE"]),
        "ksign-ksigncase" => (&["KSign"], &["KSign"]),
        "softcamp-sckeyboard" => (&["Softcamp"], &["Softcamp"]),
        "teruten-webdrm" => (&["Teruten"], &["Teruten"]),
        "kings-kos" => (&["Kings Online Security", "kdefense"], &["Kings\\Kings Online Security"]),
        _ if id.starts_with("inca-") => (&["INCAInternet"], &["INCAInternet"]),
        _ if id.starts_with("raon-") => (&["RaonSecure"], &["RaonSecure"]),
        _ if id.starts_with("initech-") => (&["Initech"], &["Initech"]),
        _ if id.starts_with("wizvera-") => (&["Wizvera"], &["Wizvera"]),
        _ if id.starts_with("hancom-") => (&["SoftForum"], &["SoftForum"]),
        _ if id.starts_with("dream-") => (&["DreamSecurity"], &["DreamSecurity"]),
        _ if id.starts_with("markany-") => (&["MarkAny"], &["MarkAny"]),
        _ if id.starts_with("crosscert-") => (&["CrossCert"], &["CrossCert"]),
        _ => (&[], &[]),
    }
}

pub fn builtin_catalog() -> Vec<Signature> {
    let mut list = vec![
        // AhnLab (3) — V3 일반 백신 본체는 철저히 제외
        sig(
            "ahnlab-astx",
            "AhnLab Safe Transaction",
            "AhnLab",
            Category::IntegratedSecurity,
            &["ahnlab safe transaction", "safe transaction", "astx"],
            &["ahnlab"],
            &[
                "astx.exe",
                "astxagent.exe",
                "astxhlp.exe",
                "astxmgr.exe",
                "astxcmd.exe",
                "astxdwn.exe",
                "astxsvc.exe",
            ],
            &["astxsvc", "astxservice", "ahnlab safe transaction"],
            &["com.ahnlab.astx", "kr.co.ahnlab.astx", "*astx*"],
            &["astx", "safe transaction"],
            AHNLAB_EXCLUDES,
        ),
        sig(
            "ahnlab-aos",
            "AhnLab Online Security",
            "AhnLab",
            Category::IntegratedSecurity,
            &["ahnlab online security", "ahnlab aos"],
            &["ahnlab"],
            &["aosmgr.exe", "aosrun.exe", "aossdk.exe", "aosguard.exe"],
            &["aossvc", "ahnlab online security"],
            &["com.ahnlab.aos", "*ahnlab.aos*"],
            &["ahnlab online security", "aosmgr"],
            AHNLAB_EXCLUDES,
        ),
        sig(
            "ahnlab-e2e",
            "AhnLab E2E",
            "AhnLab",
            Category::KeyboardSecurity,
            &["ahnlab e2e", "e2e security", "ahnlab e2e keyboard"],
            &["ahnlab"],
            &["e2e.exe", "ahnlabe2e.exe", "e2esvc.exe"],
            &["e2esvc", "ahnlabe2e"],
            &["com.ahnlab.e2e", "*ahnlab.e2e*"],
            &["ahnlab e2e", "ahnlabe2e"],
            AHNLAB_EXCLUDES,
        ),
        // INCA Internet (4)
        sig(
            "inca-nos",
            "nProtect Online Security",
            "INCA Internet",
            Category::IntegratedSecurity,
            &["nprotect online security", "nprotect nos", "nos launcher"],
            &["inca internet", "nprotect"],
            &["nossvc.exe", "noslauncher.exe", "nosstarter.exe"],
            &["nossvc", "nprotect online security"],
            &["com.nprotect.nos", "com.inca.nos", "*noslauncher*"],
            &["nprotect online security", "nosstarter", "noslauncher"],
            &[],
        ),
        sig(
            "inca-keycrypt",
            "nProtect KeyCrypt",
            "INCA Internet",
            Category::KeyboardSecurity,
            &["nprotect keycrypt", "keycrypt"],
            &["inca internet", "nprotect"],
            &["npkcrypt.exe", "npkcsvc.exe", "npkcx.exe"],
            &["npkcrypt", "npkcsvc"],
            &["com.nprotect.keycrypt", "*npkcrypt*"],
            &["keycrypt", "npkcrypt"],
            &[],
        ),
        sig(
            "inca-netizen",
            "nProtect Netizen",
            "INCA Internet",
            Category::Firewall,
            &["nprotect netizen"],
            &["inca internet", "nprotect"],
            &["nprotectnetizen.exe", "netizen.exe", "npnetizen.exe"],
            &["nprotectnetizen", "npnetizen"],
            &["com.nprotect.netizen"],
            &["nprotect netizen", "npnetizen"],
            &[],
        ),
        sig(
            "inca-nppfs",
            "nProtect Personal Firewall",
            "INCA Internet",
            Category::Firewall,
            &["nprotect personal firewall", "nprotect firewall", "nppfs"],
            &["inca internet", "nprotect"],
            &["nppfs.exe", "nppfssvc.exe"],
            &["nppfssvc", "nppfs"],
            &["com.nprotect.nppfs"],
            &["nppfs", "nprotect personal firewall"],
            &[],
        ),
        // RaonSecure (9)
        sig(
            "raon-touchen-nxkey",
            "TouchEn nxKey",
            "RaonSecure",
            Category::KeyboardSecurity,
            &["touchen nxkey", "nxkey"],
            &["raonsecure", "raon"],
            &[
                "touchennxkey.exe",
                "ckagent.exe",
                "ckagent64.exe",
                "tenxkey.exe",
            ],
            &["touchennxkey", "ckagent", "touchen nxkey"],
            &["com.raonsecure.touchennxkey", "*nxkey*"],
            &["touchen nxkey", "ckagent"],
            &[],
        ),
        sig(
            "raon-touchen-nxweb",
            "TouchEn nxWeb",
            "RaonSecure",
            Category::IntegratedSecurity,
            &["touchen nxweb", "nxweb"],
            &["raonsecure", "raon"],
            &["touchennxweb.exe", "tenxweb.exe"],
            &["touchennxweb", "tenxweb"],
            &["com.raonsecure.touchennxweb", "*nxweb*"],
            &["touchen nxweb", "tenxweb"],
            &[],
        ),
        sig(
            "raon-touchen-nxfirewall",
            "TouchEn nxFirewall",
            "RaonSecure",
            Category::Firewall,
            &["touchen nxfirewall", "nxfirewall"],
            &["raonsecure", "raon"],
            &["touchennxfirewall.exe", "tenxfirewall.exe", "tefwsvc.exe"],
            &["touchennxfirewall", "tefwsvc"],
            &["com.raonsecure.touchennxfirewall", "*nxfirewall*"],
            &["touchen nxfirewall", "tefwsvc"],
            &[],
        ),
        sig(
            "raon-touchen-mtranskey",
            "TouchEn mTransKey",
            "RaonSecure",
            Category::KeyboardSecurity,
            &["touchen mtranskey", "mtranskey"],
            &["raonsecure", "raon"],
            &["mtranskey.exe", "mtranskeysvc.exe"],
            &["mtranskey", "mtranskeysvc"],
            &["com.raonsecure.mtranskey", "*mtranskey*"],
            &["mtranskey"],
            &[],
        ),
        sig(
            "raon-touchen-key",
            "TouchEn Key",
            "RaonSecure",
            Category::KeyboardSecurity,
            &["touchen key", "touchenkey"],
            &["raonsecure", "raon"],
            &["touchenkey.exe", "tekey.exe", "tksvc.exe"],
            &["touchenkey", "tksvc"],
            &["com.raonsecure.touchenkey"],
            &["touchen key", "touchenkey"],
            &[
                "nxkey",
                "mtranskey",
                "nxweb",
                "nxfirewall",
                "touchen ex",
                "touchenex",
            ],
        ),
        sig(
            "raon-keysharp-nxbiz",
            "KeySharp nxBiz",
            "RaonSecure",
            Category::Certificate,
            &["keysharp nxbiz", "ksbiz"],
            &["raonsecure", "raon"],
            &["ksbiz.exe", "ksbizsvc.exe", "keysharpnxbiz.exe"],
            &["ksbizsvc", "keysharpnxbiz"],
            &["com.raonsecure.keysharpnxbiz", "*ksbiz*"],
            &["keysharp nxbiz", "ksbiz"],
            &[],
        ),
        sig(
            "raon-keysharp-biz",
            "KeySharp Biz",
            "RaonSecure",
            Category::Certificate,
            &["keysharp biz", "keysharpbiz"],
            &["raonsecure", "raon"],
            &["ksbclient.exe", "keysharpbiz.exe"],
            &["keysharpbiz", "ksbclient"],
            &["com.raonsecure.keysharpbiz"],
            &["keysharp biz", "ksbclient"],
            &["nxbiz", "certrelay"],
        ),
        sig(
            "raon-keysharp-certrelay",
            "KeySharp CertRelay",
            "RaonSecure",
            Category::Certificate,
            &["keysharp certrelay", "certrelay"],
            &["raonsecure", "raon"],
            &[
                "certrelay.exe",
                "kscertrelay.exe",
                "keysharpcertrelay.exe",
            ],
            &["kscertrelay", "keysharpcertrelay"],
            &["com.raonsecure.certrelay", "*certrelay*"],
            &["certrelay", "kscertrelay"],
            &[],
        ),
        sig(
            "raon-touchen-ex",
            "TouchEn EX",
            "RaonSecure",
            Category::BrowserBridge,
            &["touchen ex", "touchenex"],
            &["raonsecure", "raon"],
            &["touchenex.exe", "teex.exe"],
            &["touchenex", "teexsvc"],
            &["com.raonsecure.touchenex", "kr.co.raon.touchenex", "*touchenex*"],
            &["touchen ex", "touchenex"],
            &[],
        ),
        // Initech (5)
        sig(
            "initech-crossweb-ex",
            "INISAFE CrossWeb EX",
            "Initech",
            Category::Certificate,
            &["inisafe crossweb ex", "inisafe crossweb", "crossweb ex"],
            &["initech"],
            &[
                "crosswebex.exe",
                "inicrosweb.exe",
                "inicrosswebex.exe",
                "cwex.exe",
            ],
            &["inisafecrosswebex", "crosswebex"],
            &["com.initech.crosswebex", "*crosswebex*"],
            &["crossweb ex", "crosswebex"],
            &[],
        ),
        sig(
            "initech-moasign-ex",
            "INISAFE MoaSign EX",
            "Initech",
            Category::Certificate,
            &["inisafe moasign ex", "inisafe moasign", "moasign ex"],
            &["initech"],
            &["moasignex.exe", "inimoasignex.exe"],
            &["inisafemoasignex", "moasignex"],
            &["com.initech.moasignex", "*moasign*"],
            &["moasign ex", "moasignex"],
            &[],
        ),
        sig(
            "initech-sandbox",
            "INISAFE SandBox",
            "Initech",
            Category::IntegratedSecurity,
            &["inisafe sandbox", "inisafesandbox"],
            &["initech"],
            &["inisafesandbox.exe", "inissb.exe"],
            &["inisafesandbox", "inissb"],
            &["com.initech.sandbox"],
            &["inisafe sandbox", "inisafesandbox"],
            &[],
        ),
        sig(
            "initech-web",
            "INISAFE Web",
            "Initech",
            Category::IntegratedSecurity,
            &["inisafe web", "inisafeweb"],
            &["initech"],
            &["inisafeweb.exe", "inisafew.exe", "iniweb.exe"],
            &["inisafeweb", "inisafew"],
            &["com.initech.inisafeweb"],
            &["inisafe web", "inisafeweb"],
            &["crossweb", "moasign", "sandbox", "sfilter"],
        ),
        sig(
            "initech-sfilter",
            "INISAFE SFilter",
            "Initech",
            Category::Firewall,
            &["inisafe sfilter", "inisafesfilter"],
            &["initech"],
            &["inisafesfilter.exe", "sfilter.exe", "inisf.exe"],
            &["inisafesfilter", "sfiltersvc"],
            &["com.initech.sfilter"],
            &["inisafe sfilter", "inisafesfilter"],
            &[],
        ),
        // Wizvera (4)
        sig(
            "wizvera-veraport",
            "VeraPort",
            "Wizvera",
            Category::BrowserBridge,
            &["veraport"],
            &["wizvera"],
            &["veraport.exe", "veraport-x64.exe", "veraport-g3.exe"],
            &["veraport", "veraportsvc"],
            &["com.wizvera.veraport", "*veraport*"],
            &["veraport"],
            &[],
        ),
        sig(
            "wizvera-delfino",
            "Delfino",
            "Wizvera",
            Category::Certificate,
            &["delfino"],
            &["wizvera"],
            &["delfino.exe", "delfino-g3.exe", "delfino-x64.exe"],
            &["delfino", "delfinosvc"],
            &["com.wizvera.delfino", "*delfino*"],
            &["delfino"],
            &[],
        ),
        sig(
            "wizvera-wpm",
            "Wizvera Process Manager",
            "Wizvera",
            Category::BrowserBridge,
            &["wizvera process manager", "wizvera wpm"],
            &["wizvera"],
            &["wpmsvc.exe", "wpm.exe", "wizveraproc.exe"],
            &["wpmsvc", "wizveraprocessmanager"],
            &["com.wizvera.wpm", "*wizverapm*"],
            &["wizvera process manager", "wpmsvc"],
            &[],
        ),
        sig(
            "wizvera-veracert",
            "VeraCert",
            "Wizvera",
            Category::Certificate,
            &["veracert"],
            &["wizvera"],
            &["veracert.exe", "vcagent.exe"],
            &["veracert", "vcagent"],
            &["com.wizvera.veracert", "*veracert*"],
            &["veracert"],
            &[],
        ),
        // Hancom / SoftForum / YettieSoft (6) — 한컴오피스 본체 제외
        sig(
            "hancom-anysign4pc",
            "AnySign4PC",
            "Hancom WITH / SoftForum",
            Category::Certificate,
            &["anysign4pc", "anysign for pc"],
            &["hancom with", "softforum"],
            &[
                "anysign4pc.exe",
                "anysign4pc64.exe",
                "anysignservice.exe",
            ],
            &["anysignservice", "anysign4pc"],
            &["com.hancomwith.anysign4pc", "*anysign*"],
            &["anysign4pc", "anysignservice"],
            HANCOM_EXCLUDES,
        ),
        sig(
            "yettie-vestcert",
            "VestCert",
            "YettieSoft",
            Category::Certificate,
            &["vestcert"],
            &["yettiesoft"],
            &["vestcert.exe", "vestcertsvc.exe", "vcworker.exe"],
            &["vestcertsvc", "vestcert"],
            &["com.yettiesoft.vestcert", "*vestcert*"],
            &["vestcert"],
            HANCOM_EXCLUDES,
        ),
        sig(
            "hancom-xecureweb",
            "XecureWeb",
            "Hancom WITH / SoftForum",
            Category::IntegratedSecurity,
            &["xecureweb", "xecure web"],
            &["hancom with", "softforum"],
            &["xecureweb.exe", "xecurew.exe", "xwcontrol.exe"],
            &["xecureweb", "xwsvc"],
            &["com.hancomwith.xecureweb", "*xecureweb*"],
            &["xecureweb", "xwcontrol"],
            HANCOM_EXCLUDES,
        ),
        sig(
            "hancom-xecureexpress",
            "XecureExpress",
            "Hancom WITH / SoftForum",
            Category::IntegratedSecurity,
            &["xecureexpress", "xecure express"],
            &["hancom with", "softforum"],
            &["xecureexpress.exe", "xecureexpress2.exe", "xee.exe"],
            &["xecureexpress", "xeesvc"],
            &["com.hancomwith.xecureexpress", "*xecureexpress*"],
            &["xecureexpress"],
            HANCOM_EXCLUDES,
        ),
        sig(
            "hancom-xecurekeypad",
            "XecureKeyPad",
            "Hancom WITH / SoftForum",
            Category::KeyboardSecurity,
            &["xecurekeypad", "xecure keypad"],
            &["hancom with", "softforum"],
            &["xecurekeypad.exe", "xkeypad.exe"],
            &["xecurekeypad", "xkeypadsvc"],
            &["com.hancomwith.xecurekeypad", "*xecurekeypad*"],
            &["xecurekeypad", "xkeypad"],
            HANCOM_EXCLUDES,
        ),
        sig(
            "hancom-xecuresmart",
            "XecureSmartCert",
            "Hancom WITH / SoftForum",
            Category::Certificate,
            &["xecuresmartcert", "xecure smartcert"],
            &["hancom with", "softforum"],
            &["xecuresmart.exe", "xsmartcert.exe"],
            &["xecuresmartcert", "xsmartcert"],
            &["com.hancomwith.xecuresmart"],
            &["xecuresmart", "xsmartcert"],
            HANCOM_EXCLUDES,
        ),
        // DreamSecurity (4)
        sig(
            "dream-magicline4nx",
            "MagicLine4NX",
            "DreamSecurity",
            Category::Certificate,
            &["magicline4nx", "magicline 4nx", "magiclinenx"],
            &["dreamsecurity"],
            &["magicline4nx.exe", "ml4nx.exe", "magiclinenx.exe"],
            &["magicline4nx", "ml4nxsvc"],
            &["com.dreamsecurity.magicline4nx", "*magicline*"],
            &["magicline4nx", "ml4nx"],
            &[],
        ),
        sig(
            "dream-magicpass",
            "MagicPass",
            "DreamSecurity",
            Category::Certificate,
            &["magicpass", "magic pass"],
            &["dreamsecurity"],
            &["magicpass.exe", "mpasssvc.exe"],
            &["magicpass", "mpasssvc"],
            &["com.dreamsecurity.magicpass", "*magicpass*"],
            &["magicpass", "mpasssvc"],
            &[],
        ),
        sig(
            "dream-magicmrs",
            "MagicMRS",
            "DreamSecurity",
            Category::Certificate,
            &["magicmrs", "magic mrs"],
            &["dreamsecurity"],
            &["magicmrs.exe", "magicmrssvc.exe", "mrsclient.exe"],
            &["magicmrssvc", "magicmrs"],
            &["com.dreamsecurity.magicmrs", "*magicmrs*"],
            &["magicmrs", "mrsclient"],
            &[],
        ),
        sig(
            "dream-magicvkeypad",
            "MagicVKeypad",
            "DreamSecurity",
            Category::KeyboardSecurity,
            &["magicvkeypad", "magic vkeypad"],
            &["dreamsecurity"],
            &["magicvkeypad.exe", "mvkeypad.exe"],
            &["magicvkeypad", "mvkeypadsvc"],
            &["com.dreamsecurity.magicvkeypad"],
            &["magicvkeypad", "mvkeypad"],
            &[],
        ),
        // Interezen (2)
        sig(
            "interezen-ipinside-lws",
            "IPinside LWS",
            "Interezen",
            Category::EndpointCollector,
            &["ipinside lws", "ipinside_lws", "ipinside"],
            &["interezen"],
            &[
                "i3gproc.exe",
                "i3gex.exe",
                "ipinsidelws.exe",
                "ipinside.exe",
            ],
            &["ipinsidelws", "i3gproc"],
            &["com.interezen.ipinside", "*ipinside*", "*i3gex*"],
            &["ipinside lws", "i3gproc", "ipinsidelws"],
            &["ipinside agent"],
        ),
        sig(
            "interezen-ipinside-agent",
            "IPinside Agent",
            "Interezen",
            Category::EndpointCollector,
            &["ipinside agent", "interezen agent"],
            &["interezen"],
            &["ipinsideagent.exe", "i3gmain.exe", "i3gmainsvc.exe"],
            &["ipinsideagent", "i3gmainsvc"],
            &["com.interezen.agent"],
            &["ipinside agent", "i3gmain"],
            &[],
        ),
        // MarkAny (4)
        sig(
            "markany-epagesafer",
            "ePageSafer",
            "MarkAny",
            Category::DocumentSecurity,
            &["epagesafer", "epage safer"],
            &["markany"],
            &["epagesafer.exe", "maeps.exe", "epagesaferrt.exe"],
            &["epagesafer", "maepssvc"],
            &["com.markany.epagesafer", "*epagesafer*"],
            &["epagesafer", "maeps"],
            &[],
        ),
        sig(
            "markany-contentsafer",
            "ContentSafer",
            "MarkAny",
            Category::DocumentSecurity,
            &["contentsafer", "content safer"],
            &["markany"],
            &["contentsafer.exe", "macs.exe", "macsagent.exe"],
            &["contentsafer", "macsagent"],
            &["com.markany.contentsafer", "*contentsafer*"],
            &["contentsafer", "macsagent"],
            &[],
        ),
        sig(
            "markany-mawebsafer",
            "MaWebSAFER",
            "MarkAny",
            Category::DocumentSecurity,
            &["mawebsafer", "web safer"],
            &["markany"],
            &["mawebsafer.exe", "mawebsafersvc.exe", "maws.exe"],
            &["mawebsafersvc", "mawebsafer"],
            &["com.markany.mawebsafer", "*mawebsafer*"],
            &["mawebsafer"],
            &[],
        ),
        sig(
            "markany-epsbroker",
            "EPSBroker",
            "MarkAny",
            Category::DocumentSecurity,
            &["epsbroker", "maepsbroker"],
            &["markany"],
            &["epsbroker.exe", "epsbrokersvc.exe", "maepsbroker.exe"],
            &["epsbroker", "epsbrokersvc"],
            &["com.markany.epsbroker", "*epsbroker*"],
            &["epsbroker", "maepsbroker"],
            &[],
        ),
        // KSign / IniLine / Koscom / CrossCert / Softcamp / Teruten / KICA / KFTC / SGA (10)
        sig(
            "iniline-crossex",
            "CrossEX",
            "IniLine",
            Category::BrowserBridge,
            &["crossex", "cross ex"],
            &["iniline"],
            &[
                "crossexservice.exe",
                "crossex.exe",
                "exadapter.exe",
                "exbrowser.exe",
            ],
            &["crossexservice", "crossex"],
            &["com.iniline.crossex", "*crossex*"],
            &["crossex", "exadapter"],
            &[],
        ),
        sig(
            "ksign-ksigncase",
            "KSignCase",
            "KSign",
            Category::Certificate,
            &["ksigncase", "ksign case"],
            &["ksign"],
            &["ksigncase.exe", "ksigncaseagent.exe", "ksignsvc.exe"],
            &["ksigncase", "ksignsvc"],
            &["com.ksign.ksigncase", "*ksigncase*"],
            &["ksigncase"],
            &[],
        ),
        sig(
            "koscom-signkorea",
            "SignKorea",
            "Koscom",
            Category::Certificate,
            &["signkorea", "koscom certificate"],
            &["koscom", "signkorea"],
            &["skcertservice.exe", "signkorea.exe", "skna.exe", "skcc.exe"],
            &["skcertservice", "signkorea"],
            &["com.signkorea.cert", "*signkorea*", "*skcert*"],
            &["signkorea", "skcertservice"],
            &[],
        ),
        sig(
            "crosscert-unicrs",
            "UniCRS",
            "CrossCert",
            Category::Certificate,
            &["unicrs", "unicrsv3"],
            &["crosscert"],
            &["unicrs.exe", "unicrsservice.exe", "ccunicrs.exe"],
            &["unicrsservice", "unicrs"],
            &["com.crosscert.unicrs", "*unicrs*"],
            &["unicrs"],
            &[],
        ),
        sig(
            "crosscert-unisign",
            "UniSign",
            "CrossCert",
            Category::Certificate,
            &["unisign", "crosscert unisign"],
            &["crosscert"],
            &["unisigncr.exe", "unisignservice.exe", "unisign.exe"],
            &["unisignservice", "unisign"],
            &["com.crosscert.unisign", "*unisign*"],
            &["unisign"],
            &["unicrs"],
        ),
        sig(
            "softcamp-sckeyboard",
            "SCKeyboard",
            "Softcamp",
            Category::KeyboardSecurity,
            &["sckeyboard", "softcamp secure keystroke", "softcamp scsk", "secure keystroke"],
            &["softcamp"],
            &["sckeyboard.exe", "scsk.exe", "scsksvc.exe"],
            &["scsksvc", "sckeyboard"],
            &["com.softcamp.sckeyboard", "*sckeyboard*"],
            &["sckeyboard", "softcamp scsk"],
            &[],
        ),
        sig(
            "teruten-webdrm",
            "WebDRM",
            "Teruten",
            Category::DocumentSecurity,
            &["webdrm", "twebdrm", "teruten drm"],
            &["teruten"],
            &["twebdrm.exe", "webdrm.exe", "twdsvc.exe"],
            &["twdsvc", "webdrm"],
            &["com.teruten.webdrm", "*webdrm*"],
            &["webdrm", "twebdrm"],
            &["markany"],
        ),
        sig(
            "kica-secukit",
            "SecuKit NX",
            "KICA",
            Category::Certificate,
            &["secukit nx", "secukitnx", "secukit"],
            &["kica", "signgate"],
            &["secukitnx.exe", "secukit.exe", "kicaagent.exe"],
            &["secukitnx", "secukitsvc"],
            &["com.kica.secukit", "*secukit*"],
            &["secukit"],
            &[],
        ),
        sig(
            "kftc-yessign",
            "YesSign",
            "KFTC",
            Category::Certificate,
            &["yessign", "yessign7"],
            &["kftc", "금융결제원"],
            &["yessign.exe", "yessign7.exe", "yessignsvc.exe"],
            &["yessignsvc", "yessign"],
            &["org.kftc.yessign", "*yessign*"],
            &["yessign"],
            &[],
        ),
        sig(
            "sga-trustweb",
            "TrustWeb",
            "SGA Solutions",
            Category::Certificate,
            &["trustweb", "sga trustweb"],
            &["sga solutions", "sga"],
            &["trustweb.exe", "sgatrustweb.exe", "trustwebsvc.exe"],
            &["trustwebsvc", "trustweb"],
            &["com.sgasolutions.trustweb", "*trustweb*"],
            &["trustweb"],
            &[],
        ),
        // Kings Information & Network (1)
        sig(
            "kings-kos",
            "Kings Online Security",
            "Kings Information & Network",
            Category::IntegratedSecurity,
            &["kings online security", "kings kos"],
            &["kings information & network"],
            &["kossvc.exe"],
            &["kos_service", "kings online security"],
            &[],
            &["kings online security", "kossvc"],
            &[],
        ),
    ];
    for entry in &mut list {
        let (folders, reg_keys) = builtin_remnant_paths(&entry.id);
        entry.folder_paths = folders.iter().map(|s| (*s).to_string()).collect();
        entry.vendor_registry_paths = reg_keys.iter().map(|s| (*s).to_string()).collect();
    }
    list
}

pub fn effective_catalog(custom_rules: &[Signature]) -> Vec<Signature> {
    let mut base = builtin_catalog();
    let mut index_by_id: HashMap<String, usize> = base
        .iter()
        .enumerate()
        .map(|(idx, s)| (s.id.to_ascii_lowercase(), idx))
        .collect();
    for rule in custom_rules {
        let key = rule.id.to_ascii_lowercase();
        if let Some(&idx) = index_by_id.get(&key) {
            base[idx] = rule.clone();
        } else {
            index_by_id.insert(key, base.len());
            base.push(rule.clone());
        }
    }
    base
}

fn wildcard_match_ci(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn word_boundary_match_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    let hb = h.as_bytes();
    let nb = n.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(pos) = h[start..].find(&n) {
        let abs = start + pos;
        let end = abs + nb.len();
        let before_ok = abs == 0 || !hb[abs - 1].is_ascii_alphanumeric();
        let after_ok = end == hb.len() || !hb[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

pub fn pattern_matches_ci(haystack: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || haystack.trim().is_empty() {
        return false;
    }
    if trimmed.contains('*') {
        wildcard_match_ci(haystack, trimmed)
    } else if trimmed.len() <= 5 && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        word_boundary_match_ci(haystack, trimmed)
    } else {
        haystack.to_lowercase().contains(&trimmed.to_lowercase())
    }
}

fn is_excluded(sig: &Signature, text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let lower = text.to_lowercase();
    if GLOBAL_EXCLUDES.iter().any(|p| lower.contains(p)) {
        return true;
    }
    sig.exclude_patterns
        .iter()
        .any(|p| pattern_matches_ci(text, p))
}

fn normalize_exe_name(name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with(".exe") {
        trimmed
    } else {
        format!("{}.exe", trimmed)
    }
}

pub fn matches_installed(sig: &Signature, display_name: &str, _publisher: &str) -> bool {
    if is_excluded(sig, display_name) {
        return false;
    }
    sig.display_name_patterns
        .iter()
        .any(|p| pattern_matches_ci(display_name, p))
}

pub fn matches_process(sig: &Signature, image_name: &str) -> bool {
    let target = normalize_exe_name(image_name);
    if target.is_empty() {
        return false;
    }
    sig.process_names
        .iter()
        .any(|p| normalize_exe_name(p) == target)
}

pub fn matches_service(sig: &Signature, service_name: &str, display_name: &str) -> bool {
    if is_excluded(sig, service_name) || is_excluded(sig, display_name) {
        return false;
    }
    let svc_lower = service_name.trim().to_ascii_lowercase();
    let by_name = sig.service_names.iter().any(|p| {
        let pl = p.trim().to_ascii_lowercase();
        if pl.contains('*') {
            wildcard_match_ci(&svc_lower, &pl)
        } else {
            svc_lower == pl
        }
    });
    if by_name {
        return true;
    }
    if !display_name.trim().is_empty() {
        return sig
            .display_name_patterns
            .iter()
            .any(|p| pattern_matches_ci(display_name, p));
    }
    false
}

pub fn matches_startup(
    sig: &Signature,
    name: &str,
    command: &str,
    exe_name: Option<&str>,
) -> bool {
    if is_excluded(sig, name) || is_excluded(sig, command) {
        return false;
    }
    let by_pattern = sig
        .run_value_patterns
        .iter()
        .any(|p| pattern_matches_ci(name, p) || pattern_matches_ci(command, p));
    if by_pattern {
        return true;
    }
    if let Some(exe) = exe_name {
        return matches_process(sig, exe);
    }
    false
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains(':') || trimmed.contains('\0') {
        return None;
    }
    let normalized = trimmed.replace('/', "\\");
    if normalized.starts_with('\\') || normalized.ends_with('\\') || normalized.contains("\\\\") {
        return None;
    }
    let mut parts = Vec::new();
    for seg in normalized.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        let seg_lower = seg.to_ascii_lowercase();
        if seg_lower.starts_with("v3") {
            return None;
        }
        parts.push(seg);
    }
    let joined = parts.join("\\");
    if joined.eq_ignore_ascii_case("ahnlab") {
        return None;
    }
    Some(joined)
}

pub fn is_allowed_vendor_folder_rel(rel: &str) -> bool {
    let Some(norm) = normalize_rel_path(rel) else {
        return false;
    };
    ALLOWED_VENDOR_FOLDERS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
}

pub fn is_allowed_vendor_registry_rel(rel: &str) -> bool {
    let Some(norm) = normalize_rel_path(rel) else {
        return false;
    };
    ALLOWED_VENDOR_REGISTRY_KEYS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&norm))
}

pub fn is_allowed_vendor_registry_subkey(subkey: &str) -> bool {
    let trimmed = subkey.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains("..")
        || trimmed.starts_with('\\')
        || trimmed.ends_with('\\')
        || trimmed.contains("\\\\")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let remainder = if lower.starts_with("software\\wow6432node\\") {
        &trimmed["software\\wow6432node\\".len()..]
    } else if lower.starts_with("software\\") {
        &trimmed["software\\".len()..]
    } else {
        return false;
    };
    is_allowed_vendor_registry_rel(remainder)
}

pub fn matches_disk_folder(sig: &Signature, relative_path: &str) -> Option<usize> {
    if !is_allowed_vendor_folder_rel(relative_path) {
        return None;
    }
    let norm = normalize_rel_path(relative_path)?;
    if sig.folder_paths.iter().any(|p| {
        normalize_rel_path(p)
            .map(|n| n.eq_ignore_ascii_case(&norm))
            .unwrap_or(false)
    }) {
        Some(norm.len())
    } else {
        None
    }
}

pub fn matches_vendor_registry(sig: &Signature, vendor_key: &str) -> Option<usize> {
    if !is_allowed_vendor_registry_rel(vendor_key) {
        return None;
    }
    let norm = normalize_rel_path(vendor_key)?;
    if sig.vendor_registry_paths.iter().any(|p| {
        normalize_rel_path(p)
            .map(|n| n.eq_ignore_ascii_case(&norm))
            .unwrap_or(false)
    }) {
        Some(norm.len())
    } else {
        None
    }
}

fn pattern_specificity(pattern: &str) -> usize {
    let trimmed = pattern.trim();
    let non_wild = trimmed.chars().filter(|&c| c != '*').count();
    non_wild * 2 + usize::from(!trimmed.contains('*'))
}

pub fn score_native_host_match(
    sig: &Signature,
    host_name: &str,
    manifest_path: &str,
) -> Option<(u8, usize)> {
    if is_excluded(sig, host_name) || is_excluded(sig, manifest_path) {
        return None;
    }
    let host_best = sig
        .native_host_patterns
        .iter()
        .filter(|p| pattern_matches_ci(host_name, p))
        .map(|p| pattern_specificity(p))
        .max();
    if let Some(score) = host_best {
        return Some((2, score));
    }
    let manifest_best = sig
        .native_host_patterns
        .iter()
        .filter(|p| pattern_matches_ci(manifest_path, p))
        .map(|p| pattern_specificity(p))
        .max();
    manifest_best.map(|score| (1, score))
}

pub fn best_native_host_signature_index(
    sigs: &[Signature],
    host_name: &str,
    manifest_path: &str,
) -> Option<usize> {
    let mut best: Option<(usize, (u8, usize))> = None;
    for (idx, sig) in sigs.iter().enumerate() {
        if let Some(score) = score_native_host_match(sig, host_name, manifest_path) {
            match best {
                Some((_, best_score)) if score <= best_score => {}
                _ => best = Some((idx, score)),
            }
        }
    }
    best.map(|(idx, _)| idx)
}

pub fn matches_native_host(sig: &Signature, host_name: &str, manifest_path: &str) -> bool {
    score_native_host_match(sig, host_name, manifest_path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_has_at_least_45_unique_signatures() {
        let catalog = builtin_catalog();
        assert!(
            catalog.len() >= 45,
            "expected >= 45 signatures, got {}",
            catalog.len()
        );
        let mut ids = HashSet::new();
        for s in &catalog {
            assert!(ids.insert(s.id.clone()), "duplicate id: {}", s.id);
            assert!(!s.name.is_empty());
            assert!(!s.vendor.is_empty());
            assert!(!s.display_name_patterns.is_empty());
        }
    }

    #[test]
    fn catalog_has_no_duplicate_process_names() {
        let catalog = builtin_catalog();
        let mut seen: HashMap<String, String> = HashMap::new();
        for s in &catalog {
            for p in &s.process_names {
                let norm = normalize_exe_name(p);
                if let Some(prev) = seen.insert(norm.clone(), s.id.clone()) {
                    panic!("duplicate process '{}' in {} and {}", norm, prev, s.id);
                }
            }
        }
    }

    #[test]
    fn catalog_includes_all_required_families() {
        let catalog = builtin_catalog();
        let ids: HashSet<&str> = catalog.iter().map(|s| s.id.as_str()).collect();
        let required = [
            "ahnlab-astx",
            "ahnlab-aos",
            "ahnlab-e2e",
            "inca-nos",
            "inca-keycrypt",
            "inca-netizen",
            "raon-touchen-nxkey",
            "raon-touchen-nxweb",
            "raon-touchen-nxfirewall",
            "raon-touchen-mtranskey",
            "raon-touchen-key",
            "raon-keysharp-nxbiz",
            "raon-keysharp-biz",
            "raon-keysharp-certrelay",
            "initech-crossweb-ex",
            "initech-moasign-ex",
            "initech-sandbox",
            "initech-web",
            "initech-sfilter",
            "wizvera-veraport",
            "wizvera-delfino",
            "wizvera-wpm",
            "hancom-anysign4pc",
            "yettie-vestcert",
            "hancom-xecureweb",
            "hancom-xecureexpress",
            "hancom-xecurekeypad",
            "dream-magicline4nx",
            "dream-magicpass",
            "dream-magicmrs",
            "dream-magicvkeypad",
            "interezen-ipinside-lws",
            "interezen-ipinside-agent",
            "markany-epagesafer",
            "markany-contentsafer",
            "markany-mawebsafer",
            "markany-epsbroker",
            "iniline-crossex",
            "ksign-ksigncase",
            "koscom-signkorea",
            "crosscert-unicrs",
            "softcamp-sckeyboard",
            "teruten-webdrm",
            "kings-kos",
        ];
        for id in required {
            assert!(ids.contains(id), "missing required signature id: {}", id);
        }
    }

    #[test]
    fn v3_antivirus_produces_zero_false_positives() {
        let catalog = builtin_catalog();
        let v3_names = [
            "AhnLab V3 Lite",
            "AhnLab V3 Internet Security",
            "AhnLab V3 365 Clinic",
            "AhnLab V3 Endpoint Security",
            "AhnLab V3 Net for Windows Server",
            "AhnLab V3 Zip",
            "V3 Lite",
            "V3 Internet Security 9.0",
            "V3 365",
            "V3 Endpoint",
        ];
        for name in v3_names {
            for s in &catalog {
                assert!(
                    !matches_installed(s, name, "AhnLab, Inc."),
                    "false positive: '{}' matched '{}'",
                    name,
                    s.id
                );
                assert!(
                    !matches_service(s, "V3Svc", name),
                    "service false positive: '{}' matched '{}'",
                    name,
                    s.id
                );
            }
            assert!(
                !catalog.iter().any(|s| matches_process(s, "asdsrvc.exe")),
                "asdsrvc.exe must not match security module catalog"
            );
        }
    }

    #[test]
    fn common_benign_apps_produce_zero_false_positives() {
        let catalog = builtin_catalog();
        let benign = [
            ("Hancom Office 2024", "Hancom Inc."),
            ("한컴오피스 한글", "Hancom Inc."),
            ("FastXML Parser", "Example"),
            ("CastXML Tool", "Example"),
            ("BitCube Studio", "Example"),
            ("SCSK Enterprise Suite", "Example"),
            ("Google Chrome", "Google LLC"),
            ("Microsoft Edge", "Microsoft Corporation"),
            ("Microsoft Visual Studio Code", "Microsoft Corporation"),
            ("Windows Defender", "Microsoft Corporation"),
            ("Chaos Monkey Utility", "Example"),
            ("MacOS Theme Pack", "Example"),
        ];
        for (name, pub_name) in benign {
            for s in &catalog {
                assert!(
                    !matches_installed(s, name, pub_name),
                    "false positive: '{}' matched '{}'",
                    name,
                    s.id
                );
            }
        }
    }

    #[test]
    fn short_token_uses_word_boundary() {
        assert!(pattern_matches_ci("AhnLab ASTx", "astx"));
        assert!(!pattern_matches_ci("FastXML", "astx"));
        assert!(!pattern_matches_ci("CastXML", "astx"));
        assert!(pattern_matches_ci("nProtect NOS 1.0", "nos"));
        assert!(!pattern_matches_ci("Windows Diagnostics", "nos"));
        assert!(pattern_matches_ci("Wizvera WPM", "wpm"));
        assert!(!pattern_matches_ci("WPManager", "wpm"));
        assert!(!pattern_matches_ci("SCSKCorp", "scsk"));
    }

    #[test]
    fn ambiguous_acronyms_do_not_trigger_false_positives() {
        let catalog = builtin_catalog();
        for name in [
            "SCSK Enterprise Suite",
            "Typing WPM Trainer",
            "Network NOS Monitor",
            "Generic AOS Runtime",
        ] {
            for s in &catalog {
                assert!(
                    !matches_installed(s, name, "Other Vendor"),
                    "false positive: '{}' matched '{}'",
                    name,
                    s.id
                );
            }
        }
        assert!(catalog.iter().any(|s| matches_installed(s, "AhnLab AOS 2.0", "AhnLab")));
        assert!(catalog.iter().any(|s| matches_installed(s, "nProtect NOS", "INCA")));
        assert!(catalog.iter().any(|s| matches_installed(s, "Wizvera WPM", "Wizvera")));
        assert!(catalog.iter().any(|s| matches_installed(s, "Softcamp SCSK", "Softcamp")));
    }

    #[test]
    fn astx_matches_all_five_layers() {
        let catalog = builtin_catalog();
        let astx = catalog
            .iter()
            .find(|s| s.id == "ahnlab-astx")
            .expect("astx signature");
        assert!(matches_installed(
            astx,
            "AhnLab Safe Transaction",
            "AhnLab, Inc."
        ));
        assert!(matches_process(astx, "ASTx.exe"));
        assert!(matches_service(
            astx,
            "ASTxSvc",
            "AhnLab Safe Transaction Service"
        ));
        assert!(matches_startup(
            astx,
            "ASTx",
            "\"C:\\Program Files\\AhnLab\\Safe Transaction\\astx.exe\" /run",
            Some("astx.exe")
        ));
        assert!(matches_native_host(
            astx,
            "com.ahnlab.astx",
            "C:\\Program Files\\AhnLab\\Safe Transaction\\manifest.json"
        ));
    }

    #[test]
    fn crosscert_and_markany_teruten_do_not_collide() {
        let catalog = builtin_catalog();
        let unicrs = catalog
            .iter()
            .find(|s| s.id == "crosscert-unicrs")
            .unwrap();
        let unisign = catalog
            .iter()
            .find(|s| s.id == "crosscert-unisign")
            .unwrap();
        assert!(matches_installed(
            unicrs,
            "CrossCert UniCRS v3",
            "CrossCert"
        ));
        assert!(!matches_installed(
            unisign,
            "CrossCert UniCRS v3",
            "CrossCert"
        ));

        let teruten = catalog.iter().find(|s| s.id == "teruten-webdrm").unwrap();
        assert!(!matches_installed(
            teruten,
            "MarkAny WebDRM Bridge",
            "MarkAny"
        ));
        assert!(matches_installed(teruten, "Teruten WebDRM", "Teruten"));
    }

    #[test]
    fn category_from_str_accepts_ko_and_en() {
        assert_eq!(
            Category::from_str("keyboard_security").unwrap(),
            Category::KeyboardSecurity
        );
        assert_eq!(
            Category::from_str("키보드 보안").unwrap(),
            Category::KeyboardSecurity
        );
        assert_eq!(
            Category::from_str("브라우저 브리지").unwrap(),
            Category::BrowserBridge
        );
        assert!(Category::from_str("unknown_cat").is_err());
    }

    #[test]
    fn custom_rules_override_and_append() {
        let custom = vec![
            sig(
                "ahnlab-astx",
                "AhnLab ASTx Custom",
                "AhnLab",
                Category::IntegratedSecurity,
                &["custom astx"],
                &[],
                &["astx.exe"],
                &[],
                &[],
                &[],
                AHNLAB_EXCLUDES,
            ),
            sig(
                "custom-bank-guard",
                "Custom Bank Guard",
                "Custom",
                Category::BrowserBridge,
                &["custom bank guard"],
                &[],
                &["custombankguard.exe"],
                &[],
                &[],
                &[],
                &[],
            ),
        ];
        let merged = effective_catalog(&custom);
        assert_eq!(merged.len(), builtin_catalog().len() + 1);
        let astx = merged.iter().find(|s| s.id == "ahnlab-astx").unwrap();
        assert_eq!(astx.name, "AhnLab ASTx Custom");
        assert!(merged.iter().any(|s| s.id == "custom-bank-guard"));
    }

    #[test]
    fn native_host_prefers_host_name_over_manifest_path_and_longest_pattern() {
        let catalog = builtin_catalog();
        let host = "kr.co.raon.touchenex";
        let manifest = r"C:\Program Files (x86)\iniLINE\CrossEX\nmh\touchenex.json";
        let winner_idx =
            best_native_host_signature_index(&catalog, host, manifest).expect("winner");
        assert_eq!(catalog[winner_idx].id, "raon-touchen-ex");

        let crossex_idx = catalog
            .iter()
            .position(|s| s.id == "iniline-crossex")
            .expect("crossex");
        let raon_score =
            score_native_host_match(&catalog[winner_idx], host, manifest).expect("raon score");
        let crossex_score =
            score_native_host_match(&catalog[crossex_idx], host, manifest).expect("crossex score");
        assert_eq!(raon_score.0, 2);
        assert_eq!(crossex_score.0, 1);
        assert!(raon_score > crossex_score);

        // Longer specific pattern wins when both match host_name.
        let s_short = sig(
            "short",
            "Short",
            "V",
            Category::BrowserBridge,
            &["short"],
            &[],
            &[],
            &[],
            &["*alpha*"],
            &[],
            &[],
        );
        let s_long = sig(
            "long",
            "Long",
            "V",
            Category::BrowserBridge,
            &["long"],
            &[],
            &[],
            &[],
            &["com.example.alpha.bridge"],
            &[],
            &[],
        );
        let pair = [s_short, s_long];
        assert_eq!(
            best_native_host_signature_index(&pair, "com.example.alpha.bridge", ""),
            Some(1)
        );
    }

    #[test]
    fn vendor_folder_allowlist_blocks_ahnlab_root_v3_and_traversal() {
        for ok in [
            "RaonSecure",
            "raonsecure",
            "INCAInternet",
            "iniLINE",
            "IPinside_LWS",
            "Interezen",
            "Wizvera",
            "SoftForum",
            "DreamSecurity",
            "MarkAny",
            "Initech",
            "KSign",
            "CrossCert",
            "YettieSoft",
            "Teruten",
            "Softcamp",
            "AhnLab\\Safe Transaction",
            "AhnLab\\ASP\\Safe Transaction",
            "AhnLab\\Online Security",
            "Kings Online Security",
            "kdefense",
        ] {
            assert!(is_allowed_vendor_folder_rel(ok), "should allow: {}", ok);
        }

        for bad in [
            "",
            "AhnLab",
            "ahnlab",
            "AhnLab\\V3",
            "AhnLab\\V3 Lite",
            "AhnLab\\V3IS90",
            "Hancom",
            "Microsoft",
            "Windows",
            "..",
            "RaonSecure\\..\\Windows",
            "\\RaonSecure",
            "RaonSecure\\",
            "RaonSecure\\subdir",
            "C:\\Program Files\\RaonSecure",
            "Kings",
            "KingswaySoft",
            "Kings Online Security\\subdir",
        ] {
            assert!(!is_allowed_vendor_folder_rel(bad), "should block: {}", bad);
        }
    }

    #[test]
    fn vendor_registry_allowlist_blocks_empty_root_ahnlab_and_v3() {
        for ok in [
            "SOFTWARE\\RaonSecure",
            "SOFTWARE\\WOW6432Node\\RaonSecure",
            "SOFTWARE\\iniLINE",
            "SOFTWARE\\AhnLab\\Safe Transaction",
            "SOFTWARE\\WOW6432Node\\AhnLab\\ASP\\Safe Transaction",
            "SOFTWARE\\AhnLab\\Online Security",
            "SOFTWARE\\Kings\\Kings Online Security",
            "SOFTWARE\\WOW6432Node\\Kings\\Kings Online Security",
        ] {
            assert!(is_allowed_vendor_registry_subkey(ok), "should allow: {}", ok);
        }

        for bad in [
            "",
            "SOFTWARE",
            "SOFTWARE\\",
            "SOFTWARE\\WOW6432Node",
            "SOFTWARE\\WOW6432Node\\",
            "SOFTWARE\\AhnLab",
            "SOFTWARE\\WOW6432Node\\AhnLab",
            "SOFTWARE\\AhnLab\\V3",
            "SOFTWARE\\AhnLab\\V3Lite",
            "SOFTWARE\\Hancom",
            "SOFTWARE\\Microsoft",
            "SYSTEM\\CurrentControlSet",
            "SOFTWARE\\RaonSecure\\..\\Microsoft",
            "SOFTWARE\\\\RaonSecure",
            "SOFTWARE/RaonSecure",
            "SOFTWARE\\Kings",
            "SOFTWARE\\WOW6432Node\\Kings",
            "SOFTWARE\\KingswaySoft",
            "SOFTWARE\\Kings\\Other",
        ] {
            assert!(
                !is_allowed_vendor_registry_subkey(bad),
                "should block: {}",
                bad
            );
        }
    }

    #[test]
    fn custom_signature_cannot_match_non_allowlisted_third_party_paths() {
        let mut custom = sig(
            "custom-third-party",
            "Custom Third Party",
            "Custom",
            Category::BrowserBridge,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        custom.folder_paths = vec!["Valve".into(), "Discord".into()];
        custom.vendor_registry_paths = vec!["Valve".into(), "Discord".into()];

        for third_party in ["Valve", "Discord"] {
            assert!(!is_allowed_vendor_folder_rel(third_party));
            assert!(!is_allowed_vendor_registry_subkey(&format!(
                "SOFTWARE\\{}",
                third_party
            )));
            assert_eq!(matches_disk_folder(&custom, third_party), None);
            assert_eq!(matches_vendor_registry(&custom, third_party), None);
        }
    }

    #[test]
    fn kings_online_security_matches_observed_traces() {
        let catalog = builtin_catalog();
        assert_eq!(catalog.len(), 52);
        let kos = catalog
            .iter()
            .find(|s| s.id == "kings-kos")
            .expect("kings-kos signature");
        assert_eq!(kos.name, "Kings Online Security");
        assert_eq!(kos.vendor, "Kings Information & Network");
        assert_eq!(kos.category, Category::IntegratedSecurity);

        assert!(matches_installed(
            kos,
            "Kings Online Security",
            "Kings Information & Network Co., Ltd."
        ));
        assert!(matches_installed(
            kos,
            "Kings KOS 2.0",
            "Kings Information & Network Co., Ltd."
        ));
        assert!(matches_process(kos, "KOSSvc.exe"));
        assert!(matches_process(kos, "kossvc"));
        assert!(matches_service(kos, "KOS_Service", "Kings Online Security"));
        assert!(matches_service(kos, "KOS_Service", ""));
        assert!(matches_service(kos, "OtherSvc", "Kings Online Security"));
        assert!(matches_startup(
            kos,
            "Kings Online Security",
            r#""C:\Program Files (x86)\Kings Online Security\KOSSvc.exe""#,
            Some("KOSSvc.exe")
        ));
        assert!(matches_disk_folder(kos, "Kings Online Security").is_some());
        assert!(matches_disk_folder(kos, "kdefense").is_some());
        assert!(matches_vendor_registry(kos, "Kings\\Kings Online Security").is_some());
    }

    #[test]
    fn kings_lookalike_unrelated_apps_produce_zero_false_positives() {
        let catalog = builtin_catalog();

        for (name, pub_name) in [
            ("Kings", "Example"),
            ("King's Bounty: The Legend", "Example"),
            ("Kings Quest", "Example"),
            ("KingswaySoft SSIS Integration Toolkit", "KingswaySoft"),
            ("Three Kings Solitaire", "Example"),
            ("Vikings: War of Clans", "Example"),
            ("Kings Guard VPN", "Example"),
            ("KOS Monitor", "Example"),
            ("Generic KOS Runtime", "Example"),
            ("Online Security Suite", "Example"),
            ("K-Defense Game", "Example"),
        ] {
            for s in &catalog {
                assert!(
                    !matches_installed(s, name, pub_name),
                    "false positive installed: '{}' matched '{}'",
                    name,
                    s.id
                );
            }
        }

        for (svc_name, display_name) in [
            ("KingsSvc", "Kings Utility Service"),
            ("KingswaySvc", "KingswaySoft Agent"),
            ("KOSScheduler", "Generic KOS Scheduler"),
            ("DialogBlockingService", "DialogBlockingService"),
        ] {
            for s in &catalog {
                assert!(
                    !matches_service(s, svc_name, display_name),
                    "false positive service: '{}/{}' matched '{}'",
                    svc_name,
                    display_name,
                    s.id
                );
            }
        }

        for proc_name in ["kings.exe", "kingssvc.exe", "kos.exe", "kosagent.exe"] {
            for s in &catalog {
                assert!(
                    !matches_process(s, proc_name),
                    "false positive process: '{}' matched '{}'",
                    proc_name,
                    s.id
                );
            }
        }

        for (name, cmd, exe) in [
            ("Kings", r"C:\Program Files\Kings\kings.exe", Some("kings.exe")),
            (
                "KingswaySoft",
                r"C:\Program Files\KingswaySoft\agent.exe",
                Some("agent.exe"),
            ),
            ("KOSMonitor", r"C:\Tools\kos.exe", Some("kos.exe")),
        ] {
            for s in &catalog {
                assert!(
                    !matches_startup(s, name, cmd, exe),
                    "false positive startup: '{}' matched '{}'",
                    name,
                    s.id
                );
            }
        }

        for folder in [
            "Kings",
            "KingswaySoft",
            "Vikings",
            "Kings Online",
            "kdefense_backup",
        ] {
            assert!(!is_allowed_vendor_folder_rel(folder));
            for s in &catalog {
                assert_eq!(
                    matches_disk_folder(s, folder),
                    None,
                    "false positive folder: '{}' matched '{}'",
                    folder,
                    s.id
                );
            }
        }

        for reg_key in ["Kings", "KingswaySoft", "ThreeKings", "Kings Online", "Kings\\Other"] {
            assert!(!is_allowed_vendor_registry_rel(reg_key));
            for s in &catalog {
                assert_eq!(
                    matches_vendor_registry(s, reg_key),
                    None,
                    "false positive registry: '{}' matched '{}'",
                    reg_key,
                    s.id
                );
            }
        }
    }
}
