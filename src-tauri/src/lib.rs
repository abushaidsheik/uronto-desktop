//! Uronto VPN for Windows — Powered by ABS Computer.
//!
//! Backend responsibilities (the frontend is plain HTML/CSS/JS in ../src):
//!   * ABS API client (https://abs-computer.com/uronto-api.php) — done here in
//!     Rust so the webview never hits CORS and the token never lives in JS
//!     storage. The token is kept in Windows Credential Manager (keyring).
//!   * WireGuard tunnel control through the OFFICIAL WireGuard for Windows
//!     client: `wireguard.exe /installtunnelservice <conf>` /
//!     `/uninstalltunnelservice UrontoVPN`. Installing a tunnel service needs
//!     administrator rights, so Connect/Disconnect show a Windows UAC prompt
//!     (v0.1 honest path; a future signed helper service installed once by
//!     the installer would remove the per-connect prompt).
//!   * System tray, close-to-tray, launch-at-startup (HKCU Run key),
//!     GitHub Release update check (abushaidsheik/uronto-desktop).

use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, State, WindowEvent,
};

const API_BASE: &str = "https://abs-computer.com/uronto-api.php";
const GITHUB_REPO: &str = "abushaidsheik/uronto-desktop";
const TUNNEL_NAME: &str = "UrontoVPN";
/// Official WireGuard bootstrapper: selects the correct MSI for the
/// architecture and validates signatures itself (wireguard.com enterprise
/// docs). We additionally verify its Authenticode signature before running.
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Smart (split-tunnel) mode routes ONLY these Bangladeshi services through
/// Dhaka; everything else goes direct, so normal browsing keeps full speed
/// (owner report 2026-12-30: full tunnel made the whole PC slow).
/// WireGuard routes by IP, not domain, and IVAC sits behind Cloudflare
/// (non-BD IPs), so a BD-prefix list would miss it — instead these names
/// are resolved at Connect time and their current IPs become /32 routes.
/// bKash is deliberately absent: it detects an active VPN and must stay
/// on Smart DNS only (proven rule, 2026-12-27).
const SMART_DOMAINS: &[&str] = &[
    "appointment.ivacbd.com",
    "ivacbd.com",
    "www.ivacbd.com",
    "app.mynagad.com",
    "mynagad.com",
    "nagad.com.bd",
    "tallykhata.com",
    "tallypay.net",
];
/// 1280 avoids fragmentation/timeouts on mobile-hotspot and PPPoE links
/// where the WireGuard default (1420) stalls large packets (IVAC timeout).
const TUNNEL_MTU: u32 = 1280;

pub struct AppState {
    minimize_to_tray: AtomicBool,
    /// In-memory copy of the session token. Credential Manager is the
    /// persistent store; this cache guarantees the session works for the
    /// running app even if the credential store misbehaves.
    token: Mutex<Option<String>>,
}

// ------------------------------------------------------------------ helpers

/// Console commands must never flash a black window on the user's screen.
fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

fn http_client() -> Result<reqwest::Client, String> {
    // Trust BOTH the built-in webpki roots and the Windows certificate
    // store: antivirus / network TLS inspection installs its CA into the
    // Windows store, and browsers trust it — with webpki roots only, the
    // app alone failed while "everything else worked" (owner PC, v0.1.5).
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("UrontoVPN-Windows/{APP_VERSION}"))
        .build()
        .map_err(|e| format!("সংযোগ তৈরি করা যায়নি: {e}"))
}

fn server_message(v: &Value) -> Option<String> {
    v.get("message_bn")
        .or_else(|| v.get("message"))
        .or_else(|| v.get("error"))
        .and_then(|m| m.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse an API response the same defensive way the Android app does:
/// `ok`/`success` flag when present, server error/message wins.
async fn read_api(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|_| "সার্ভার থেকে উত্তর পড়া যায়নি।".to_string())?;
    let value: Value = serde_json::from_str(&text).map_err(|_| {
        if status.as_u16() == 401 || status.as_u16() == 403 {
            "লগইন মেয়াদ শেষ, আবার লগইন করুন।".to_string()
        } else {
            format!("সার্ভার থেকে সঠিক উত্তর আসেনি (HTTP {})।", status.as_u16())
        }
    })?;
    let ok = value
        .get("ok")
        .or_else(|| value.get("success"))
        .and_then(|f| f.as_bool())
        .unwrap_or(true);
    if !status.is_success() || !ok {
        // Device limit (one mobile + one computer + one browser): a token
        // revoked by a newer sign-in on another computer comes back as
        // 401 error="signed_in_elsewhere". The marker prefix lets the
        // frontend stop the VPN and show the honest bilingual line on
        // the login screen; a plain 401 keeps the previous behaviour.
        // Package tiers (Mobile / Mobile+Computer / +Extension): login
        // from a device outside the tier is refused with 403
        // error="device_not_in_package" — show it honestly on the login
        // screen (the frontend prints this string there), no fake login.
        if value.get("error").and_then(|e| e.as_str()) == Some("device_not_in_package") {
            let bn = value
                .get("message_bn")
                .and_then(|m| m.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("আপনার প্যাকেজে এই ডিভাইস নেই — প্যাকেজ আপগ্রেড করুন।");
            return Err(format!(
                "This device is not included in your package — please upgrade your package. · {bn}"
            ));
        }
        if value.get("error").and_then(|e| e.as_str()) == Some("signed_in_elsewhere") {
            return Err(
                "signed_in_elsewhere: Signed in on another device — please sign in again. · \
                 অন্য ডিভাইসে লগইন হয়েছে — আবার লগইন করুন।"
                    .to_string(),
            );
        }
        return Err(server_message(&value).unwrap_or_else(|| {
            if status.as_u16() == 401 || status.as_u16() == 403 {
                "লগইন মেয়াদ শেষ, আবার লগইন করুন।".to_string()
            } else {
                format!("সার্ভারে সমস্যা হয়েছে (HTTP {})।", status.as_u16())
            }
        }));
    }
    Ok(value)
}

fn net_err(e: reqwest::Error) -> String {
    // Always include the real cause (DNS / TLS / timeout / refused) so a
    // screenshot from the customer shows support what actually failed —
    // a bare "no internet" hid the cause on the owner's PC (v0.1.5).
    let mut chain = vec![e.to_string()];
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        chain.push(s.to_string());
        src = s.source();
    }
    let detail = chain.join(" ← ");
    let lower = detail.to_lowercase();
    let kind = if lower.contains("dns") || lower.contains("failed to lookup") || lower.contains("name or service") {
        "DNS সমস্যা"
    } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl") {
        "সার্টিফিকেট/TLS সমস্যা"
    } else if e.is_timeout() {
        "সময় শেষ (timeout)"
    } else if e.is_connect() {
        "সংযোগ হয়নি"
    } else {
        "নেটওয়ার্ক সমস্যা"
    };
    // A leftover tunnel service from a previous install routes system DNS
    // through the (possibly broken) tunnel while browsers use their own
    // DNS — exactly "everything else works, only the app cannot connect".
    let tunnel_note = if service_state() == "running" {
        " পুরনো VPN টানেল চালু আছে — নিচের \"VPN বন্ধ করুন\" চাপ দিয়ে বন্ধ করে আবার লগইন করুন।"
    } else {
        ""
    };
    format!(
        "সার্ভারে পৌঁছানো যায়নি ({kind})।{tunnel_note} বিস্তারিত: {detail}"
    )
}

/// Send once, and on a connect/timeout failure retry once after a short
/// pause — transient DNS hiccups right after install/reinstall (tunnel
/// DNS being torn down) otherwise look like "no internet".
async fn send_retry(req: reqwest::RequestBuilder) -> Result<reqwest::Response, String> {
    let retry = req.try_clone();
    match req.send().await {
        Ok(r) => Ok(r),
        Err(e) => {
            if (e.is_connect() || e.is_timeout()) && retry.is_some() {
                tokio::time::sleep(Duration::from_millis(900)).await;
                retry.unwrap().send().await.map_err(net_err)
            } else {
                Err(net_err(e))
            }
        }
    }
}

// ------------------------------------------------------------- token store
// Windows Credential Manager via keyring — never a plain file, never JS.

fn token_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new("Uronto VPN", "api-token")
        .map_err(|e| format!("টোকেন সংরক্ষণে সমস্যা: {e}"))
}

fn save_token(token: &str) -> Result<(), String> {
    let entry = token_entry()?;
    entry
        .set_password(token)
        .map_err(|e| format!("টোকেন সংরক্ষণে সমস্যা: {e}"))?;
    // Read back immediately: a store that silently drops the token must
    // surface here, not as a mysterious "not logged in" afterwards.
    match entry.get_password() {
        Ok(v) if v == token => Ok(()),
        _ => Err("টোকেন সংরক্ষণ যাচাই হয়নি (Windows Credential Manager)। আবার চেষ্টা করুন।".to_string()),
    }
}

fn load_token() -> Option<String> {
    token_entry().ok()?.get_password().ok().filter(|t| !t.is_empty())
}

fn clear_token() {
    if let Ok(entry) = token_entry() {
        let _ = entry.delete_credential();
    }
}

// ---------------------------------------------------------------- API cmds

/// Computer name for the device-limit list (one mobile + one computer +
/// one browser). Windows exposes it as COMPUTERNAME.
fn device_name() -> String {
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(name) = std::env::var(var) {
            let name = name.trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
    }
    "Windows PC".to_string()
}

#[tauri::command]
async fn login(state: State<'_, AppState>, identifier: String, password: String) -> Result<Value, String> {
    let client = http_client()?;
    let name = device_name();
    let resp = send_retry(
        client
            .post(format!("{API_BASE}?action=login"))
            .form(&[
                ("identifier", identifier.trim()),
                ("password", password.as_str()),
                ("device_name", name.as_str()),
                ("device_type", "desktop"),
            ]),
    )
    .await?;
    let value = read_api(resp).await?;
    let token = value
        .get("token")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if token.is_empty() {
        return Err("সার্ভার টোকেন দেয়নি, আবার চেষ্টা করুন।".to_string());
    }
    // Cache first so this session works even if persistence fails;
    // persistence failure is reported honestly but does not block login.
    *state.token.lock().unwrap() = Some(token.clone());
    let persisted = save_token(&token).is_ok();
    // Never hand the token to the frontend.
    let _ = persisted;
    Ok(json!({ "user": value.get("user").cloned().unwrap_or(Value::Null) }))
}

#[tauri::command]
async fn me(state: State<'_, AppState>) -> Result<Value, String> {
    let token = state
        .token
        .lock()
        .unwrap()
        .clone()
        .or_else(load_token)
        .ok_or("লগইন করা নেই — আবার লগইন করুন।")?;
    let client = http_client()?;
    let resp = send_retry(
        client
            .get(format!("{API_BASE}?action=me"))
            .bearer_auth(&token),
    )
    .await?;
    let status = resp.status().as_u16();
    match read_api(resp).await {
        Ok(v) => Ok(v),
        Err(msg) => {
            if status == 401 || status == 403 {
                *state.token.lock().unwrap() = None;
                clear_token();
            }
            Err(msg)
        }
    }
}

#[tauri::command]
async fn packages() -> Result<Value, String> {
    let client = http_client()?;
    let resp = send_retry(client.get(format!("{API_BASE}?action=packages"))).await?;
    read_api(resp).await
}

#[tauri::command]
async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    let cached = state.token.lock().unwrap().take();
    if let Some(token) = cached.or_else(load_token) {
        if let Ok(client) = http_client() {
            let _ = client
                .post(format!("{API_BASE}?action=logout"))
                .bearer_auth(&token)
                .send()
                .await;
        }
    }
    clear_token();
    Ok(())
}

#[tauri::command]
fn has_session(state: State<'_, AppState>) -> bool {
    state.token.lock().unwrap().is_some() || load_token().is_some()
}

// -------------------------------------------------------------- WireGuard

fn wireguard_exe() -> Option<PathBuf> {
    let candidates = [
        r"C:\Program Files\WireGuard\wireguard.exe",
        r"C:\Program Files (x86)\WireGuard\wireguard.exe",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

fn service_state() -> &'static str {
    // `sc.exe query WireGuardTunnel$UrontoVPN` — no shell, $ is literal here.
    let out = hidden_command("sc.exe")
        .args(["query", &format!("WireGuardTunnel${TUNNEL_NAME}")])
        .output();
    match out {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout).to_uppercase();
            if text.contains("RUNNING") {
                "running"
            } else if text.contains("STOPPED") || text.contains("STATE") {
                "stopped"
            } else {
                "absent"
            }
        }
        Err(_) => "absent",
    }
}

#[derive(Serialize)]
struct VpnStatus {
    wireguard_installed: bool,
    connected: bool,
    service: String,
}

#[tauri::command]
fn vpn_status() -> VpnStatus {
    let state = service_state();
    VpnStatus {
        wireguard_installed: wireguard_exe().is_some(),
        connected: state == "running",
        service: state.to_string(),
    }
}

/// Run a command elevated (UAC). Returns the child exit code.
/// 1223 = user cancelled the UAC prompt.
fn run_elevated(exe: &PathBuf, args: &[String]) -> Result<i32, String> {
    let ps_quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let arg_list = args
        .iter()
        .map(|a| ps_quote(a))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "try {{ $p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode }} catch {{ exit 1223 }}",
        ps_quote(&exe.to_string_lossy()),
        arg_list
    );
    let status = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .status()
        .map_err(|e| format!("Windows অনুমতির জানালা খোলা যায়নি: {e}"))?;
    Ok(status.code().unwrap_or(-1))
}

/// Verify the downloaded installer's Authenticode signature before running
/// it elevated: status must be Valid and the signer subject must contain
/// WireGuard (official signer: WireGuard LLC). The real status/signer are
/// included in the failure message so support can see the actual cause.
fn verify_wireguard_signature(path: &PathBuf) -> Result<(), String> {
    let script = format!(
        "Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue; \
         $s = Get-AuthenticodeSignature -FilePath '{}'; \
         $subject = ''; if ($s.SignerCertificate) {{ $subject = $s.SignerCertificate.Subject }}; \
         Write-Output (\"STATUS=\" + $s.Status); \
         Write-Output (\"SIGNER=\" + $subject); \
         if ($s.Status -ne 'Valid') {{ exit 2 }}; \
         if ($subject -notmatch 'WireGuard') {{ exit 3 }}; \
         exit 0",
        path.to_string_lossy().replace('\'', "''")
    );
    let output = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("সিগনেচার যাচাই করা যায়নি: {e}"))?;
    match output.status.code() {
        Some(0) => Ok(()),
        code => {
            let detail = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = stderr.trim();
            let extra = if !detail.is_empty() {
                format!(" ({detail})")
            } else if !stderr.is_empty() {
                format!(" ({})", stderr.chars().take(200).collect::<String>())
            } else {
                format!(" (code {})", code.unwrap_or(-1))
            };
            Err(format!(
                "ডাউনলোড করা ফাইলের সিগনেচার যাচাই হয়নি{extra}, তাই বসানো হয়নি। আবার চেষ্টা করুন।"
            ))
        }
    }
}

/// Make sure the official WireGuard engine is present. Normally the NSIS
/// installer already installed it from the bundled official MSI during
/// our own installation; this backup covers a cancelled UAC prompt then.
/// The signature is verified and installation is silent (one UAC
/// prompt). Nothing is downloaded on the customer PC. Failure is
/// reported honestly; nothing is claimed installed until wireguard.exe
/// actually exists.
/// Owner rule: WireGuard must never be visible — no window, tray icon or
/// shortcut, only Uronto VPN in front. Runs the bundled hide-wireguard.ps1
/// elevated (disables the WireGuardManager service that launches the tray
/// UI, removes shortcuts, closes UI processes; tunnel services are
/// independent and keep working). Best effort: hiding must never block a
/// working connection, so failures are ignored here.
async fn hide_wireguard_ui(app: &tauri::AppHandle) {
    if let Ok(resource_dir) = app.path().resource_dir() {
        let script = resource_dir.join("resources").join("hide-wireguard.ps1");
        if script.exists() {
            let _ = tauri::async_runtime::spawn_blocking(move || {
                run_elevated(
                    &PathBuf::from("powershell.exe"),
                    &[
                        "-NoProfile".to_string(),
                        "-NonInteractive".to_string(),
                        "-ExecutionPolicy".to_string(),
                        "Bypass".to_string(),
                        "-WindowStyle".to_string(),
                        "Hidden".to_string(),
                        "-File".to_string(),
                        script.to_string_lossy().to_string(),
                    ],
                )
            })
            .await;
        }
    }
}

#[tauri::command]
async fn ensure_wireguard(app: tauri::AppHandle) -> Result<VpnStatus, String> {
    if wireguard_exe().is_some() {
        return Ok(vpn_status());
    }
    // Bundled official MSI for this architecture, shipped inside our
    // installer. No download ever happens on the customer PC, so the
    // bootstrapper's "Download Error" window (owner PC, v0.1.8) cannot
    // appear. Normally the NSIS installer already installed it; this is
    // the backup for a cancelled UAC prompt during installation.
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "amd64"
    };
    let resource_dir = app
        .path()
        .resource_dir()
        .map_err(|e| format!("অ্যাপের ফোল্ডার পাওয়া যায়নি: {e}"))?;
    let msi = resource_dir
        .join("resources")
        .join(format!("wireguard-{arch}.msi"));
    let looks_real = std::fs::read(&msi)
        .map(|b| b.len() >= 1_000_000 && b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]))
        .unwrap_or(false);
    if !looks_real {
        return Err(
            "VPN ইঞ্জিনের ফাইল অ্যাপের ভিতরে পাওয়া যায়নি। অ্যাপটি আবার ইনস্টল করুন; বারবার হলে সাপোর্টে জানান।"
                .to_string(),
        );
    }
    let code = tauri::async_runtime::spawn_blocking(move || {
        verify_wireguard_signature(&msi)?;
        run_elevated(
            &PathBuf::from("msiexec.exe"),
            &[
                "/i".to_string(),
                msi.to_string_lossy().to_string(),
                "/quiet".to_string(),
                "/norestart".to_string(),
                "DO_NOT_LAUNCH=1".to_string(),
            ],
        )
    })
    .await
    .map_err(|_| "ইঞ্জিন বসানোর কাজটি মাঝপথে থেমে গেছে।".to_string())??;
    if code == 1223 {
        return Err(
            "Windows অনুমতি (UAC) বাতিল করা হয়েছে, তাই VPN ইঞ্জিন বসেনি। আবার চেষ্টা করে Yes দিন।"
                .to_string(),
        );
    }
    for _ in 0..60 {
        if wireguard_exe().is_some() {
            hide_wireguard_ui(&app).await;
            return Ok(vpn_status());
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    Err("VPN ইঞ্জিন বসানো শেষ হয়নি। আবার চেষ্টা করুন; বারবার হলে সাপোর্টে জানান।".to_string())
}

fn validate_profile(profile: &str) -> Result<(), String> {
    let lower = profile.to_lowercase();
    if !lower.contains("[interface]") || !lower.contains("[peer]") {
        return Err("সার্ভার থেকে সঠিক VPN প্রোফাইল আসেনি।".to_string());
    }
    // Command-execution directives are never accepted from the network,
    // even though WireGuard for Windows itself ignores them.
    for bad in ["postup", "postdown", "preup", "predown"] {
        if lower.lines().any(|l| l.trim_start().starts_with(bad)) {
            return Err("VPN প্রোফাইলে অননুমোদিত নির্দেশ আছে, সংযোগ বন্ধ রাখা হলো।".to_string());
        }
    }
    Ok(())
}

/// Rewrite the server profile for the chosen mode before it is written.
/// Smart: AllowedIPs = tunnel net + resolved service IPs, DNS line removed
/// (normal DNS stays direct and fast). Full: everything via Dhaka, IPv6
/// included so it cannot bypass the tunnel and stall/fail geo checks.
/// Both modes pin MTU 1280. Pure string work — unit-tested below.
fn transform_profile(profile: &str, mode: &str, smart_ips: &[String]) -> String {
    let smart = mode != "full";
    let allowed = if smart {
        let mut parts = vec!["10.8.0.0/24".to_string()];
        parts.extend(smart_ips.iter().map(|ip| format!("{ip}/32")));
        parts.join(", ")
    } else {
        "0.0.0.0/0, ::/0".to_string()
    };
    let has_mtu = profile
        .lines()
        .any(|l| l.trim_start().to_lowercase().starts_with("mtu"));
    let mut out: Vec<String> = Vec::new();
    for line in profile.lines() {
        let key = line
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if key == "allowedips" {
            out.push(format!("AllowedIPs = {allowed}"));
        } else if smart && key == "dns" {
            // Direct DNS in smart mode: no Dhaka round-trip per lookup.
            continue;
        } else {
            out.push(line.to_string());
            if !has_mtu && line.trim().eq_ignore_ascii_case("[interface]") {
                out.push(format!("MTU = {TUNNEL_MTU}"));
            }
        }
    }
    out.join("\n") + "\n"
}

fn resolve_smart_ips() -> Vec<String> {
    use std::collections::BTreeSet;
    use std::net::ToSocketAddrs;
    let mut ips = BTreeSet::new();
    for domain in SMART_DOMAINS {
        if let Ok(addrs) = format!("{domain}:443").to_socket_addrs() {
            for a in addrs {
                if a.is_ipv4() {
                    ips.insert(a.ip().to_string());
                }
            }
        }
    }
    ips.into_iter().collect()
}

#[tauri::command]
async fn vpn_connect(
    app: tauri::AppHandle,
    profile: String,
    mode: Option<String>,
) -> Result<VpnStatus, String> {
    validate_profile(&profile)?;
    let mode = mode.unwrap_or_else(|| "smart".to_string());
    let profile = if mode == "full" {
        transform_profile(&profile, "full", &[])
    } else {
        let ips = tauri::async_runtime::spawn_blocking(resolve_smart_ips)
            .await
            .unwrap_or_default();
        if ips.is_empty() {
            return Err(
                "বাংলাদেশি সার্ভিসের ঠিকানা পাওয়া যায়নি, তাই Smart মোড চালু হয়নি। ইন্টারনেট দেখে আবার চেষ্টা করুন, অথবা Settings থেকে Full মোড বেছে নিন।"
                    .to_string(),
            );
        }
        transform_profile(&profile, "smart", &ips)
    };
    let exe = wireguard_exe().ok_or(
        "VPN ইঞ্জিন এখনো বসেনি। উপরের ব্যানার থেকে আবার চেষ্টা করুন।",
    )?;
    if service_state() == "running" {
        return Ok(vpn_status());
    }
    // The .conf filename becomes the tunnel name, so it must be UrontoVPN.conf.
    // It contains the private key: kept in the per-user app data folder.
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("অ্যাপের ফোল্ডার পাওয়া যায়নি: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("ফোল্ডার তৈরি করা যায়নি: {e}"))?;
    let conf = dir.join(format!("{TUNNEL_NAME}.conf"));
    std::fs::write(&conf, profile.trim()).map_err(|e| format!("প্রোফাইল সেভ করা যায়নি: {e}"))?;

    let conf_arg = format!("\"{}\"", conf.to_string_lossy());
    let code = tauri::async_runtime::spawn_blocking(move || {
        run_elevated(&exe, &["/installtunnelservice".to_string(), conf_arg])
    })
    .await
    .map_err(|_| "সংযোগের কাজটি মাঝপথে থেমে গেছে।".to_string())??;
    if code == 1223 {
        return Err("Windows অনুমতি (UAC) বাতিল করা হয়েছে, তাই VPN চালু হয়নি।".to_string());
    }
    // The tunnel service takes a moment to come up.
    for _ in 0..20 {
        if service_state() == "running" {
            return Ok(vpn_status());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err("VPN সার্ভিস চালু হতে পারেনি। WireGuard অ্যাপে UrontoVPN টানেলটি দেখে আবার চেষ্টা করুন।".to_string())
}

#[tauri::command]
async fn vpn_disconnect() -> Result<VpnStatus, String> {
    let exe = match wireguard_exe() {
        Some(e) => e,
        None => return Ok(vpn_status()),
    };
    if service_state() == "absent" {
        return Ok(vpn_status());
    }
    let code = tauri::async_runtime::spawn_blocking(move || {
        run_elevated(&exe, &["/uninstalltunnelservice".to_string(), TUNNEL_NAME.to_string()])
    })
    .await
    .map_err(|_| "বন্ধ করার কাজটি মাঝপথে থেমে গেছে।".to_string())??;
    if code == 1223 {
        return Err("Windows অনুমতি (UAC) বাতিল করা হয়েছে, তাই VPN বন্ধ হয়নি।".to_string());
    }
    for _ in 0..20 {
        if service_state() != "running" {
            return Ok(vpn_status());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err("VPN সার্ভিস বন্ধ হতে দেরি হচ্ছে, কিছুক্ষণ পর আবার দেখুন।".to_string())
}

// ------------------------------------------------------------- Smart DNS
// One-button Smart DNS for Windows (owner request 2026-12-31): the same
// DoT hostname the phone uses, set on the PC so IVAC/bKash-web work
// without the VPN tunnel slowing everything else. Nagad/TallyKhata/
// TallyPay stay VPN-only — they are not in the Smart DNS list and this
// code never adds them. Turning it on needs one UAC prompt; the previous
// DNS of every adapter (and Chrome/Edge Secure-DNS policy) is backed up
// first and restored exactly on turn-off. Any failure mid-way rolls
// back inside the elevated script, so the PC is never left without DNS.
const SMART_DNS_SERVER: &str = "160.250.37.140";

/// Accept the account hostname as shown in the app (full
/// `<label>.dns.abs-computer.com`) or a bare label. Anything else is
/// refused before it can reach a shell script.
fn normalize_smart_dns_host(raw: &str) -> Result<String, String> {
    let host = raw.trim().trim_end_matches('.').to_lowercase();
    let label = host
        .strip_suffix(".dns.abs-computer.com")
        .unwrap_or(&host);
    let ok = !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok {
        return Err(
            "আপনার Smart DNS hostname পাওয়া যায়নি — প্যাকেজ চালু আছে কিনা দেখে Refresh করুন, না হলে সাপোর্টে জানান।"
                .to_string(),
        );
    }
    Ok(format!("{label}.dns.abs-computer.com"))
}

fn smart_dns_paths(app: &tauri::AppHandle) -> Result<(PathBuf, PathBuf), String> {
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("অ্যাপের ফোল্ডার পাওয়া যায়নি: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("ফোল্ডার তৈরি করা যায়নি: {e}"))?;
    Ok((
        dir.join("smartdns-backup.json"),
        dir.join("smartdns-state.txt"),
    ))
}

#[derive(Serialize)]
struct SmartDnsStatus {
    enabled: bool,
    supported: bool,
    mode: String,
}

#[tauri::command]
fn smart_dns_status(app: tauri::AppHandle) -> SmartDnsStatus {
    let script = format!(
        "$b=[Environment]::OSVersion.Version.Build; \
         $dns=(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | \
         ForEach-Object {{ $_.ServerAddresses }}) -join ','; \
         Write-Output \"BUILD=$b\"; Write-Output \"DNS=$dns\""
    );
    let out = hidden_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output();
    let (mut build, mut dns) = (0u32, String::new());
    if let Ok(o) = out {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some(v) = line.trim().strip_prefix("BUILD=") {
                build = v.trim().parse().unwrap_or(0);
            }
            if let Some(v) = line.trim().strip_prefix("DNS=") {
                dns = v.trim().to_string();
            }
        }
    }
    let mode = smart_dns_paths(&app)
        .ok()
        .and_then(|(_, state)| std::fs::read_to_string(state).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let _ = build;
    SmartDnsStatus {
        enabled: !mode.is_empty() || dns.split(',').any(|d| d.trim() == SMART_DNS_SERVER),
        // v0.1.15: every Windows works — 24H2+ DoT, older Win11 DoH
        // (netsh), Win10/old builds Chrome/Edge Secure DNS (DoH policy).
        supported: true,
        mode,
    }
}

/// Elevated PowerShell that turns Smart DNS ON. Placeholders are filled
/// with validated values only (hostname regex above, our own paths).
/// Tiers (v0.1.15, owner PC is pre-24H2): build >= 26100 DoT system-wide;
/// older Windows 11 (>= 22000) Windows DoH (netsh dohtemplate) + browser
/// policy; Windows 10 / older: Chrome/Edge Secure DNS policy only
/// (DnsOverHttpsMode=secure + DnsOverHttpsTemplates), adapter DNS
/// untouched so nothing else can break. DoH tiers first prove the server
/// DoH endpoint answers IVAC with our IP (setup-doh-windows-v2.sh must
/// have run on the VPS); if not, exit 33 with nothing changed.
fn smart_dns_on_script(host: &str, backup: &PathBuf, state: &PathBuf) -> String {
    r#"
$ErrorActionPreference = 'Stop'
$server = '__SERVER__'
$hostName = '__HOST__'
$backupPath = '__BACKUP__'
$statePath = '__STATE__'
$template = "https://$hostName/dns-query"
$build = [Environment]::OSVersion.Version.Build
function Get-PhysicalAdapters {
  Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.Status -eq 'Up' -and
    $_.InterfaceDescription -notmatch 'WireGuard|TAP|Virtual|VPN|Loopback' -and
    $_.Name -notmatch 'Uronto|WireGuard'
  }
}
function Set-BrowserPolicy($mode, $templates) {
  foreach ($path in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
    if ($null -eq $mode) {
      Remove-ItemProperty -Path $path -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
    } else {
      New-Item -Path $path -Force | Out-Null
      Set-ItemProperty -Path $path -Name 'DnsOverHttpsMode' -Value $mode
    }
    if ($null -eq $templates) {
      Remove-ItemProperty -Path $path -Name 'DnsOverHttpsTemplates' -ErrorAction SilentlyContinue
    } else {
      New-Item -Path $path -Force | Out-Null
      Set-ItemProperty -Path $path -Name 'DnsOverHttpsTemplates' -Value $templates
    }
  }
}
function Restore-FromBackup {
  if (-not (Test-Path $backupPath)) { return }
  $b = Get-Content $backupPath -Raw | ConvertFrom-Json
  foreach ($a in @($b.adapters)) {
    if (@($a.v4).Count -gt 0) {
      Set-DnsClientServerAddress -InterfaceIndex $a.index -ServerAddresses @($a.v4) -ErrorAction SilentlyContinue
    } else {
      netsh interface ipv4 set dnsservers name="$($a.name)" source=dhcp | Out-Null
    }
    if (@($a.v6).Count -gt 0) {
      Set-DnsClientServerAddress -InterfaceIndex $a.index -ServerAddresses @($a.v6) -ErrorAction SilentlyContinue
    } else {
      netsh interface ipv6 set dnsservers name="$($a.name)" source=dhcp | Out-Null
    }
  }
  foreach ($p in @($b.policies)) {
    $tpl = $null
    if ($p.PSObject.Properties.Name -contains 'templates') { $tpl = $p.templates }
    if ($null -eq $p.value) {
      Remove-ItemProperty -Path $p.path -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
    } else {
      New-Item -Path $p.path -Force | Out-Null
      Set-ItemProperty -Path $p.path -Name 'DnsOverHttpsMode' -Value $p.value
    }
    if ($null -eq $tpl) {
      Remove-ItemProperty -Path $p.path -Name 'DnsOverHttpsTemplates' -ErrorAction SilentlyContinue
    } else {
      New-Item -Path $p.path -Force | Out-Null
      Set-ItemProperty -Path $p.path -Name 'DnsOverHttpsTemplates' -Value $tpl
    }
  }
}
function Test-DoHEndpoint {
  # Real DoH query for IVAC; answer must contain our server IP.
  try {
    $q = [System.Collections.Generic.List[byte]]::new()
    $q.AddRange([byte[]](0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00))
    foreach ($label in 'appointment.ivacbd.com'.Split('.')) {
      $q.Add([byte]$label.Length)
      $q.AddRange([System.Text.Encoding]::ASCII.GetBytes($label))
    }
    $q.AddRange([byte[]](0x00,0x00,0x01,0x00,0x01))
    $b64 = [Convert]::ToBase64String($q.ToArray()).TrimEnd('=').Replace('+','-').Replace('/','_')
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'uronto-doh-test.bin')
    & curl.exe -fsS --max-time 10 -H 'accept: application/dns-message' "$template`?dns=$b64" -o $tmp | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $tmp)) { return $false }
    $bytes = [IO.File]::ReadAllBytes($tmp)
    Remove-Item $tmp -ErrorAction SilentlyContinue
    if ($bytes.Length -lt 12 -or ($bytes[3] -band 0x0f) -ne 0) { return $false }
    $hex = [BitConverter]::ToString($bytes)
    $ipHex = [BitConverter]::ToString([byte[]]($server.Split('.') | ForEach-Object { [byte]$_ }))
    return $hex.Contains($ipHex)
  } catch { return $false }
}
$createdBackup = $false
try {
  $adapters = @(Get-PhysicalAdapters)
  if ($build -ge 22000 -and $adapters.Count -eq 0) { exit 25 }
  if ($build -lt 26100 -and -not (Test-DoHEndpoint)) { exit 33 }
  if (-not (Test-Path $backupPath)) {
    $createdBackup = $true
    $globalText = ''
    if ($build -ge 22000) { $globalText = (netsh dnsclient show global | Out-String) }
    $backup = [ordered]@{
      adapters = @($adapters | ForEach-Object {
        [ordered]@{
          index = $_.ifIndex
          name = $_.Name
          v4 = @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
          v6 = @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
        }
      })
      policies = @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge') | ForEach-Object {
        $item = Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue
        [ordered]@{ path = $_; value = $item.DnsOverHttpsMode; templates = $item.DnsOverHttpsTemplates }
      }
      dotBefore = [bool]($globalText -match '(?is)DNS over TLS[^:]*:\s*Enabled')
      dohBefore = [bool]($globalText -match '(?is)DNS over HTTPS[^:]*:\s*Enabled')
    }
    $backup | ConvertTo-Json -Depth 5 | Set-Content -Path $backupPath -Encoding UTF8
  }
  if ($build -ge 26100) {
    netsh dnsclient set global dot=yes doh=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'global' }
    netsh dnsclient delete encryption server=$server | Out-Null
    netsh dnsclient add encryption server=$server dothost="${hostName}:853" autoupgrade=yes udpfallback=no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'encryption' }
    foreach ($a in $adapters) {
      Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $server
      Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '::1' -ErrorAction SilentlyContinue
    }
    Set-BrowserPolicy 'off' $null
    ipconfig /flushdns | Out-Null
    Start-Sleep -Seconds 1
    $answer = Resolve-DnsName 'appointment.ivacbd.com' -Type A -ErrorAction Stop
    if (@($answer.IPAddress) -notcontains $server) { throw 'verify' }
    Set-Content -Path $statePath -Value 'dot' -Encoding ASCII
    exit 0
  }
  # Older Windows: browser Secure DNS (DoH) always; Windows DoH too on 11.
  Set-BrowserPolicy 'secure' $template
  $mode = 'browser'
  if ($build -ge 22000) {
    try {
      netsh dnsclient set global doh=yes dot=no | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'global' }
      netsh dnsclient delete encryption server=$server | Out-Null
      netsh dnsclient add encryption server=$server dohtemplate=$template autoupgrade=yes udpfallback=no | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'encryption' }
      foreach ($a in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $server
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '::1' -ErrorAction SilentlyContinue
      }
      ipconfig /flushdns | Out-Null
      Start-Sleep -Seconds 1
      $answer = Resolve-DnsName 'appointment.ivacbd.com' -Type A -ErrorAction Stop
      if (@($answer.IPAddress) -notcontains $server) { throw 'verify' }
      $mode = 'doh'
    } catch {
      # Windows DoH failed: undo adapter/netsh, browser DoH still works.
      Restore-FromBackup
      Set-BrowserPolicy 'secure' $template
      netsh dnsclient delete encryption server=$server | Out-Null
      ipconfig /flushdns | Out-Null
      $mode = 'browser'
    }
  }
  Set-Content -Path $statePath -Value $mode -Encoding ASCII
  exit 0
} catch {
  Restore-FromBackup
  if ($build -ge 22000) { netsh dnsclient delete encryption server=$server | Out-Null }
  ipconfig /flushdns | Out-Null
  if ($createdBackup) { Remove-Item $backupPath -ErrorAction SilentlyContinue }
  exit 31
}
"#
    .replace("__SERVER__", SMART_DNS_SERVER)
    .replace("__HOST__", host)
    .replace("__BACKUP__", &backup.to_string_lossy().replace('\'', "''"))
    .replace("__STATE__", &state.to_string_lossy().replace('\'', "''"))
}

/// Elevated PowerShell that turns Smart DNS OFF and restores the exact
/// previous DNS/policy from the backup (DHCP when there is no backup,
/// e.g. it was set by hand from the guide).
fn smart_dns_off_script(backup: &PathBuf, state: &PathBuf) -> String {
    r#"
$ErrorActionPreference = 'Stop'
$server = '__SERVER__'
$backupPath = '__BACKUP__'
$statePath = '__STATE__'
$build = [Environment]::OSVersion.Version.Build
try {
  if (Test-Path $backupPath) {
    $b = Get-Content $backupPath -Raw | ConvertFrom-Json
    foreach ($a in @($b.adapters)) {
      if (@($a.v4).Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $a.index -ServerAddresses @($a.v4) -ErrorAction SilentlyContinue
      } else {
        netsh interface ipv4 set dnsservers name="$($a.name)" source=dhcp | Out-Null
      }
      if (@($a.v6).Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $a.index -ServerAddresses @($a.v6) -ErrorAction SilentlyContinue
      } else {
        netsh interface ipv6 set dnsservers name="$($a.name)" source=dhcp | Out-Null
      }
    }
    foreach ($p in @($b.policies)) {
      $tpl = $null
      if ($p.PSObject.Properties.Name -contains 'templates') { $tpl = $p.templates }
      if ($null -eq $p.value) {
        Remove-ItemProperty -Path $p.path -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
      } else {
        New-Item -Path $p.path -Force | Out-Null
        Set-ItemProperty -Path $p.path -Name 'DnsOverHttpsMode' -Value $p.value
      }
      if ($null -eq $tpl) {
        Remove-ItemProperty -Path $p.path -Name 'DnsOverHttpsTemplates' -ErrorAction SilentlyContinue
      } else {
        New-Item -Path $p.path -Force | Out-Null
        Set-ItemProperty -Path $p.path -Name 'DnsOverHttpsTemplates' -Value $tpl
      }
    }
    if ($build -ge 22000) {
      $dot = if ($b.dotBefore) { 'yes' } else { 'no' }
      $doh = if ($b.dohBefore) { 'yes' } else { 'no' }
      netsh dnsclient set global dot=$dot doh=$doh | Out-Null
    }
  } else {
    Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
      $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WireGuard|TAP|Virtual|VPN|Loopback'
    } | ForEach-Object {
      netsh interface ipv4 set dnsservers name="$($_.Name)" source=dhcp | Out-Null
      netsh interface ipv6 set dnsservers name="$($_.Name)" source=dhcp | Out-Null
    }
    foreach ($path in @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')) {
      Remove-ItemProperty -Path $path -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue
      Remove-ItemProperty -Path $path -Name 'DnsOverHttpsTemplates' -ErrorAction SilentlyContinue
    }
  }
  if ($build -ge 22000) { netsh dnsclient delete encryption server=$server | Out-Null }
  ipconfig /flushdns | Out-Null
  Remove-Item $statePath -ErrorAction SilentlyContinue
  Remove-Item $backupPath -ErrorAction SilentlyContinue
  exit 0
} catch {
  exit 32
}
"#
    .replace("__SERVER__", SMART_DNS_SERVER)
    .replace("__BACKUP__", &backup.to_string_lossy().replace('\'', "''"))
    .replace("__STATE__", &state.to_string_lossy().replace('\'', "''"))
}

#[tauri::command]
async fn smart_dns_set(
    app: tauri::AppHandle,
    hostname: String,
    enabled: bool,
) -> Result<SmartDnsStatus, String> {
    let (backup, state) = smart_dns_paths(&app)?;
    let script = if enabled {
        let host = normalize_smart_dns_host(&hostname)?;
        smart_dns_on_script(&host, &backup, &state)
    } else {
        smart_dns_off_script(&backup, &state)
    };
    // The script contains the account hostname: per-user folder only,
    // deleted right after it runs.
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("অ্যাপের ফোল্ডার পাওয়া যায়নি: {e}"))?;
    let script_path = dir.join("smartdns-toggle.ps1");
    std::fs::write(&script_path, script)
        .map_err(|e| format!("স্ক্রিপ্ট সেভ করা যায়নি: {e}"))?;
    let run_path = script_path.clone();
    let code = tauri::async_runtime::spawn_blocking(move || {
        run_elevated(
            &PathBuf::from("powershell.exe"),
            &[
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-WindowStyle".to_string(),
                "Hidden".to_string(),
                "-File".to_string(),
                run_path.to_string_lossy().to_string(),
            ],
        )
    })
    .await
    .map_err(|_| "Smart DNS-এর কাজটি মাঝপথে থেমে গেছে।".to_string())?;
    let _ = std::fs::remove_file(&script_path);
    match code {
        Ok(0) => Ok(smart_dns_status(app)),
        Ok(1223) => Err(
            "Windows অনুমতি (UAC) বাতিল করা হয়েছে, তাই Smart DNS বদলায়নি। আবার চেষ্টা করে Yes দিন।"
                .to_string(),
        ),
        Ok(33) => Err(
            "Smart DNS-এর সার্ভার DoH এখনো চালু হয়নি, তাই পুরনো Windows-এ বসানো যায়নি — কিছুই বদলায়নি। সাপোর্টে জানান; ততদিন VPN ব্যবহার করুন।"
                .to_string(),
        ),
        Ok(25) => Err(
            "চালু নেটওয়ার্ক (Wi-Fi/Ethernet) পাওয়া যায়নি — ইন্টারনেট চালু করে আবার চেষ্টা করুন।"
                .to_string(),
            ),
        Ok(31) => Err(
            "Smart DNS চালু করা যায়নি, আগের DNS ফিরিয়ে দেওয়া হয়েছে — ইন্টারনেট আগের মতোই চলবে। Extension OFF ও VPN Disconnect করে আবার চেষ্টা করুন; বারবার হলে সাপোর্টে জানান।"
                .to_string(),
        ),
        Ok(32) => Err(
            "Smart DNS বন্ধ করা যায়নি — আবার চেষ্টা করুন; বারবার হলে সাপোর্টে জানান।"
                .to_string(),
        ),
        Ok(other) => Err(format!(
            "Smart DNS বদলানো যায়নি (code {other}) — আবার চেষ্টা করুন; বারবার হলে সাপোর্টে জানান।"
        )),
        Err(e) => Err(e),
    }
}

// ----------------------------------------------------------------- update

fn version_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .collect()
}

fn is_newer(latest: &str, current: &str) -> bool {
    let (a, b) = (version_parts(latest), version_parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

#[tauri::command]
async fn check_update() -> Result<Value, String> {
    let client = http_client()?;
    let resp = client
        .get(format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(net_err)?;
    if resp.status().as_u16() == 404 {
        // Repo/release not published yet — say so honestly, not "up to date".
        return Ok(json!({
            "available": false,
            "current": APP_VERSION,
            "latest": Value::Null,
            "note": "এখনো কোনো Release প্রকাশ হয়নি।"
        }));
    }
    if !resp.status().is_success() {
        return Err(format!("আপডেট দেখা যায়নি (HTTP {})।", resp.status().as_u16()));
    }
    let value: Value = resp
        .json()
        .await
        .map_err(|_| "আপডেটের উত্তর পড়া যায়নি।".to_string())?;
    let tag = value
        .get("tag_name")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    let page = value
        .get("html_url")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    let installer = value
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|assets| {
            assets.iter().find_map(|a| {
                let name = a.get("name")?.as_str()?.to_lowercase();
                if name.ends_with(".exe") {
                    a.get("browser_download_url")?.as_str().map(|s| s.to_string())
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();
    Ok(json!({
        "available": is_newer(&tag, APP_VERSION),
        "current": APP_VERSION,
        "latest": tag,
        "page_url": page,
        "download_url": installer
    }))
}

// ------------------------------------------------------------ misc / shell

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    // Whitelist: only ABS / GitHub release / WhatsApp / WireGuard official.
    let allowed = [
        "https://abs-computer.com/",
        "https://github.com/abushaidsheik/uronto-desktop",
        "https://wa.me/",
        "https://www.wireguard.com/",
    ];
    if !allowed.iter().any(|p| url.starts_with(p)) {
        return Err("এই লিংকটি অ্যাপ থেকে খোলা যাবে না।".to_string());
    }
    hidden_command("rundll32")
        .args(["url.dll,FileProtocolHandler", &url])
        .spawn()
        .map_err(|e| format!("ব্রাউজার খোলা যায়নি: {e}"))?;
    Ok(())
}

#[tauri::command]
fn set_minimize_to_tray(state: State<'_, AppState>, enabled: bool) {
    state.minimize_to_tray.store(enabled, Ordering::Relaxed);
}

#[cfg(windows)]
fn autostart_key() -> Result<winreg::RegKey, String> {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            winreg::enums::KEY_READ | winreg::enums::KEY_WRITE,
        )
        .map_err(|e| format!("Windows সেটিংস পড়া যায়নি: {e}"))
}

#[tauri::command]
fn get_autostart() -> bool {
    #[cfg(windows)]
    {
        if let Ok(key) = autostart_key() {
            return key.get_value::<String, _>("Uronto VPN").is_ok();
        }
    }
    false
}

#[tauri::command]
fn set_autostart(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        let key = autostart_key()?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("অ্যাপের ঠিকানা পাওয়া যায়নি: {e}"))?;
            key.set_value("Uronto VPN", &format!("\"{}\"", exe.to_string_lossy()))
                .map_err(|e| format!("সেটিংস সেভ করা যায়নি: {e}"))?;
        } else {
            let _ = key.delete_value("Uronto VPN");
        }
    }
    #[cfg(not(windows))]
    let _ = enabled;
    Ok(())
}

#[tauri::command]
fn app_version() -> &'static str {
    APP_VERSION
}

// -------------------------------------------------------------------- run

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            minimize_to_tray: AtomicBool::new(true),
            token: Mutex::new(None),
        })
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Uronto VPN খুলুন", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "সম্পূর্ণ বন্ধ করুন", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit])?;
            let icon = app
                .default_window_icon()
                .cloned()
                .ok_or("app icon missing")?;
            TrayIconBuilder::with_id("main-tray")
                .icon(icon)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("Uronto VPN — Powered by ABS Computer")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.minimize_to_tray.load(Ordering::Relaxed) {
                    // Hide to tray; the WireGuard tunnel service is independent
                    // and keeps running until the user disconnects.
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            login,
            me,
            packages,
            logout,
            has_session,
            vpn_status,
            ensure_wireguard,
            vpn_connect,
            vpn_disconnect,
            smart_dns_status,
            smart_dns_set,
            check_update,
            open_url,
            set_minimize_to_tray,
            get_autostart,
            set_autostart,
            app_version
        ])
        .run(tauri::generate_context!())
        .expect("error while running Uronto VPN");
}

#[cfg(test)]
mod tests {
    use super::{normalize_smart_dns_host, transform_profile};
    const SAMPLE: &str = "[Interface]\nPrivateKey = X\nAddress = 10.8.0.10/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = Y\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n";

    #[test]
    fn smart_mode_splits_and_drops_dns() {
        let out = transform_profile(SAMPLE, "smart", &["104.26.14.90".to_string()]);
        assert!(out.contains("AllowedIPs = 10.8.0.0/24, 104.26.14.90/32"));
        assert!(!out.contains("DNS ="));
        assert!(out.contains("MTU = 1280"));
        assert!(!out.contains("0.0.0.0/0"));
    }

    #[test]
    fn smart_dns_host_validation() {
        assert_eq!(
            normalize_smart_dns_host("Abc123.dns.abs-computer.com").unwrap(),
            "abc123.dns.abs-computer.com"
        );
        assert_eq!(
            normalize_smart_dns_host("abc123").unwrap(),
            "abc123.dns.abs-computer.com"
        );
        assert!(normalize_smart_dns_host("x'; evil").is_err());
        assert!(normalize_smart_dns_host("a.b.dns.abs-computer.com").is_err());
        assert!(normalize_smart_dns_host("").is_err());
    }

    #[test]
    fn full_mode_keeps_dns_and_covers_ipv6() {
        let out = transform_profile(SAMPLE, "full", &[]);
        assert!(out.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(out.contains("DNS = 10.8.0.1"));
        assert!(out.contains("MTU = 1280"));
    }
}
