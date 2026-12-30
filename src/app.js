"use strict";
/* Uronto VPN Desktop — frontend. All network + VPN work happens in Rust
   commands (window.__TAURI__.core.invoke); the token never reaches JS. */
const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args || {});
const $ = (id) => document.getElementById(id);
const PRODUCT_URL = "https://abs-computer.com/uronto-vpn.php";
const WHATSAPP_URL =
  "https://wa.me/8801720992323?text=" +
  encodeURIComponent("আসসালামু আলাইকুম, Uronto VPN নিয়ে সাহায্য দরকার।");

const state = {
  user: null,
  order: null, // current order from action=me (profile lives here, in memory only)
  connected: false,
  wireguardInstalled: true,
  busy: false,
  smartDns: false,
  smartDnsBusy: false,
  updateUrl: "",
};

/* ------------------------------------------------------------ theme */
function applyTheme(choice) {
  localStorage.setItem("uronto-theme", choice);
  const dark =
    choice === "dark" ||
    (choice === "system" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.querySelectorAll("#themeSeg button").forEach((b) =>
    b.classList.toggle("on", b.dataset.themeChoice === choice)
  );
}
window
  .matchMedia("(prefers-color-scheme: dark)")
  .addEventListener("change", () => {
    if ((localStorage.getItem("uronto-theme") || "system") === "system")
      applyTheme("system");
  });

/* ------------------------------------------------------------ toast */
let toastTimer = null;
function toast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
}

/* ------------------------------------------------------------ helpers */
function isActiveOrder(o) {
  return ["active", "approved", "paid", "running"].includes(
    String(o.status || "").toLowerCase()
  );
}
function hasProfile(o) {
  const p = String((o && (o.profile_conf || o.profile)) || "");
  return p.toLowerCase().includes("[interface]") && p.toLowerCase().includes("[peer]");
}
function bnNum(n) {
  return String(n).replace(/\d/g, (d) => "০১২৩৪৫৬৭৮৯"[d]);
}
function fmtDate(s) {
  if (!s) return "—";
  const d = new Date(String(s).replace(" ", "T"));
  if (isNaN(d)) return String(s);
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
}
async function openUrl(url) {
  try {
    await invoke("open_url", { url });
  } catch (e) {
    toast(String(e));
  }
}

/* ------------------------------------------------------------ views */
function showView(name) {
  document.querySelectorAll(".menu-item").forEach((b) =>
    b.classList.toggle("on", b.dataset.view === name)
  );
  ["home", "packages", "account", "settings"].forEach((v) =>
    $("view-" + v).classList.toggle("hidden", v !== name)
  );
  if (name === "packages") loadPackages();
}
function showLogin() {
  $("loginView").classList.remove("hidden");
  $("appView").classList.add("hidden");
}
function showApp() {
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
}

/* ------------------------------------------------------------ data */
function renderMe(me) {
  const user = me.user || {};
  state.user = user;
  const orders = Array.isArray(me.orders) ? me.orders : [];
  state.order = me.current || orders.find(isActiveOrder) || orders[0] || null;
  const o = state.order || {};

  const name = user.name || user.full_name || "User · ব্যবহারকারী";
  $("userName").textContent = name;
  $("avatar").textContent = (name.trim()[0] || "U").toUpperCase();
  $("userId").textContent = user.phone || user.mobile || user.email || user.identifier || "";
  $("accName").textContent = name;
  $("accPhone").textContent = user.phone || user.mobile || "—";
  $("accEmail").textContent = user.email || "—";

  const pkgBn = o.package_name_bn || o.package_name || o.package || "";
  const pkgMap = { "বেসিক": "Basic", "প্রিমিয়াম": "Premium", "কম্বো": "Combo" };
  const pkg = o.package_name_en || pkgMap[pkgBn] || pkgBn || "No package · কোনো প্যাকেজ নেই";
  const days = o.days_left != null && o.days_left !== "" ? Number(o.days_left) : null;
  $("planName").textContent = pkg;
  const badge = $("planBadge");
  badge.textContent = state.order && isActiveOrder(o) ? "ACTIVE" : "INACTIVE";
  badge.classList.toggle("hidden", !state.order);
  $("planDays").textContent =
    days != null && !isNaN(days) ? Math.max(days, 0) + " days left · মেয়াদ বাকি " + bnNum(Math.max(days, 0)) + " দিন" : "Expiry — · মেয়াদ —";
  $("planBar").style.width =
    days != null && !isNaN(days) ? Math.min(100, Math.max(0, (days / 30) * 100)) + "%" : "0";
  $("pkgName").textContent = pkg;
  $("pkgStatus").textContent = state.order
    ? isActiveOrder(o)
      ? "Active · চালু আছে"
      : o.status || "Inactive · বন্ধ"
    : "—";
  $("pkgExpiry").textContent = fmtDate(o.expires_at || o.expiry);
  $("hostname").textContent = o.hostname || "—";
  $("accPkg").textContent = pkg;
  $("accDays").textContent =
    days != null && !isNaN(days) ? Math.max(days, 0) + " days · " + bnNum(Math.max(days, 0)) + " দিন" : "—";
  renderDevices(me.devices);
  updateConnectHint();
}

/* Signed-in devices (optional me.devices; hidden when absent).
   Device limit: one mobile + one computer + one browser.
   Built with textContent only — device names come from the server. */
function renderDevices(devices) {
  const box = $("accDevices");
  box.textContent = "";
  const list = Array.isArray(devices) ? devices : [];
  box.classList.toggle("hidden", !list.length);
  if (!list.length) return;
  const head = document.createElement("div");
  head.className = "kv";
  const headLabel = document.createElement("span");
  headLabel.textContent = "Devices · ডিভাইস";
  const headVal = document.createElement("b");
  headVal.textContent = "1 mobile + 1 computer + 1 browser";
  head.append(headLabel, headVal);
  box.appendChild(head);
  const labels = {
    android: "Mobile · মোবাইল", mobile: "Mobile · মোবাইল", phone: "Mobile · মোবাইল",
    desktop: "Computer · কম্পিউটার", windows: "Computer · কম্পিউটার",
    computer: "Computer · কম্পিউটার", pc: "Computer · কম্পিউটার",
    extension: "Browser · ব্রাউজার", browser: "Browser · ব্রাউজার",
  };
  list.forEach((d) => {
    const type = String(d.device_type || d.type || "").toLowerCase();
    const row = document.createElement("div");
    row.className = "kv";
    const label = document.createElement("span");
    label.textContent = labels[type] || d.device_type || d.type || "Device · ডিভাইস";
    const val = document.createElement("b");
    let text = d.device_name || d.name || d.model || "—";
    if (d.is_current || d.current || d.this_device) text += " (This device · এই ডিভাইস)";
    const seen = d.last_seen || d.last_seen_at || d.updated_at;
    if (seen) text += " · " + seen;
    val.textContent = text;
    row.append(label, val);
    box.appendChild(row);
  });
}

async function refreshMe(silent) {
  try {
    const me = await invoke("me");
    renderMe(me);
    return true;
  } catch (e) {
    const msg = String(e);
    if (msg.includes("signed_in_elsewhere")) {
      // Device limit: this computer's token was revoked by a newer
      // sign-in (Rust already dropped the token). Stop the VPN if it is
      // running, then show the honest line on the login screen.
      try {
        const s = await invoke("vpn_status");
        if (s.connected) await invoke("vpn_disconnect");
      } catch (_) {
        /* e.g. UAC cancelled — the login screen still tells the truth */
      }
      state.user = null;
      state.order = null;
      packagesLoaded = false;
      showLogin();
      const err = $("loginError");
      err.textContent =
        "Signed in on another device — please sign in again. · অন্য ডিভাইসে লগইন হয়েছে — আবার লগইন করুন।";
      err.classList.remove("hidden");
      pollStatus();
      return false;
    }
    if (!silent) toast(msg);
    return false;
  }
}

/* Package device tier (Mobile / Mobile+Computer / +Extension), read
   defensively: a ready-made label wins, else derive from
   allowed_devices / device_types or includes_* flags. "" = not sent,
   nothing invented. */
function tierLabel(p) {
  for (const k of ["tier_name", "device_tier_name", "tier_label", "devices_label",
                   "device_label", "tier", "device_tier", "plan_tier"]) {
    if (p[k] && String(p[k]).trim()) return String(p[k]).trim();
  }
  const kinds = new Set();
  const norm = (raw) => {
    raw = String(raw || "").toLowerCase();
    if (["android", "mobile", "phone"].includes(raw)) kinds.add("mobile");
    else if (["desktop", "windows", "computer", "pc"].includes(raw)) kinds.add("computer");
    else if (["extension", "browser"].includes(raw)) kinds.add("extension");
  };
  for (const k of ["allowed_devices", "device_types", "devices", "allowed_device_types"]) {
    if (Array.isArray(p[k])) p[k].forEach((d) => norm(d && typeof d === "object" ? d.device_type || d.type : d));
  }
  if (p.includes_mobile || p.allow_mobile || p.mobile) kinds.add("mobile");
  if (p.includes_computer || p.includes_desktop || p.allow_desktop || p.desktop) kinds.add("computer");
  if (p.includes_extension || p.includes_browser || p.allow_extension || p.extension) kinds.add("extension");
  if (!kinds.size) return "";
  if (kinds.size === 1 && kinds.has("mobile")) return "Mobile · মোবাইল";
  if (kinds.size === 2 && kinds.has("mobile") && kinds.has("computer"))
    return "Mobile + Computer · মোবাইল + কম্পিউটার";
  if (kinds.has("mobile") && kinds.has("computer") && kinds.has("extension"))
    return "Mobile + Computer + Extension · মোবাইল + কম্পিউটার + এক্সটেনশন";
  return ["mobile", "computer", "extension"]
    .filter((k) => kinds.has(k))
    .map((k) => k[0].toUpperCase() + k.slice(1))
    .join(" + ");
}

let packagesLoaded = false;
async function loadPackages() {
  if (packagesLoaded) return;
  const grid = $("packageGrid");
  try {
    const res = await invoke("packages");
    const list = Array.isArray(res.packages) ? res.packages : [];
    if (!list.length) {
      grid.innerHTML = '<p class="muted-text">No packages found right now — please check the website. · এখন কোনো প্যাকেজ পাওয়া যায়নি।</p>';
      return;
    }
    grid.innerHTML = "";
    list.forEach((p) => {
      const feats = Array.isArray(p.features_en) && p.features_en.length
        ? p.features_en
        : Array.isArray(p.features_bn) && p.features_bn.length
          ? p.features_bn
        : Array.isArray(p.features)
          ? p.features
          : String(p.features || "").split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
      const price = p.final_price_bdt || p.offer_price_bdt || p.price_bdt || p.offer_price || p.price || "";
      const regular = p.price_bdt || p.price || "";
      const card = document.createElement("div");
      card.className = "pkg";
      card.innerHTML =
        ((p.badge_bn || p.badge) ? '<span class="badge"></span>' : "") +
        "<h3></h3><div class='days'></div>" +
        "<div class='price'></div>" +
        (regular && price && String(regular) !== String(price)
          ? "<span class='old'></span>"
          : "") +
        "<ul></ul><button class='btn-primary'>Buy / Renew · কিনুন / রিনিউ</button>";
      const badge = p.badge_bn || p.badge; if (badge) card.querySelector(".badge").textContent = badge;
      card.querySelector("h3").textContent = p.name_en || p.name_bn || p.name || "Package · প্যাকেজ";
      const tier = tierLabel(p);
      card.querySelector(".days").textContent =
        (p.duration_en || p.duration_bn || (p.days ? p.days + " days · " + bnNum(p.days) + " দিন" : "")) +
        (tier ? " · " + tier : "");
      card.querySelector(".price").textContent = price ? "৳" + price : "";
      const old = card.querySelector(".old");
      if (old) old.textContent = "৳" + regular;
      const ul = card.querySelector("ul");
      feats.forEach((f) => {
        const li = document.createElement("li");
        li.textContent = f;
        ul.appendChild(li);
      });
      card.querySelector("button").addEventListener("click", () => openUrl(PRODUCT_URL));
      grid.appendChild(card);
    });
    packagesLoaded = true;
  } catch (e) {
    grid.innerHTML = '<p class="muted-text"></p>';
    grid.querySelector("p").textContent = String(e);
  }
}

/* ------------------------------------------------------------ VPN */
function renderVpn() {
  const ring = $("ring");
  ring.classList.toggle("on", state.connected && !state.busy);
  ring.classList.toggle("busy", state.busy);
  $("powerBtn").disabled = state.busy;
  $("powerText").textContent = state.busy
    ? "Connecting…"
    : state.connected
      ? "Connected"
      : "Connect";
  $("powerTextBn").textContent = state.busy
    ? "সংযোগ হচ্ছে…"
    : state.connected
      ? "বন্ধ করতে চাপুন"
      : "চালু করুন";
  $("statLine").innerHTML = state.busy
    ? 'Connecting · <span class="bn">সংযোগ হচ্ছে</span>'
    : state.connected
      ? 'Connected · <span class="bn">সংযোগ চালু আছে</span>'
      : 'Disconnected · <span class="bn">সংযোগ বন্ধ আছে</span>';
  $("ipLine").innerHTML = state.connected
    ? 'You are on a Bangladesh IP · Dhaka, Bangladesh · <span class="bn">ঢাকা, বাংলাদেশ</span>'
    : 'Tap Connect to get a Bangladesh IP · <span class="bn">বাংলাদেশের IP পেতে Connect চাপুন</span>';
  $("wgBanner").classList.toggle("hidden", state.wireguardInstalled);
  $("serverDot").classList.toggle("off", !state.connected);
  $("serverState").textContent = state.connected ? "Connected · Dhaka-1 — সংযুক্ত" : "Server online · সার্ভার চালু আছে";
}
function updateConnectHint() {
  const hint = $("connectHint");
  if (!state.order) {
    hint.textContent = "No package — please buy one on the website first. · কোনো প্যাকেজ নেই — আগে প্যাকেজ কিনুন।";
  } else if (!isActiveOrder(state.order)) {
    hint.textContent = "Package inactive / expired — renew and try again. · প্যাকেজ চালু নেই / মেয়াদ শেষ — রিনিউ করুন।";
  } else if (!hasProfile(state.order)) {
    hint.textContent =
      "No VPN profile in this package (it may be Smart DNS only) — please contact support. · এই প্যাকেজে VPN প্রোফাইল নেই — সাপোর্টে জানান।";
  } else {
    hint.innerHTML =
      'Windows may ask permission (UAC) — tap <b>Yes</b> · <span class="bn">অনুমতি চাইলে Yes দিন</span>';
  }
}
async function pollStatus() {
  try {
    const s = await invoke("vpn_status");
    state.connected = !!s.connected;
    state.wireguardInstalled = !!s.wireguard_installed;
    renderVpn();
    // A leftover tunnel from a previous install can block login itself
    // (system DNS routed through a broken tunnel) — offer to stop it
    // right on the login screen.
    $("loginVpnOffBtn").classList.toggle("hidden", !state.connected);
  } catch (_) {
    /* status poll must never break the UI */
  }
}
let wgEnsuring = false;
async function ensureWireguard() {
  if (state.wireguardInstalled || wgEnsuring) return state.wireguardInstalled;
  wgEnsuring = true;
  $("wgText").innerHTML =
    "Installing VPN engine (official WireGuard) — tap <b>Yes</b> on the Windows permission (UAC) prompt. · VPN ইঞ্জিন বসানো হচ্ছে";
  $("wgRetryBtn").classList.add("hidden");
  $("wgBanner").classList.remove("hidden");
  try {
    const s = await invoke("ensure_wireguard");
    state.wireguardInstalled = !!s.wireguard_installed;
    if (state.wireguardInstalled) toast("VPN engine installed. · VPN ইঞ্জিন বসানো হয়ে গেছে।");
  } catch (e) {
    $("wgText").textContent = String(e);
    $("wgRetryBtn").classList.remove("hidden");
  } finally {
    wgEnsuring = false;
    renderVpn();
  }
  return state.wireguardInstalled;
}
async function toggleVpn() {
  if (state.busy) return;
  if (!state.connected) {
    if (!state.wireguardInstalled && !(await ensureWireguard())) {
      toast("VPN engine is not installed — retry from the banner above. · VPN ইঞ্জিন বসেনি — আবার চেষ্টা করুন।");
      return;
    }
    if (!state.order || !isActiveOrder(state.order)) {
      toast("No active package — renew and try again. · চালু প্যাকেজ নেই — রিনিউ করুন।");
      return;
    }
    if (!hasProfile(state.order)) {
      toast("No VPN profile found in this package — please contact support. · প্রোফাইল পাওয়া যায়নি — সাপোর্টে জানান।");
      return;
    }
  }
  state.busy = true;
  renderVpn();
  try {
    const s = state.connected
      ? await invoke("vpn_disconnect")
      : await invoke("vpn_connect", {
          profile: state.order.profile_conf || state.order.profile,
          mode: localStorage.getItem("uronto-mode") || "smart",
        });
    state.connected = !!s.connected;
    state.wireguardInstalled = !!s.wireguard_installed;
    toast(state.connected ? "VPN connected — you are on the Bangladesh connection. · VPN চালু হয়েছে।" : "VPN disconnected. · VPN বন্ধ করা হয়েছে।");
  } catch (e) {
    toast(String(e));
  } finally {
    state.busy = false;
    renderVpn();
    pollStatus();
  }
}

/* ------------------------------------------------------------ Smart DNS */
function renderSmartDns() {
  setSwitch($("smartDnsSwitch"), state.smartDns);
  $("smartDnsBtn").textContent = state.smartDnsBusy
    ? "Smart DNS: working… · হচ্ছে…"
    : state.smartDns
      ? "Smart DNS: ON · বন্ধ করুন"
      : "Smart DNS: OFF · চালু করুন (VPN ছাড়া IVAC)";
  $("smartDnsBtn").disabled = state.smartDnsBusy;
}
async function refreshSmartDns() {
  try {
    const s = await invoke("smart_dns_status");
    state.smartDns = !!s.enabled;
    state.smartDnsMode = s.mode || "";
    if (state.smartDns)
      $("smartDnsState").textContent =
        state.smartDnsMode === "browser"
          ? "Smart DNS is ON in Chrome/Edge (Secure DNS) — reopen the browser, then open IVAC. Keep the Extension OFF. · Smart DNS Chrome/Edge-এ চালু — ব্রাউজার আবার খুলে IVAC খুলুন, Extension OFF রাখুন।"
          : "Smart DNS is ON — reopen Chrome, then open IVAC. Keep the Extension OFF and VPN disconnected. · Smart DNS চালু — Chrome আবার খুলে IVAC খুলুন।";
  } catch (_) {}
  renderSmartDns();
}
async function toggleSmartDns() {
  if (state.smartDnsBusy) return;
  const turningOn = !state.smartDns;
  if (turningOn) {
    if (state.connected) {
      toast("Disconnect the VPN first, then turn Smart DNS on. · আগে VPN Disconnect করুন।");
      showView("home");
      return;
    }
    if (!state.order || !isActiveOrder(state.order)) {
      toast("No active package — renew and try again. · চালু প্যাকেজ নেই — রিনিউ করুন।");
      return;
    }
  }
  state.smartDnsBusy = true;
  renderSmartDns();
  try {
    const s = await invoke("smart_dns_set", {
      hostname: (state.order && state.order.hostname) || "",
      enabled: turningOn,
    });
    state.smartDns = !!s.enabled;
    state.smartDnsMode = s.mode || "";
    toast(
      state.smartDns
        ? "Smart DNS is ON — reopen Chrome, then open IVAC. Keep the Extension OFF. · Smart DNS চালু — Chrome আবার খুলে IVAC খুলুন।"
        : "Smart DNS is OFF — your previous DNS is back. · Smart DNS বন্ধ — আগের DNS ফিরে এসেছে।"
    );
  } catch (e) {
    toast(String(e));
  } finally {
    state.smartDnsBusy = false;
    renderSmartDns();
    refreshSmartDns();
  }
}

/* ------------------------------------------------------------ update */
async function checkUpdate(manual) {
  try {
    const r = await invoke("check_update");
    if (r.available) {
      state.updateUrl = r.download_url || r.page_url || "";
      $("updateText").innerHTML =
        "New version <b>" + r.latest + "</b> is available (yours is v" + r.current + "). · নতুন সংস্করণ এসেছে।";
      $("updateBanner").classList.remove("hidden");
      $("updateState").textContent = "New version " + r.latest + " available. · নতুন সংস্করণ পাওয়া গেছে।";
    } else if (manual) {
      $("updateState").textContent =
        r.note || "You are on the latest version (v" + r.current + "). · আপনি সর্বশেষ সংস্করণই ব্যবহার করছেন।";
      toast($("updateState").textContent);
    }
  } catch (e) {
    if (manual) toast(String(e));
  }
}

/* ------------------------------------------------------------ wiring */
function setSwitch(el, on) {
  el.classList.toggle("on", !!on);
  el.setAttribute("aria-checked", on ? "true" : "false");
}

async function init() {
  // Show the login screen immediately: both views start hidden, so if the
  // session check below hangs (e.g. network through a leftover tunnel),
  // the customer must never stare at a blank window (owner PC, v0.1.8).
  showLogin();
  applyTheme(localStorage.getItem("uronto-theme") || "system");
  try {
    const v = await invoke("app_version");
    document.querySelectorAll(".ver").forEach((el) => (el.textContent = v));
  } catch (_) {}

  const trayOn = localStorage.getItem("uronto-tray") !== "off";
  setSwitch($("traySwitch"), trayOn);
  invoke("set_minimize_to_tray", { enabled: trayOn }).catch(() => {});
  try {
    setSwitch($("autostartSwitch"), await invoke("get_autostart"));
  } catch (_) {}

  let hasSession = false;
  try {
    hasSession = await Promise.race([
      invoke("has_session"),
      new Promise((r) => setTimeout(() => r(false), 8000)),
    ]);
  } catch (_) {}
  const sessionOk =
    hasSession &&
    (await Promise.race([
      refreshMe(true),
      new Promise((r) => setTimeout(() => r(false), 12000)),
    ]));
  if (sessionOk) {
    showApp();
  } else {
    showLogin();
  }
  await pollStatus();
  refreshSmartDns();
  if (!state.wireguardInstalled) ensureWireguard();
  setInterval(pollStatus, 10000);
  checkUpdate(false);
}

$("loginBtn").addEventListener("click", async () => {
  const id = $("loginId").value.trim();
  const pw = $("loginPw").value;
  const err = $("loginError");
  err.classList.add("hidden");
  if (!id || !pw) {
    err.textContent = "Please enter both mobile/email and password. · মোবাইল/ইমেইল ও পাসওয়ার্ড দুটোই দিন।";
    err.classList.remove("hidden");
    return;
  }
  $("loginBtn").disabled = true;
  $("loginBtn").textContent = "Logging in… · লগইন হচ্ছে…";
  try {
    await invoke("login", { identifier: id, password: pw });
    $("loginPw").value = "";
    // Login itself succeeded (token issued). Even with no package/order,
    // or if the profile refresh hiccups, enter the app and say why.
    showApp();
    toast("Logged in. Welcome to Uronto VPN. · লগইন হয়েছে।");
    if (!(await refreshMe(false)) && !$("appView").classList.contains("hidden")) {
      // Skipped when refreshMe already sent us back to the login screen
      // (signed_in_elsewhere) — its message must stay the visible one.
      toast("Logged in, but account info has not loaded yet — tap Refresh. · তথ্য আসেনি — রিফ্রেশ চাপুন।");
    }
    pollStatus();
    refreshSmartDns();
    checkUpdate(false);
  } catch (e) {
    err.textContent = String(e);
    err.classList.remove("hidden");
    pollStatus();
  } finally {
    $("loginBtn").disabled = false;
    $("loginBtn").textContent = "Login · লগইন করুন";
  }
});
$("loginPw").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("loginBtn").click();
});
$("loginVpnOffBtn").addEventListener("click", async () => {
  $("loginVpnOffBtn").disabled = true;
  try {
    await invoke("vpn_disconnect");
    toast("Old VPN tunnel turned off — now log in. · পুরনো টানেল বন্ধ হয়েছে — এখন লগইন করুন।");
  } catch (e) {
    toast(String(e));
  } finally {
    $("loginVpnOffBtn").disabled = false;
    pollStatus();
  }
});
$("loginSupport").addEventListener("click", () => openUrl(WHATSAPP_URL));
$("accSupport").addEventListener("click", () => openUrl(WHATSAPP_URL));
document.querySelectorAll("[data-open]").forEach((b) =>
  b.addEventListener("click", () => openUrl(b.dataset.open))
);
document.querySelectorAll(".menu-item").forEach((b) =>
  b.addEventListener("click", () => showView(b.dataset.view))
);
$("powerBtn").addEventListener("click", toggleVpn);
$("smartDnsBtn").addEventListener("click", toggleSmartDns);
$("smartDnsSwitch").addEventListener("click", toggleSmartDns);
$("wgRetryBtn").addEventListener("click", ensureWireguard);
$("refreshBtn").addEventListener("click", async () => {
  if (await refreshMe(false)) toast("Refreshed. · তথ্য রিফ্রেশ হয়েছে।");
  pollStatus();
});
$("copyHost").addEventListener("click", async () => {
  const host = $("hostname").textContent.trim();
  if (!host || host === "—") return toast("No hostname to copy. · কপি করার মতো hostname নেই।");
  try {
    await navigator.clipboard.writeText(host);
    toast("Hostname copied · কপি হয়েছে: " + host);
  } catch (_) {
    toast(host);
  }
});
$("logoutBtn").addEventListener("click", async () => {
  if (state.smartDns) {
    toast("Turn Smart DNS off first (Settings), then log out. · আগে Smart DNS বন্ধ করুন (Settings)।");
    showView("settings");
    return;
  }
  if (state.connected) {
    toast("Disconnect the VPN first, then log out. · আগে VPN বন্ধ করুন।");
    showView("home");
    return;
  }
  await invoke("logout").catch(() => {});
  state.user = null;
  state.order = null;
  packagesLoaded = false;
  showLogin();
  toast("Logged out. · লগআউট হয়েছে।");
});
document.querySelectorAll("#themeSeg button").forEach((b) =>
  b.addEventListener("click", () => applyTheme(b.dataset.themeChoice))
);
function applyMode(mode) {
  localStorage.setItem("uronto-mode", mode);
  document.querySelectorAll("#modeSeg button").forEach((b) =>
    b.classList.toggle("on", b.dataset.modeChoice === mode)
  );
}
applyMode(localStorage.getItem("uronto-mode") || "smart");
document.querySelectorAll("#modeSeg button").forEach((b) =>
  b.addEventListener("click", () => {
    applyMode(b.dataset.modeChoice);
    toast(
      state.connected
        ? "Mode saved — Disconnect and Connect again to apply it. · মোড সেভ হয়েছে — Disconnect করে আবার Connect করুন।"
        : "Mode saved. · মোড সেভ হয়েছে।"
    );
  })
);
$("traySwitch").addEventListener("click", () => {
  const on = !$("traySwitch").classList.contains("on");
  setSwitch($("traySwitch"), on);
  localStorage.setItem("uronto-tray", on ? "on" : "off");
  invoke("set_minimize_to_tray", { enabled: on }).catch(() => {});
});
$("autostartSwitch").addEventListener("click", async () => {
  const on = !$("autostartSwitch").classList.contains("on");
  try {
    await invoke("set_autostart", { enabled: on });
    setSwitch($("autostartSwitch"), on);
    toast(on ? "The app will start with Windows. · Windows শুরুর সাথে খুলবে।" : "Auto-start turned off. · অটো-শুরু বন্ধ করা হয়েছে।");
  } catch (e) {
    toast(String(e));
  }
});
$("checkUpdateBtn").addEventListener("click", () => checkUpdate(true));
$("updateBtn").addEventListener("click", () => {
  if (state.updateUrl) openUrl(state.updateUrl);
});
$("updateClose").addEventListener("click", () =>
  $("updateBanner").classList.add("hidden")
);

window.addEventListener("error", () => { try { showLogin(); } catch (_) {} });
init().catch(() => { try { showLogin(); } catch (_) {} });
