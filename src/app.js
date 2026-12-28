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
  return d.toLocaleDateString("bn-BD", { day: "numeric", month: "long", year: "numeric" });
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

  const name = user.name || user.full_name || "ব্যবহারকারী";
  $("userName").textContent = name;
  $("avatar").textContent = (name.trim()[0] || "U").toUpperCase();
  $("userId").textContent = user.phone || user.mobile || user.email || user.identifier || "";
  $("accName").textContent = name;
  $("accPhone").textContent = user.phone || user.mobile || "—";
  $("accEmail").textContent = user.email || "—";

  const pkg = o.package_name_bn || o.package_name || o.package || "কোনো প্যাকেজ নেই";
  const days = o.days_left != null && o.days_left !== "" ? Number(o.days_left) : null;
  $("planName").textContent = pkg;
  $("planDays").textContent =
    days != null && !isNaN(days) ? "মেয়াদ বাকি " + bnNum(Math.max(days, 0)) + " দিন" : "মেয়াদ —";
  $("planBar").style.width =
    days != null && !isNaN(days) ? Math.min(100, Math.max(0, (days / 30) * 100)) + "%" : "0";
  $("pkgName").textContent = pkg;
  $("pkgStatus").textContent = state.order
    ? isActiveOrder(o)
      ? "চালু আছে"
      : o.status || "বন্ধ"
    : "—";
  $("pkgExpiry").textContent = fmtDate(o.expires_at || o.expiry);
  $("hostname").textContent = o.hostname || "—";
  $("accPkg").textContent = pkg;
  $("accDays").textContent =
    days != null && !isNaN(days) ? bnNum(Math.max(days, 0)) + " দিন" : "—";
  updateConnectHint();
}

async function refreshMe(silent) {
  try {
    const me = await invoke("me");
    renderMe(me);
    return true;
  } catch (e) {
    if (!silent) toast(String(e));
    return false;
  }
}

let packagesLoaded = false;
async function loadPackages() {
  if (packagesLoaded) return;
  const grid = $("packageGrid");
  try {
    const res = await invoke("packages");
    const list = Array.isArray(res.packages) ? res.packages : [];
    if (!list.length) {
      grid.innerHTML = '<p class="muted-text">এখন কোনো প্যাকেজ পাওয়া যায়নি। ওয়েবসাইটে দেখুন।</p>';
      return;
    }
    grid.innerHTML = "";
    list.forEach((p) => {
      const feats = Array.isArray(p.features_bn) && p.features_bn.length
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
        "<ul></ul><button class='btn-primary'>কিনুন / রিনিউ</button>";
      const badge = p.badge_bn || p.badge; if (badge) card.querySelector(".badge").textContent = badge;
      card.querySelector("h3").textContent = p.name_bn || p.name_en || p.name || "প্যাকেজ";
      card.querySelector(".days").textContent = p.duration_bn || (p.days ? bnNum(p.days) + " দিন" : "");
      card.querySelector(".price").textContent = price ? "৳" + bnNum(price) : "";
      const old = card.querySelector(".old");
      if (old) old.textContent = "৳" + bnNum(regular);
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
    ? "অপেক্ষা করুন…"
    : state.connected
      ? "চালু আছে"
      : "চালু করুন";
  $("statLine").innerHTML = state.busy
    ? "সংযোগের কাজ চলছে…"
    : state.connected
      ? "<b>সংযুক্ত</b> · বাংলাদেশ VPN দিয়ে চলছে (Dhaka-1)"
      : "সংযোগ বন্ধ আছে";
  $("wgBanner").classList.toggle("hidden", state.wireguardInstalled);
  $("serverDot").classList.toggle("off", !state.connected);
  $("serverState").textContent = state.connected ? "সংযুক্ত · Dhaka-1" : "সার্ভার চালু আছে";
}
function updateConnectHint() {
  const hint = $("connectHint");
  if (!state.order) {
    hint.textContent = "কোনো প্যাকেজ নেই — আগে ওয়েবসাইট থেকে প্যাকেজ কিনুন।";
  } else if (!isActiveOrder(state.order)) {
    hint.textContent = "প্যাকেজ চালু নেই / মেয়াদ শেষ — রিনিউ করে আবার চেষ্টা করুন।";
  } else if (!hasProfile(state.order)) {
    hint.textContent =
      "এই প্যাকেজে VPN প্রোফাইল নেই (Smart DNS প্যাকেজ হতে পারে) — সাপোর্টে জানান।";
  } else {
    hint.innerHTML =
      "চালু/বন্ধের সময় Windows অনুমতি (UAC) চাইতে পারে — <b>Yes</b> দিন।";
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
    "VPN ইঞ্জিন (অফিসিয়াল WireGuard) বসানো হচ্ছে — Windows অনুমতি (UAC) চাইলে <b>Yes</b> দিন।";
  $("wgRetryBtn").classList.add("hidden");
  $("wgBanner").classList.remove("hidden");
  try {
    const s = await invoke("ensure_wireguard");
    state.wireguardInstalled = !!s.wireguard_installed;
    if (state.wireguardInstalled) toast("VPN ইঞ্জিন বসানো হয়ে গেছে।");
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
      toast("VPN ইঞ্জিন বসেনি — উপরের ব্যানার থেকে আবার চেষ্টা করুন।");
      return;
    }
    if (!state.order || !isActiveOrder(state.order)) {
      toast("চালু প্যাকেজ নেই — রিনিউ করে আবার চেষ্টা করুন।");
      return;
    }
    if (!hasProfile(state.order)) {
      toast("এই প্যাকেজে VPN প্রোফাইল পাওয়া যায়নি — সাপোর্টে জানান।");
      return;
    }
  }
  state.busy = true;
  renderVpn();
  try {
    const s = state.connected
      ? await invoke("vpn_disconnect")
      : await invoke("vpn_connect", { profile: state.order.profile_conf || state.order.profile });
    state.connected = !!s.connected;
    state.wireguardInstalled = !!s.wireguard_installed;
    toast(state.connected ? "VPN চালু হয়েছে — বাংলাদেশ সংযোগে আছেন।" : "VPN বন্ধ করা হয়েছে।");
  } catch (e) {
    toast(String(e));
  } finally {
    state.busy = false;
    renderVpn();
    pollStatus();
  }
}

/* ------------------------------------------------------------ update */
async function checkUpdate(manual) {
  try {
    const r = await invoke("check_update");
    if (r.available) {
      state.updateUrl = r.download_url || r.page_url || "";
      $("updateText").innerHTML =
        "নতুন সংস্করণ <b>" + r.latest + "</b> এসেছে (আপনারটা v" + r.current + ")।";
      $("updateBanner").classList.remove("hidden");
      $("updateState").textContent = "নতুন সংস্করণ " + r.latest + " পাওয়া গেছে।";
    } else if (manual) {
      $("updateState").textContent =
        r.note || "আপনি সর্বশেষ সংস্করণই (v" + r.current + ") ব্যবহার করছেন।";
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
    hasSession = await invoke("has_session");
  } catch (_) {}
  if (hasSession && (await refreshMe(true))) {
    showApp();
  } else {
    showLogin();
  }
  await pollStatus();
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
    err.textContent = "মোবাইল/ইমেইল ও পাসওয়ার্ড দুটোই দিন।";
    err.classList.remove("hidden");
    return;
  }
  $("loginBtn").disabled = true;
  $("loginBtn").textContent = "লগইন হচ্ছে…";
  try {
    await invoke("login", { identifier: id, password: pw });
    $("loginPw").value = "";
    // Login itself succeeded (token issued). Even with no package/order,
    // or if the profile refresh hiccups, enter the app and say why.
    showApp();
    toast("লগইন হয়েছে। Uronto VPN-এ স্বাগতম।");
    if (!(await refreshMe(false))) {
      toast("লগইন হয়েছে, কিন্তু অ্যাকাউন্টের তথ্য এখন আসেনি — রিফ্রেশ চাপুন।");
    }
    pollStatus();
    checkUpdate(false);
  } catch (e) {
    err.textContent = String(e);
    err.classList.remove("hidden");
    pollStatus();
  } finally {
    $("loginBtn").disabled = false;
    $("loginBtn").textContent = "লগইন করুন";
  }
});
$("loginPw").addEventListener("keydown", (e) => {
  if (e.key === "Enter") $("loginBtn").click();
});
$("loginVpnOffBtn").addEventListener("click", async () => {
  $("loginVpnOffBtn").disabled = true;
  try {
    await invoke("vpn_disconnect");
    toast("পুরনো VPN টানেল বন্ধ হয়েছে — এখন লগইন করুন।");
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
$("wgRetryBtn").addEventListener("click", ensureWireguard);
$("refreshBtn").addEventListener("click", async () => {
  if (await refreshMe(false)) toast("তথ্য রিফ্রেশ হয়েছে।");
  pollStatus();
});
$("copyHost").addEventListener("click", async () => {
  const host = $("hostname").textContent.trim();
  if (!host || host === "—") return toast("কপি করার মতো hostname নেই।");
  try {
    await navigator.clipboard.writeText(host);
    toast("hostname কপি হয়েছে: " + host);
  } catch (_) {
    toast(host);
  }
});
$("logoutBtn").addEventListener("click", async () => {
  if (state.connected) {
    toast("আগে VPN বন্ধ করুন, তারপর লগআউট করুন।");
    showView("home");
    return;
  }
  await invoke("logout").catch(() => {});
  state.user = null;
  state.order = null;
  packagesLoaded = false;
  showLogin();
  toast("লগআউট হয়েছে।");
});
document.querySelectorAll("#themeSeg button").forEach((b) =>
  b.addEventListener("click", () => applyTheme(b.dataset.themeChoice))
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
    toast(on ? "Windows শুরুর সাথে অ্যাপ খুলবে।" : "অটো-শুরু বন্ধ করা হয়েছে।");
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

init();
