# Uronto VPN — Windows Desktop v0.1

প্রবাসীদের জন্য বাংলাদেশ VPN + Smart DNS। **Powered by ABS Computer।**
Android অ্যাপের সঙ্গী Windows সফটওয়্যার — একই অ্যাকাউন্ট, একই প্যাকেজ।

## প্রযুক্তি সিদ্ধান্ত (তুলনা করে বাছাই)

| বিকল্প | Installer আকার | Build | সিদ্ধান্ত |
|---|---|---|---|
| **Tauri 2 (Rust + WebView2)** | ~কয়েক MB (NSIS) | GitHub Actions `windows-latest`-এ Rust + Node, প্রমাণিত পথ | ✅ **বাছাই** — সবচেয়ে হালকা, WebView2 Windows 10/11-এ আগেই থাকে, সিস্টেম ট্রে বিল্ট-ইন, ডেমোর HTML/CSS ডিজাইন সরাসরি ব্যবহার করা যায় |
| Electron | ~৮০–১৫০ MB | সহজ | ❌ ভারী — প্রবাসী কাস্টমারের ধীর ইন্টারনেটে ডাউনলোড কষ্ট, RAM-ও বেশি খায় |
| .NET 8 (WPF) | self-contained ~৫০–৭০ MB; framework-dependent ছোট কিন্তু কাস্টমারের PC-তে .NET Runtime আলাদা বসাতে হতে পারে | সহজ | ❌ প্রিমিয়াম ডিজাইন XAML-এ আবার বানাতে হতো, আকারেও Tauri-র চেয়ে বড় |

Frontend vanilla HTML/CSS/JS (কোনো bundler নেই) — Android design v4-এর
ডার্ক (Style A) ও হালকা (Style B) দুই থিমই, Windows ডেমোর লেআউটে।

## WireGuard Windows-এ কীভাবে চলবে (বাস্তব পথ)

- টানেল চালায় **অফিসিয়াল WireGuard for Windows**-এর tunnel service:
  অ্যাপ `wireguard.exe /installtunnelservice UrontoVPN.conf` চালায়,
  বন্ধে `/uninstalltunnelservice UrontoVPN`। অবস্থা দেখে
  `WireGuardTunnel$UrontoVPN` সার্ভিস থেকে (৫ সেকেন্ড পরপর)।
- **Admin অনুমতি (UAC) লাগবে** — tunnel service বসানো/তোলা Windows-এর
  নিয়মেই admin কাজ। তাই প্রতিবার চালু/বন্ধে UAC জানালায় **Yes** দিতে
  হবে। অ্যাপ নিজে per-user বসে (installer-এ admin লাগে না)।
  ভবিষ্যতে installer-এর সাথে একবার বসানো signed helper service থাকলে
  প্রতিবারের UAC লাগবে না — সেটা পরের ধাপ, v0.1-এ দাবি করা হয়নি।
- **WireGuard ইনস্টলের সাথেই বসে (v0.1.4):** অফিসিয়াল
  `wireguard-installer.exe` (MIT লাইসেন্স, কপিরাইট নোটিশসহ) build-এর
  সময় download.wireguard.com থেকে নামিয়ে সিগনেচার যাচাই করে আমাদের
  NSIS installer-এর ভিতরে bundle করা হয়; ইনস্টলের সময় silent বসে
  যায় (আগে থেকে থাকলে বাদ, শুধু একবার UAC-তে Yes)। কোনো কারণে তখন
  না বসলে অ্যাপ প্রথম চালুতে bundle করা কপি থেকে, তাও না হলে অফিসিয়াল
  ডাউনলোড করে নিজে বসিয়ে নেয় — কাস্টমার আলাদা কিছু নামায় না, ভুয়া
  "চালু হয়েছে"ও বলে না।
- **WireGuard কখনো দেখা যাবে না (v0.1.5):** silent install
  (`DO_NOT_LAUNCH=1`), ট্রে UI চালানো `WireGuardManager` সার্ভিস বন্ধ ও
  disabled, Desktop/Start Menu শর্টকাট মোছা, UI প্রসেস বন্ধ — সামনে
  শুধু Uronto VPN, পেছনে tunnel service।
- প্রোফাইল আসে API `action=me`-এর অর্ডারের `profile` থেকে; `.conf`
  সেভ হয় per-user app data ফোল্ডারে (`UrontoVPN.conf`)। নেটওয়ার্ক থেকে
  আসা প্রোফাইলে `PostUp/PostDown` জাতীয় কমান্ড-নির্দেশ থাকলে অ্যাপ
  সংযোগ আটকে দেয়।
- **খেয়াল:** একই প্রোফাইল (একই key) ফোন + কম্পিউটারে একসাথে চালালে
  WireGuard peer সংঘর্ষ হতে পারে — API থেকে ডিভাইস-প্রতি আলাদা প্রোফাইল
  দেওয়া পরের ধাপের কাজ।
- জানালা বন্ধ করলে (ট্রে মোডে) অ্যাপ ট্রে-তে থাকে; tunnel service
  আলাদা, তাই VPN চলতেই থাকে যতক্ষণ না **বন্ধ** করা হয়। লগআউটের আগে
  VPN বন্ধ করতে অ্যাপ বাধ্য করে।

## কী আছে

- **লগইন** — মোবাইল/ইমেইল + পাসওয়ার্ড (`uronto-api.php?action=login`)।
  API কল Rust backend-এ হয় (CORS নেই), টোকেন **Windows Credential
  Manager**-এ থাকে — JS/ফাইলে নয়, frontend টোকেন দেখেই না।
- **হোম** — এক বাটন Connect রিং, সার্ভার **Dhaka-1** (ঢাকা, বাংলাদেশ),
  প্যাকেজ + মেয়াদ বাকি + শেষ তারিখ, Smart DNS hostname + কপি বাটন,
  রিফ্রেশ, রিনিউ। "আরো দেশ — শীঘ্রই আসছে" জায়গা রাখা।
- **প্যাকেজ** — `action=packages` থেকে কার্ড; কেনা/রিনিউ ব্রাউজারে
  `https://abs-computer.com/uronto-vpn.php`।
- **অ্যাকাউন্ট** — নাম/মোবাইল/ইমেইল/প্যাকেজ/মেয়াদ, WhatsApp সাপোর্ট,
  লগআউট, version।
- **সেটিংস** — থিম সিস্টেম/ডার্ক/হালকা (পছন্দ সেভ থাকে), ট্রে-তে ছোট
  হয়ে থাকা, Windows শুরুর সাথে অ্যাপ খোলা (HKCU Run), আপডেট চেক।
  যেসব টগল সত্যি কাজ করে না (Kill Switch ইত্যাদি) সেগুলো বসানো হয়নি।
- **সিস্টেম ট্রে** — আইকনে ক্লিকে অ্যাপ খোলে; মেনুতে খুলুন / সম্পূর্ণ
  বন্ধ করুন। Tooltip-এ "Uronto VPN — Powered by ABS Computer"।
- **অটো-আপডেট চেক** — GitHub Release
  (`abushaidsheik/uronto-desktop`) থেকে সর্বশেষ tag; নতুন থাকলে হোমে
  ব্যানার + installer ডাউনলোড বাটন। Release না থাকলে সেটাই সৎভাবে
  বলে। নীরবে নিজে ইনস্টল করে না (unsigned build)।
- সব জায়গায় **Uronto VPN + Powered by ABS Computer**, কাগজের প্লেন
  আইকন (Android-এর মতো), প্রিমিয়াম ডিজাইন।

## API চুক্তি (Android-এর সাথে একই)

বেস: `https://abs-computer.com/uronto-api.php`

| Action | পদ্ধতি | পাঠাতে হয় | উত্তর |
|---|---|---|---|
| `login` | POST (form) | `identifier`, `password` | `{ok, token, user}` |
| `me` | GET, Bearer token | — | `{ok, user, orders:[{package_name,status,expires_at,days_left,hostname,profile}]}` |
| `packages` | GET | — | `{ok, packages:[{name_bn,name_en,days,price,offer_price,badge,features}]}` |
| `logout` | POST, Bearer token | — | `{ok}` |

## ফাইল কাঠামো

```
uronto-desktop/
├── package.json / package-lock.json   Tauri CLI (dev only)
├── .github/workflows/build.yml        push-এ installer artifact, v* tag-এ Release
├── scripts/make_icons.py              আইকন তৈরি (CI-তে চলে; binary repo-তে নেই)
├── src/                               frontend (vanilla)
│   ├── index.html                     লগইন + হোম/প্যাকেজ/অ্যাকাউন্ট/সেটিংস
│   ├── styles.css                     ডার্ক + হালকা থিম
│   └── app.js                         UI অবস্থা, Rust command ডাকে
└── src-tauri/
    ├── Cargo.toml / build.rs
    ├── tauri.conf.json                Uronto VPN, v0.1.0, NSIS per-user installer
    ├── capabilities/default.json
    └── src/lib.rs                     API, টোকেন, WireGuard, ট্রে, আপডেট
```

## Build ধাপ

### GitHub Actions (সহজ পথ)
1. `main`-এ push → workflow NSIS installer বানিয়ে artifact দেবে।
2. `v0.1.0`-এর মতো tag push → GitHub Release তৈরি হবে installerসহ —
   অ্যাপের আপডেট চেক এই Release থেকেই নতুন সংস্করণ খুঁজবে।
   Tag দেওয়ার আগে `src-tauri/tauri.conf.json` + `Cargo.toml` +
   `package.json`-এর version মিলিয়ে নিন।

### নিজের Windows কম্পিউটারে
- Node 20 + Rust (rustup) + Visual Studio C++ Build Tools লাগবে।
- `npm install` → `npm run build`
  → `src-tauri/target/release/bundle/nsis/Uronto VPN_0.1.0_x64-setup.exe`

## Signing নোট

v0.1 installer **unsigned** — Windows SmartScreen "অচেনা অ্যাপ" সতর্কতা
দেখাতে পারে (More info → Run anyway)। কাস্টমারদের বড় পরিসরে দেওয়ার
আগে code-signing certificate নেওয়ার কথা ভাবতে হবে।

## অযাচাই (সৎ অবস্থা)

- এই পরিবেশে Rust/Windows নেই — **লোকালে compile হয়নি**। JS সিনট্যাক্স,
  JSON/YAML, Tauri CLI দিয়ে config পড়া যাচাই হয়েছে। আসল compile
  প্রমাণ হবে প্রথম GitHub Actions build-এ।
- আসল Windows PC-তে লগইন, UAC, WireGuard টানেল চালু/বন্ধ, ট্রে,
  থিম, আপডেট ব্যানার — কোনোটাই এখনো প্রমাণিত নয়; build পেলে মালিকের
  কম্পিউটারে পরীক্ষা লাগবে।
- API-র আসল উত্তর দিয়ে টেস্ট হয়নি; পার্সিং Android-এর মতো defensive।
- `Cargo.lock` এখনো নেই (প্রথম CI build-এ তৈরি হবে, পরে commit করা ভালো)।
