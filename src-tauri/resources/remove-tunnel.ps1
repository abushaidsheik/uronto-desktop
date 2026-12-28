# Uronto VPN uninstall: remove OUR tunnel service only.
# Left running after uninstall, it keeps routing system DNS through a
# broken tunnel and the next install cannot even log in (owner PC v0.1.5).
# WireGuard itself is a shared official component and stays.
$ErrorActionPreference = "SilentlyContinue"
$svc = Get-Service -Name 'WireGuardTunnel$UrontoVPN' -ErrorAction SilentlyContinue
if ($svc) {
    foreach ($p in @("$env:ProgramFiles\WireGuard\wireguard.exe",
                     "${env:ProgramFiles(x86)}\WireGuard\wireguard.exe")) {
        if ($p -and (Test-Path $p)) {
            & $p /uninstalltunnelservice UrontoVPN
            break
        }
    }
}
exit 0
