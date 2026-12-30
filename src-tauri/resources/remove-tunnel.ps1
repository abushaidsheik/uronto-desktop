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

# Smart DNS (v0.1.16): remove the watchdog task and, if an adapter still
# points at the app's local forwarder (127.0.0.1 / ::1), return it to
# DHCP so uninstalling never leaves the PC without DNS.
Unregister-ScheduledTask -TaskName 'UrontoSmartDnsWatchdog' -Confirm:$false -ErrorAction SilentlyContinue
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    $v4 = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    if ($v4 -contains '127.0.0.1') {
        netsh interface ipv4 set dnsservers name="$($_.Name)" source=dhcp | Out-Null
    }
    $v6 = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
    if ($v6 -contains '::1') {
        netsh interface ipv6 set dnsservers name="$($_.Name)" source=dhcp | Out-Null
    }
}
ipconfig /flushdns | Out-Null
