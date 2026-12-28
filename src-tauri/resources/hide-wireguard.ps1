# Uronto VPN: WireGuard must never be visible to the customer.
# Run elevated (one UAC Yes) from our installer / app backup path.
# - Installs the bundled official WireGuard MSI silently if missing
#   (no download, DO_NOT_LAUNCH=1 suppresses its UI after installation).
# - Stops + disables the WireGuardManager service: that service is what
#   launches the WireGuard tray UI for Administrators. Tunnel services
#   (WireGuardTunnel$...) are independent and keep working.
# - Removes WireGuard shortcuts (Desktop + Start Menu, public and user).
# - Kills any WireGuard UI process in a user session (SessionId -ne 0);
#   tunnel/manager services run in session 0 and are not touched here.
param([string]$InstallerDir = "")

$ErrorActionPreference = "SilentlyContinue"

$wgExe = $null
foreach ($p in @("$env:ProgramFiles\WireGuard\wireguard.exe",
                 "${env:ProgramFiles(x86)}\WireGuard\wireguard.exe")) {
    if ($p -and (Test-Path $p)) { $wgExe = $p; break }
}

# Bundled official MSI (no download on the customer PC, so no
# bootstrapper "Download Error" window can ever appear).
$arch = $env:PROCESSOR_ARCHITECTURE
$msiName = switch ($arch) {
    "ARM64" { "wireguard-arm64.msi" }
    "x86"   { "wireguard-x86.msi" }
    default { "wireguard-amd64.msi" }
}
$msi = if ($InstallerDir) { Join-Path $InstallerDir $msiName } else { "" }
if (-not $wgExe -and $msi -and (Test-Path $msi)) {
    Start-Process -FilePath "msiexec.exe" -ArgumentList "/i", "`"$msi`"", "/quiet", "/norestart", "DO_NOT_LAUNCH=1" -Wait -WindowStyle Hidden
    foreach ($p in @("$env:ProgramFiles\WireGuard\wireguard.exe",
                     "${env:ProgramFiles(x86)}\WireGuard\wireguard.exe")) {
        if ($p -and (Test-Path $p)) { $wgExe = $p; break }
    }
}

# Remove a leftover UrontoVPN tunnel service from a previous install.
# Uninstalling the app used to leave it running; its DNS then routed all
# system DNS through a possibly broken tunnel, so the freshly installed
# app could not log in ("no internet") while browsers (own DNS) worked.
# A fresh install starts clean; the customer reconnects after login.
$tunnelSvc = Get-Service -Name 'WireGuardTunnel$UrontoVPN' -ErrorAction SilentlyContinue
if ($tunnelSvc -and $wgExe) {
    & $wgExe /uninstalltunnelservice UrontoVPN
    Start-Sleep -Seconds 2
}

# Manager service launches the tray UI; tunnel services do not need it.
Stop-Service -Name "WireGuardManager" -Force -ErrorAction SilentlyContinue
Set-Service -Name "WireGuardManager" -StartupType Disabled -ErrorAction SilentlyContinue

# No limited-operator UI either.
Remove-ItemProperty -Path "HKLM:\Software\WireGuard" -Name "LimitedOperatorUI" -ErrorAction SilentlyContinue

# Shortcuts: public + current user, Desktop + Start Menu.
$shortcutPaths = @(
    "$env:PUBLIC\Desktop\WireGuard.lnk",
    "$env:USERPROFILE\Desktop\WireGuard.lnk",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\WireGuard.lnk",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\WireGuard.lnk"
)
foreach ($s in $shortcutPaths) {
    if (Test-Path $s) { Remove-Item $s -Force -ErrorAction SilentlyContinue }
}

# Close any visible WireGuard UI window/tray process in user sessions.
Get-Process -Name "wireguard" -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -ne 0 } |
    Stop-Process -Force -ErrorAction SilentlyContinue

exit 0
