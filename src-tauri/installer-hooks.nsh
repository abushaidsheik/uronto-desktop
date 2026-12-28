; Uronto VPN NSIS hooks.
; Owner rules: everything the app needs is installed together with the app,
; and WireGuard must never be visible (no window, tray icon or shortcut) —
; only Uronto VPN in front, tunnel service behind.
; The official WireGuard MSI packages (amd64/arm64/x86, MIT-licensed,
; signature verified at build time) are bundled as resources, so no
; download happens on the customer PC and no download-error window can appear. The elevated hide-wireguard.ps1
; installs it silently if missing (DO_NOT_LAUNCH=1), disables the
; WireGuardManager service that launches the tray UI, and removes
; WireGuard shortcuts. The customer only approves one UAC prompt; if they
; cancel it, the app's first-run auto-install remains as a backup.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Setting up VPN engine (hidden)..."
  ExecShellWait "runas" "powershell.exe" "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File $\"$INSTDIR\resources\hide-wireguard.ps1$\" -InstallerDir $\"$INSTDIR\resources$\"" SW_HIDE $0
  DetailPrint "VPN engine setup finished (code $0)."
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; WireGuard itself is a shared official component other apps may use;
  ; never remove it. But OUR tunnel service must go: left running after
  ; uninstall it keeps routing system DNS through a broken tunnel and
  ; the next install cannot even log in (owner PC, v0.1.5).
  ExecShellWait "runas" "powershell.exe" "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File $\"$INSTDIR\resources\remove-tunnel.ps1$\"" SW_HIDE $0
!macroend
