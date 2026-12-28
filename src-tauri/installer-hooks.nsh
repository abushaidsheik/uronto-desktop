; Uronto VPN NSIS hooks.
; Owner rule: everything the app needs is installed together with the app.
; The official WireGuard bootstrapper (MIT-licensed, signature verified at
; build time) is bundled as a resource and installed silently during our
; own installation, unless WireGuard is already present. The customer only
; approves the single Windows UAC prompt; if they cancel it, the app's
; first-run auto-install remains as a backup.

!macro NSIS_HOOK_POSTINSTALL
  IfFileExists "$PROGRAMFILES64\WireGuard\wireguard.exe" uronto_wg_done 0
  IfFileExists "$PROGRAMFILES\WireGuard\wireguard.exe" uronto_wg_done 0
  DetailPrint "Installing WireGuard engine (official, bundled)..."
  ; runas = one UAC prompt; /quiet /DO_NOT_LAUNCH=1 = silent, no UI launch.
  ExecShellWait "runas" "$INSTDIR\resources\wireguard-installer.exe" "/quiet /DO_NOT_LAUNCH=1" SW_HIDE $0
  DetailPrint "WireGuard engine install finished (code $0)."
  uronto_wg_done:
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; WireGuard is a shared official component other apps may use; never
  ; remove it when Uronto VPN is uninstalled.
!macroend
