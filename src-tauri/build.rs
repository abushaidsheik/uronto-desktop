use std::path::PathBuf;

/// Fetch the official WireGuard bootstrapper at build time so it can be
/// bundled inside our NSIS installer (owner rule: everything the app needs
/// is installed together with the app). wireguard-windows is MIT-licensed,
/// which permits redistribution with the copyright notice included
/// (resources/WIREGUARD-LICENSE.txt). The downloaded file is only bundled
/// after WinVerifyTrust validates its Authenticode signature and the
/// signer is WireGuard; a failed check fails the build instead of
/// shipping a bad file. (Get-AuthenticodeSignature's PowerShell module is
/// broken on the CI image, hence WinVerifyTrust directly.)
const FETCH_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$dest = $args[0]
Invoke-WebRequest -Uri 'https://download.wireguard.com/windows-client/wireguard-installer.exe' -OutFile $dest -UseBasicParsing
# Authenticode verification via WinVerifyTrust (Get-AuthenticodeSignature's
# module is broken on the CI image). Result 0 = signature valid + trusted.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Wvt {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct WINTRUST_DATA { public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData; public string pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings; }
  [DllImport("wintrust.dll", CharSet=CharSet.Unicode)]
  public static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);
  public static int Verify(string path) {
    var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), pcwszFilePath = path };
    IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
    Marshal.StructureToPtr(fileInfo, pFile, false);
    var data = new WINTRUST_DATA { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)), dwUIChoice = 2, fdwRevocationChecks = 0, dwUnionChoice = 1, pFile = pFile, dwStateAction = 0, dwProvFlags = 0x1000 };
    var action = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
    int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
    Marshal.FreeHGlobal(pFile);
    return result;
  }
}
"@
$result = [Wvt]::Verify($dest)
Write-Output ("WINVERIFYTRUST=" + $result)
if ($result -ne 0) { exit 2 }
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($dest)
Write-Output ("SIGNER=" + $cert.Subject)
if ($cert.Subject -notmatch 'WireGuard') { exit 3 }
exit 0
"#;

fn fetch_wireguard_installer() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let resources = manifest_dir.join("resources");
    std::fs::create_dir_all(&resources).expect("create resources dir");
    let dest = resources.join("wireguard-installer.exe");

    #[cfg(windows)]
    {
        let script_path = resources.join("fetch-wireguard.ps1");
        std::fs::write(&script_path, FETCH_SCRIPT).expect("write fetch script");
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &script_path.to_string_lossy(),
                &dest.to_string_lossy(),
            ])
            .output()
            .expect("run PowerShell to fetch WireGuard installer");
        let _ = std::fs::remove_file(&script_path);
        if !output.status.success() {
            let detail = format!(
                "code={:?} stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            println!("::error title=WireGuard bundle fetch failed::{detail}");
            panic!("WireGuard installer download/signature verification failed: {detail}");
        }
        let bytes = std::fs::read(&dest).expect("read downloaded WireGuard installer");
        assert!(
            bytes.len() >= 10_000 && bytes.starts_with(b"MZ"),
            "Downloaded WireGuard installer looks wrong ({} bytes); refusing to bundle it",
            bytes.len()
        );
        println!(
            "cargo:warning=Bundling official wireguard-installer.exe ({} bytes, signature verified)",
            bytes.len()
        );
    }

    #[cfg(not(windows))]
    {
        if !dest.exists() {
            std::fs::write(&dest, b"placeholder - real file fetched on Windows CI\n")
                .expect("write placeholder");
        }
        println!("cargo:warning=Non-Windows build: WireGuard installer placeholder only");
    }
}

fn main() {
    fetch_wireguard_installer();
    tauri_build::build()
}
