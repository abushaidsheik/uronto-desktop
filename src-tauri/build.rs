use std::path::PathBuf;

/// Fetch the official WireGuard MSI packages at build time so they can be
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
$dir = $args[0]
# Pinned version; bump deliberately. Full MSIs are bundled so the customer
# PC never downloads anything (the bootstrapper's "Download Error" window
# on the owner PC, v0.1.8, must never reach a customer).
$files = @()
foreach ($arch in @('amd64','arm64','x86')) {
  $url = "https://download.wireguard.com/windows-client/wireguard-$arch-1.1.1.msi"
  $dest = Join-Path $dir "wireguard-$arch.msi"
  Invoke-WebRequest -Uri $url -OutFile $dest -UseBasicParsing
  $files += $dest
}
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
foreach ($dest in $files) {
  $result = [Wvt]::Verify($dest)
  Write-Output ("WINVERIFYTRUST " + $dest + "=" + $result)
  if ($result -ne 0) { exit 2 }
  $cert = [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($dest)
  Write-Output ("SIGNER " + $dest + "=" + $cert.Subject)
  if ($cert.Subject -notmatch 'WireGuard') { exit 3 }
}
exit 0
"#;

fn fetch_wireguard_installer() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let resources = manifest_dir.join("resources");
    std::fs::create_dir_all(&resources).expect("create resources dir");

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
                &resources.to_string_lossy(),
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
        for arch in ["amd64", "arm64", "x86"] {
            let msi = resources.join(format!("wireguard-{arch}.msi"));
            let bytes = std::fs::read(&msi).expect("read downloaded WireGuard MSI");
            // MSI is an OLE compound file: D0 CF 11 E0.
            assert!(
                bytes.len() >= 1_000_000 && bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]),
                "Downloaded WireGuard {arch} MSI looks wrong ({} bytes); refusing to bundle it",
                bytes.len()
            );
            println!(
                "cargo:warning=Bundling official wireguard-{arch}.msi ({} bytes, signature verified)",
                bytes.len()
            );
        }
    }

    #[cfg(not(windows))]
    {
        for arch in ["amd64", "arm64", "x86"] {
            let msi = resources.join(format!("wireguard-{arch}.msi"));
            if !msi.exists() {
                std::fs::write(&msi, b"placeholder - real file fetched on Windows CI\n")
                    .expect("write placeholder");
            }
        }
        println!("cargo:warning=Non-Windows build: WireGuard MSI placeholders only");
    }
}

fn main() {
    fetch_wireguard_installer();
    tauri_build::build()
}
