use std::path::PathBuf;

/// Fetch the official WireGuard bootstrapper at build time so it can be
/// bundled inside our NSIS installer (owner rule: everything the app needs
/// is installed together with the app). wireguard-windows is MIT-licensed,
/// which permits redistribution with the copyright notice included
/// (resources/WIREGUARD-LICENSE.txt). The downloaded file is only bundled
/// after its Authenticode signature verifies as Valid with a WireGuard
/// signer; a failed check fails the build instead of shipping a bad file.
fn fetch_wireguard_installer() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let resources = manifest_dir.join("resources");
    std::fs::create_dir_all(&resources).expect("create resources dir");
    let dest = resources.join("wireguard-installer.exe");

    #[cfg(windows)]
    {
        let script = format!(
            "$ErrorActionPreference='Stop'; \
             Import-Module Microsoft.PowerShell.Security -ErrorAction Stop; \
             Invoke-WebRequest -Uri 'https://download.wireguard.com/windows-client/wireguard-installer.exe' -OutFile '{dest}' -UseBasicParsing; \
             $s = Get-AuthenticodeSignature -FilePath '{dest}'; \
             $subject = ''; if ($s.SignerCertificate) {{ $subject = $s.SignerCertificate.Subject }}; \
             Write-Output ('STATUS=' + $s.Status); \
             Write-Output ('SIGNER=' + $subject); \
             if ($s.Status -ne 'Valid') {{ exit 2 }}; \
             if ($subject -notmatch 'WireGuard') {{ exit 3 }}; \
             exit 0",
            dest = dest.to_string_lossy().replace('\'', "''")
        );
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .output()
            .expect("run PowerShell to fetch WireGuard installer");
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
        // Non-Windows builds never produce the NSIS installer; keep a
        // placeholder so resource validation does not break local checks.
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
