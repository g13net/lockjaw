use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use std::fs;
use std::path::Path;
use anyhow::Result;

pub fn get_or_generate_self_signed(cert_path: &str, key_path: &str, common_name: &str) -> Result<()> {
    if Path::new(cert_path).exists() && Path::new(key_path).exists() {
        return Ok(());
    }

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(common_name.to_string().try_into()?)];

    let keypair = KeyPair::generate()?;
    let cert = params.self_signed(&keypair)?;

    fs::write(cert_path, cert.pem())?;
    fs::write(key_path, keypair.serialize_pem())?;

    Ok(())
}

/// Locates the Zig `implant/` directory by walking up the directory tree from
/// both the executable's location and the current working directory.
///
/// Needed because cargo's target-dir is redirected outside the repo
/// (see teamserver/.cargo/config.toml → /tmp/lockjaw_target), which breaks
/// both a naive CWD-relative "../implant" and a naive exe-relative
/// "../implant" (the exe lives at /tmp/lockjaw_target/release/teamserver).
pub fn find_implant_dir() -> std::path::PathBuf {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            roots.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }

    for root in roots {
        let mut dir: std::path::PathBuf = root;
        // Walk up at most 10 levels; implant/ is identified by its build.zig.
        for _ in 0..10 {
            let candidate = dir.join("implant");
            if candidate.join("build.zig").exists() {
                return candidate;
            }
            if !dir.pop() {
                break;
            }
        }
    }
    // Fall back to the historical CWD-relative location.
    std::path::PathBuf::from("../implant")
}

/// Validates an RC4 session key: exactly 32 lowercase/uppercase hex chars
/// (16 bytes). Used by listener startup and payload generation so a malformed
/// key is rejected instead of silently zero-padded on one side only.
pub fn validate_session_key(key: &str) -> bool {
    key.len() == 32 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Generates a random 32-hex-char (16-byte) RC4 session key from the OS CSPRNG.
/// Used as the teamserver default when no --session-key is supplied, replacing
/// the previously hardcoded "deadbeef..." key shared by every deployment.
pub fn generate_session_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
