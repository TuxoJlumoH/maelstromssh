//! Key generation, import/export, and ssh-agent support.
//!
//! Re-uses `russh::keys` (which re-exports `ssh_key`) rather than depending
//! on `ssh-key` directly, to avoid pulling in two potentially mismatched
//! versions of the same crate.

pub mod agent;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use russh::keys::ssh_key::{getrandom::SysRng, rand_core::UnwrapErr};
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use serde::Serialize;

pub use russh::keys::HashAlg;

use crate::error::{Error, Result};
use crate::paths::collapse_home;

#[derive(Debug, Clone, Copy)]
pub enum KeyKind {
    Ed25519,
    /// RSA key generation; `bits` is the modulus size (min 2048).
    Rsa {
        bits: usize,
    },
}

/// Generates a new keypair in memory (not yet written to disk).
pub fn generate(kind: KeyKind, comment: &str) -> Result<PrivateKey> {
    use russh::keys::ssh_key::private::{KeypairData, RsaKeypair};

    let mut rng = UnwrapErr(SysRng);
    let mut key = match kind {
        KeyKind::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519)?,
        KeyKind::Rsa { bits } => {
            if bits < 2048 {
                return Err(crate::error::Error::Other(format!(
                    "RSA key size must be at least 2048 bits (got {bits})"
                )));
            }
            let keypair = RsaKeypair::random(&mut rng, bits)?;
            PrivateKey::new(KeypairData::Rsa(keypair), "")?
        }
    };
    key.set_comment(comment);
    Ok(key)
}

/// Loads an OpenSSH-format private key from disk, optionally decrypting it.
pub fn load_openssh(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey> {
    Ok(russh::keys::load_secret_key(path, passphrase)?)
}

/// Writes a private key to disk in OpenSSH format.
pub fn save_openssh(key: &PrivateKey, path: &Path) -> Result<()> {
    use std::io::Write;
    let pem = key.to_openssh(russh::keys::ssh_key::LineEnding::default())?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(!cfg!(unix));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Restrict an existing file before truncating and writing the key.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.set_len(0)?;
    }
    file.write_all(pem.as_bytes())?;
    Ok(())
}

/// Metadata and public key line for a keypair in `~/.ssh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublicKeyInfo {
    /// Key stem name, e.g. `id_ed25519`.
    pub name: String,
    /// Private key path with `~` collapsed, e.g. `~/.ssh/id_ed25519`.
    pub private_path: String,
    /// Public key path with `~` collapsed, e.g. `~/.ssh/id_ed25519.pub`.
    pub public_path: String,
    /// Algorithm name, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// `SHA256:…` fingerprint.
    pub fingerprint: String,
    /// Key comment, if any.
    pub comment: String,
    /// Full OpenSSH `.pub` line suitable for `authorized_keys`.
    pub openssh: String,
}

/// Returns `~/.ssh`.
pub fn default_ssh_dir() -> Result<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| Error::Config("could not determine the home directory".into()))?;
    Ok(home.join(".ssh"))
}

/// Lists all valid `*.pub` keys in `ssh_dir`, sorted by name.
pub fn list_ssh_keys(ssh_dir: &Path) -> Result<Vec<PublicKeyInfo>> {
    let read_dir = match std::fs::read_dir(ssh_dir) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Io(e)),
    };

    let mut keys = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pub") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let line_bytes = raw
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(&[])
            .trim_ascii();
        let line = String::from_utf8_lossy(line_bytes);
        let Ok(pubkey) = PublicKey::from_openssh(line.as_ref()) else {
            continue;
        };
        let priv_path = ssh_dir.join(stem);
        keys.push(PublicKeyInfo {
            name: stem.to_string(),
            private_path: collapse_home(&priv_path),
            public_path: collapse_home(&path),
            algorithm: pubkey.algorithm().to_string(),
            fingerprint: pubkey.fingerprint(HashAlg::Sha256).to_string(),
            comment: pubkey.comment().to_string(),
            openssh: line.into_owned(),
        });
    }
    keys.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(keys)
}

/// Validates a key filename inside `~/.ssh` and generates a new keypair
/// (`<name>` and `<name>.pub`), refusing to overwrite existing files.
pub fn generate_in_dir(
    ssh_dir: &Path,
    name: &str,
    kind: KeyKind,
    comment: &str,
) -> Result<PublicKeyInfo> {
    let name = name.trim().trim_end_matches(".pub");
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::Config(
            "enter a simple key file name such as id_ed25519".into(),
        ));
    }
    if matches!(
        name,
        "config" | "known_hosts" | "known_hosts.old" | "authorized_keys"
    ) {
        return Err(Error::Config(format!("'{name}' is a reserved SSH file")));
    }

    std::fs::create_dir_all(ssh_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(ssh_dir, std::fs::Permissions::from_mode(0o700));
    }

    let priv_path = ssh_dir.join(name);
    let pub_path = ssh_dir.join(format!("{name}.pub"));
    if priv_path.exists() || pub_path.exists() {
        return Err(Error::Config(format!(
            "key '{name}' already exists in {}",
            collapse_home(ssh_dir)
        )));
    }

    let key = generate(kind, comment)?;
    save_openssh(&key, &priv_path)?;
    let public = key.public_key();
    let openssh = public
        .to_openssh()
        .map_err(|e| Error::Other(format!("encoding public key: {e}")))?;
    std::fs::write(&pub_path, format!("{openssh}\n"))?;

    Ok(PublicKeyInfo {
        name: name.to_string(),
        private_path: collapse_home(&priv_path),
        public_path: collapse_home(&pub_path),
        algorithm: public.algorithm().to_string(),
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        comment: public.comment().to_string(),
        openssh,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_ed25519() {
        let key = generate(KeyKind::Ed25519, "test@maelstromssh").unwrap();
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
    }

    #[test]
    fn generate_rsa_and_roundtrip_to_disk() {
        let key = generate(KeyKind::Rsa { bits: 2048 }, "test@maelstromssh").unwrap();
        assert!(key.algorithm().is_rsa());
        let path =
            std::env::temp_dir().join(format!("maelstromssh-test-rsa-{}", std::process::id()));
        save_openssh(&key, &path).unwrap();
        let loaded = load_openssh(&path, None).unwrap();
        assert!(loaded.algorithm().is_rsa());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn rejects_rsa_below_minimum() {
        assert!(generate(KeyKind::Rsa { bits: 512 }, "x").is_err());
    }

    #[test]
    fn generate_and_roundtrip_to_disk() {
        let key = generate(KeyKind::Ed25519, "test@maelstromssh").unwrap();
        let path =
            std::env::temp_dir().join(format!("maelstromssh-test-key-{}", std::process::id()));
        save_openssh(&key, &path).unwrap();
        let loaded = load_openssh(&path, None).unwrap();
        assert_eq!(loaded.algorithm(), Algorithm::Ed25519);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn generate_in_dir_and_list_keys() {
        let dir =
            std::env::temp_dir().join(format!("maelstromssh-keys-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let info = generate_in_dir(&dir, "id_ed25519", KeyKind::Ed25519, "deploy@test").unwrap();
        assert_eq!(info.name, "id_ed25519");
        assert_eq!(info.algorithm, "ssh-ed25519");
        assert_eq!(info.comment, "deploy@test");
        assert!(info.openssh.starts_with("ssh-ed25519 "));

        // Refuses to overwrite or accept unsafe names.
        assert!(generate_in_dir(&dir, "id_ed25519", KeyKind::Ed25519, "").is_err());
        assert!(generate_in_dir(&dir, "../bad", KeyKind::Ed25519, "").is_err());
        assert!(generate_in_dir(&dir, "authorized_keys", KeyKind::Ed25519, "").is_err());

        let listed = list_ssh_keys(&dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], info);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "maelstromssh-keys-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypted_rsa_roundtrip_and_wrong_passphrase() {
        let dir = temp_dir("enc-rsa");
        let path = dir.join("id_rsa");
        let key = generate(KeyKind::Rsa { bits: 2048 }, "rsa@test").unwrap();
        let encrypted = key
            .encrypt(&mut UnwrapErr(SysRng), "correct-horse-battery")
            .unwrap();
        save_openssh(&encrypted, &path).unwrap();

        assert!(load_openssh(&path, Some("wrong")).is_err());
        let loaded = load_openssh(&path, Some("correct-horse-battery")).unwrap();
        assert!(loaded.algorithm().is_rsa());
        assert_eq!(loaded.public_key().key_data(), key.public_key().key_data());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn list_keys_supports_ecdsa_and_non_utf8_pub_comments() {
        let dir = temp_dir("list-variants");
        let mut rng = UnwrapErr(SysRng);
        let ecdsa = PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let ecdsa_pub = ecdsa.public_key().to_openssh().unwrap();
        std::fs::write(
            dir.join("id_ecdsa.pub"),
            format!("{ecdsa_pub} ecdsa@test\n"),
        )
        .unwrap();

        let ed = generate(KeyKind::Ed25519, "").unwrap();
        let ed_pub = ed.public_key().to_openssh().unwrap();
        let mut raw_pub = ed_pub.into_bytes();
        raw_pub.extend_from_slice(b" user@\xff\xfe\n");
        std::fs::write(dir.join("id_ed25519.pub"), &raw_pub).unwrap();

        let listed = list_ssh_keys(&dir).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].name, "id_ecdsa");
        assert_eq!(listed[0].algorithm, "ecdsa-sha2-nistp256");
        assert_eq!(listed[0].comment, "ecdsa@test");
        assert_eq!(listed[1].name, "id_ed25519");
        assert_eq!(listed[1].algorithm, "ssh-ed25519");
        assert!(listed[1].comment.contains("user@"), "{:?}", listed[1]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn private_key_non_utf8_comment_bytes_roundtrip() {
        let dir = temp_dir("bin-comment");
        let path = dir.join("id_ed25519");
        let mut key = generate(KeyKind::Ed25519, "").unwrap();
        key.set_comment(b"user@\xffhost".as_slice());
        save_openssh(&key, &path).unwrap();

        let loaded = load_openssh(&path, None).unwrap();
        assert_eq!(loaded.comment().as_bytes(), b"user@\xffhost");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn imported_weak_rsa_policy() {
        use russh::keys::ssh_key::private::{KeypairData, RsaKeypair};

        // Generation enforces >= 2048 bits.
        assert!(generate(KeyKind::Rsa { bits: 1024 }, "weak").is_err());

        // Import follows backend (rsa 0.10 >= 1024-bit keys decode/load).
        let dir = temp_dir("weak-rsa");
        let path = dir.join("id_rsa_1024");
        let mut rng = UnwrapErr(SysRng);
        let kp = RsaKeypair::random(&mut rng, 1024).unwrap();
        let weak = PrivateKey::new(KeypairData::Rsa(kp), "weak@import").unwrap();
        save_openssh(&weak, &path).unwrap();
        let loaded = load_openssh(&path, None).unwrap();
        assert_eq!(loaded.public_key().key_data(), weak.public_key().key_data());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn save_openssh_restricts_new_and_existing_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("perms");
        let new_path = dir.join("new_key");
        let key = generate(KeyKind::Ed25519, "").unwrap();
        save_openssh(&key, &new_path).unwrap();
        let mode = std::fs::metadata(&new_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Pre-existing file with permissive 0o644 must be tightened to 0o600 and overwritten.
        let existing_path = dir.join("existing_key");
        std::fs::write(&existing_path, "old-content-that-is-longer-than-nothing").unwrap();
        std::fs::set_permissions(&existing_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let key2 = generate(KeyKind::Ed25519, "second").unwrap();
        save_openssh(&key2, &existing_path).unwrap();
        let mode2 = std::fs::metadata(&existing_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode2, 0o600);
        let loaded = load_openssh(&existing_path, None).unwrap();
        assert_eq!(loaded.public_key().key_data(), key2.public_key().key_data());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
