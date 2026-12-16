//! Signed static-asset integrity manifest.
//!
//! Wire format (UTF-8, LF lines, deliberately diff- and audit-friendly):
//!
//! ```text
//! rout-asset-manifest:v1
//! release <release-id>
//! file <path> <size> sha256:<hex> sha384-<base64-sri>
//! ...
//! ```
//!
//! The manifest body is Ed25519-signed by the release key; the signature
//! travels out-of-band (release attestation / transparency-log anchor),
//! never inside the file it signs. Verification is fail-closed: unknown
//! lines, duplicate paths, unsafe paths, size/hash/SRI mismatch, extra
//! files on disk, or missing files all abort.

use crate::{b64_decode, ct_eq, hex, sha256, sri_sha384, unhex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeMap;
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetEntry {
    pub path: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub sri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub release: String,
    pub entries: BTreeMap<String, AssetEntry>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ManifestError {
    Malformed(&'static str),
    UnsafePath(String),
    DuplicatePath(String),
    BadSignature,
    MissingFile(String),
    ExtraFile(String),
    SizeMismatch(String),
    HashMismatch(String),
    SriMismatch(String),
    Io(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ManifestError {}

/// A servable asset path: relative, `/`-separated, no dot segments, no
/// backslash, no percent-encoding, no control/space characters. Anything
/// else is rejected rather than normalised (normalisation is where
/// traversal bugs live).
pub fn is_safe_asset_path(p: &str) -> bool {
    if p.is_empty() || p.len() > 512 || p.starts_with('/') || p.ends_with('/') {
        return false;
    }
    if p.bytes()
        .any(|b| b <= b' ' || b == b'\\' || b == b'%' || b == 0x7f)
    {
        return false;
    }
    p.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

impl Manifest {
    /// Build a manifest from in-memory assets (build pipeline side).
    pub fn build(
        release: &str,
        assets: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Manifest, ManifestError> {
        if release.is_empty() || release.bytes().any(|b| b <= b' ') {
            return Err(ManifestError::Malformed("release id"));
        }
        let mut entries = BTreeMap::new();
        for (path, bytes) in assets {
            if !is_safe_asset_path(path) {
                return Err(ManifestError::UnsafePath(path.clone()));
            }
            entries.insert(
                path.clone(),
                AssetEntry {
                    path: path.clone(),
                    size: bytes.len() as u64,
                    sha256: sha256(bytes),
                    sri: sri_sha384(bytes),
                },
            );
        }
        Ok(Manifest {
            release: release.to_string(),
            entries,
        })
    }

    /// Canonical serialisation; this exact byte string is what gets signed.
    pub fn to_canonical(&self) -> String {
        let mut out = String::from("rout-asset-manifest:v1\n");
        out.push_str(&format!("release {}\n", self.release));
        for e in self.entries.values() {
            out.push_str(&format!(
                "file {} {} sha256:{} {}\n",
                e.path,
                e.size,
                hex(&e.sha256),
                e.sri
            ));
        }
        out
    }

    pub fn parse(text: &str) -> Result<Manifest, ManifestError> {
        let mut lines = text.lines();
        if lines.next() != Some("rout-asset-manifest:v1") {
            return Err(ManifestError::Malformed("header"));
        }
        let release = lines
            .next()
            .and_then(|l| l.strip_prefix("release "))
            .filter(|r| !r.is_empty() && !r.bytes().any(|b| b <= b' '))
            .ok_or(ManifestError::Malformed("release line"))?
            .to_string();
        let mut entries: BTreeMap<String, AssetEntry> = BTreeMap::new();
        for line in lines {
            let parts: Vec<&str> = line.split(' ').collect();
            if parts.len() != 5 || parts[0] != "file" {
                return Err(ManifestError::Malformed("file line"));
            }
            let path = parts[1].to_string();
            if !is_safe_asset_path(&path) {
                return Err(ManifestError::UnsafePath(path));
            }
            let size: u64 = parts[2]
                .parse()
                .map_err(|_| ManifestError::Malformed("size"))?;
            let hash_hex = parts[3]
                .strip_prefix("sha256:")
                .ok_or(ManifestError::Malformed("sha256 prefix"))?;
            let hash_vec = unhex(hash_hex).ok_or(ManifestError::Malformed("sha256 hex"))?;
            let sha: [u8; 32] = hash_vec
                .try_into()
                .map_err(|_| ManifestError::Malformed("sha256 length"))?;
            let sri = parts[4].to_string();
            let sri_bytes = sri
                .strip_prefix("sha384-")
                .and_then(b64_decode)
                .filter(|b| b.len() == 48)
                .ok_or(ManifestError::Malformed("sri"))?;
            // Canonical base64 only: re-encoding must round-trip, so pad-bit
            // malleability cannot create a second valid spelling.
            if crate::b64_encode(&sri_bytes) != sri["sha384-".len()..] {
                return Err(ManifestError::Malformed("sri non-canonical"));
            }
            if entries.contains_key(&path) {
                return Err(ManifestError::DuplicatePath(path));
            }
            entries.insert(
                path.clone(),
                AssetEntry {
                    path,
                    size,
                    sha256: sha,
                    sri,
                },
            );
        }
        // Canonical form is sorted (BTreeMap) and LF-terminated; a parsed
        // manifest must re-serialise to the identical bytes it was signed
        // over, otherwise the signature check below would be meaningless.
        let m = Manifest { release, entries };
        if m.to_canonical() != text {
            return Err(ManifestError::Malformed("non-canonical serialisation"));
        }
        Ok(m)
    }

    pub fn sign(&self, key: &SigningKey) -> Signature {
        key.sign(self.to_canonical().as_bytes())
    }

    pub fn verify_signature(
        &self,
        key: &VerifyingKey,
        sig: &Signature,
    ) -> Result<(), ManifestError> {
        key.verify(self.to_canonical().as_bytes(), sig)
            .map_err(|_| ManifestError::BadSignature)
    }

    /// Verify one asset's bytes against its entry (size, SHA-256, SRI).
    pub fn verify_asset(&self, path: &str, bytes: &[u8]) -> Result<&AssetEntry, ManifestError> {
        let e = self
            .entries
            .get(path)
            .ok_or_else(|| ManifestError::MissingFile(path.to_string()))?;
        if bytes.len() as u64 != e.size {
            return Err(ManifestError::SizeMismatch(path.to_string()));
        }
        if !ct_eq(&sha256(bytes), &e.sha256) {
            return Err(ManifestError::HashMismatch(path.to_string()));
        }
        if sri_sha384(bytes) != e.sri {
            return Err(ManifestError::SriMismatch(path.to_string()));
        }
        Ok(e)
    }

    /// Verify a whole directory tree: every manifest file present and
    /// intact, and no extra files anywhere under `root` (an extra file is
    /// exactly how a tampered deploy hides a payload).
    pub fn verify_dir(&self, root: &Path) -> Result<(), ManifestError> {
        let mut on_disk: Vec<String> = Vec::new();
        collect_files(root, root, &mut on_disk)?;
        on_disk.sort();
        for p in &on_disk {
            if !self.entries.contains_key(p) {
                return Err(ManifestError::ExtraFile(p.clone()));
            }
        }
        for e in self.entries.values() {
            let full = root.join(&e.path);
            let bytes =
                std::fs::read(&full).map_err(|_| ManifestError::MissingFile(e.path.clone()))?;
            self.verify_asset(&e.path, &bytes)?;
        }
        Ok(())
    }
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), ManifestError> {
    let rd =
        std::fs::read_dir(dir).map_err(|e| ManifestError::Io(format!("{}: {e}", dir.display())))?;
    for item in rd {
        let item = item.map_err(|e| ManifestError::Io(e.to_string()))?;
        let path = item.path();
        let ft = item
            .file_type()
            .map_err(|e| ManifestError::Io(e.to_string()))?;
        if ft.is_symlink() {
            // Symlinks can point outside the verified tree: refuse outright.
            return Err(ManifestError::UnsafePath(path.display().to_string()));
        }
        if ft.is_dir() {
            collect_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| ManifestError::Io("strip_prefix".into()))?;
            let mut parts = Vec::new();
            for c in rel.components() {
                match c {
                    Component::Normal(s) => parts.push(
                        s.to_str()
                            .ok_or_else(|| ManifestError::UnsafePath(rel.display().to_string()))?
                            .to_string(),
                    ),
                    _ => return Err(ManifestError::UnsafePath(rel.display().to_string())),
                }
            }
            out.push(parts.join("/"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assets() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("index.html".to_string(), b"<html>rout</html>".to_vec()),
            ("assets/app.js".to_string(), b"console.log(1)".to_vec()),
        ])
    }

    #[test]
    fn roundtrip_sign_verify() {
        let m = Manifest::build("2026.12.16-1", &assets()).unwrap();
        let text = m.to_canonical();
        let parsed = Manifest::parse(&text).unwrap();
        assert_eq!(parsed, m);
        let key = SigningKey::from_bytes(&[7u8; 32]); // TEST ONLY
        let sig = m.sign(&key);
        parsed.verify_signature(&key.verifying_key(), &sig).unwrap();
        // Tampered release id breaks the signature (and canonical form).
        let tampered = text.replace("2026.12.16-1", "2026.12.16-2");
        let parsed2 = Manifest::parse(&tampered).unwrap();
        assert_eq!(
            parsed2.verify_signature(&key.verifying_key(), &sig),
            Err(ManifestError::BadSignature)
        );
    }

    #[test]
    fn tampered_asset_rejected() {
        let m = Manifest::build("r1", &assets()).unwrap();
        assert!(m.verify_asset("index.html", b"<html>rout</html>").is_ok());
        // Same length, different bytes: size check passes, hash must catch.
        assert_eq!(
            m.verify_asset("index.html", b"<html>evil</html>"),
            Err(ManifestError::HashMismatch("index.html".into()))
        );
        assert_eq!(
            m.verify_asset("nope.js", b"x"),
            Err(ManifestError::MissingFile("nope.js".into()))
        );
    }

    #[test]
    fn unsafe_and_duplicate_paths_rejected() {
        for p in [
            "../etc/passwd",
            "/abs",
            "a//b",
            "a/./b",
            "a\\b",
            "a%2e%2e/b",
            "a b",
            "",
        ] {
            assert!(!is_safe_asset_path(p), "{p}");
        }
        let m = Manifest::build("r1", &assets()).unwrap();
        let dup = format!(
            "{}file index.html 1 sha256:{} {}\n",
            m.to_canonical(),
            "00".repeat(32),
            crate::sri_sha384(b"x")
        );
        // Duplicate append also breaks sorted canonical form; either way Err.
        assert!(Manifest::parse(&dup).is_err());
        let unsorted = "rout-asset-manifest:v1\nrelease r1\nfile z.js 1 sha256:".to_string()
            + &"00".repeat(32)
            + " "
            + &crate::sri_sha384(b"x")
            + "\nfile a.js 1 sha256:"
            + &"00".repeat(32)
            + " "
            + &crate::sri_sha384(b"x")
            + "\n";
        assert_eq!(
            Manifest::parse(&unsorted),
            Err(ManifestError::Malformed("non-canonical serialisation"))
        );
    }

    #[test]
    fn verify_dir_extra_missing_and_symlink() {
        let dir = std::env::temp_dir().join(format!("rout-poc-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        for (p, b) in assets() {
            std::fs::write(dir.join(&p), b).unwrap();
        }
        let m = Manifest::build("r1", &assets()).unwrap();
        m.verify_dir(&dir).unwrap();
        std::fs::write(dir.join("extra.js"), b"evil").unwrap();
        assert_eq!(
            m.verify_dir(&dir),
            Err(ManifestError::ExtraFile("extra.js".into()))
        );
        std::fs::remove_file(dir.join("extra.js")).unwrap();
        std::fs::remove_file(dir.join("index.html")).unwrap();
        assert_eq!(
            m.verify_dir(&dir),
            Err(ManifestError::MissingFile("index.html".into()))
        );
        std::fs::write(dir.join("index.html"), b"<html>rout</html>").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", dir.join("link")).unwrap();
            assert!(matches!(
                m.verify_dir(&dir),
                Err(ManifestError::UnsafePath(_))
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
