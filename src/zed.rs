//! Adapter for the same pinned contracts as zed-cli. No network or trust on first use.
use super::{directory, field, parse, read, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};
use zed_interfaces::{
    signing::{SignedVersionV1, SIGNING_ALGORITHM},
    version::VersionScheme,
    LockedPackage, Lockfile, Manifest,
};
pub(super) fn selection(bytes: &[u8]) -> Result<Lockfile> {
    let input = std::str::from_utf8(bytes).map_err(|_| "invalid Zed lock encoding")?;
    let shape = parse(bytes)?;
    let table = shape.as_table().ok_or("expected Zed lock table")?;
    if table
        .keys()
        .any(|k| !matches!(k.as_str(), "version" | "package"))
    {
        return Err("unsupported Zed lock sections".into());
    }
    for entry in shape
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("missing Zed packages")?
    {
        let fields = entry.as_table().ok_or("invalid Zed package table")?;
        if fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "org"
                    | "name"
                    | "version"
                    | "sha256"
                    | "size"
                    | "format"
                    | "vcs_tag"
                    | "vcs_commit"
                    | "source"
                    | "mirrors"
                    | "signed_by"
                    | "signing_key"
            )
        }) {
            return Err("unknown Zed package field".into());
        }
    }
    let lock = Lockfile::parse(input).map_err(|e| format!("invalid Zed lock: {e}"))?;
    if !lock.native_dependencies.is_empty()
        || !lock.nix_adapters.is_empty()
        || lock.packages.is_empty()
        || lock.packages.len() > 511
    {
        return Err("expected a package-only Zed v1 selection".into());
    }
    Ok(lock)
}
pub(super) fn covers(manifest: &[u8], bytes: &[u8]) -> Result<()> {
    let m = Manifest::parse(
        std::str::from_utf8(manifest).map_err(|_| "invalid Zed manifest encoding")?,
    )
    .map_err(|e| format!("invalid Zed manifest: {e}"))?;
    if !m.build_dependencies.is_empty() || m.workspace.is_some() {
        return Err("build dependencies and workspaces are unsupported".into());
    }
    let lock = selection(bytes)?;
    for (coord, req) in m.dependencies {
        let (org, name) = coord.split_once('/').ok_or("expected org/name")?;
        let p = lock
            .find(org, name)
            .ok_or_else(|| format!("missing Zed dependency {coord}"))?;
        if !zed_lib::requirement_matches(VersionScheme::Semver, &req, &p.version) {
            return Err(format!(
                "Zed requirement mismatch: {coord} {req} vs {}",
                p.version
            ));
        }
    }
    Ok(())
}
// Trust comes from the consumer. A manager pin can only select an already
// authorized key. Reject ambiguous IDs and aliases of revoked key material.
fn authorize(
    binding: &toml::Value,
    pin: &zed_interfaces::signing::PublisherKeyV1,
    restoring: bool,
) -> Result<()> {
    use zed_interfaces::signing::{PublisherKeyStateV1, PublisherKeyV1};
    let table = binding
        .as_table()
        .ok_or("expected publisher policy table")?;
    let Some(keys) = table.get("keys") else {
        if table.len() != 4
            || field(binding, "key_id")? != pin.key_id
            || field(binding, "public_key")? != pin.public_key_multibase
        {
            return Err("publisher pin mismatch".into());
        }
        return Ok(());
    };
    if table.len() != 3 {
        return Err("ambiguous publisher policy".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut material = std::collections::BTreeSet::new();
    let mut allowed = false;
    for item in keys.as_array().ok_or("expected publisher key list")? {
        let k: PublisherKeyV1 = item
            .clone()
            .try_into()
            .map_err(|e| format!("bad publisher key: {e}"))?;
        k.validate()?;
        if !ids.insert(k.key_id.clone()) || !material.insert(k.public_key()?) {
            return Err("duplicate publisher key id or material".into());
        }
        if k.key_id == pin.key_id && k.public_key_multibase == pin.public_key_multibase {
            allowed = match k.state {
                PublisherKeyStateV1::Active => true,
                PublisherKeyStateV1::Retired => restoring,
                PublisherKeyStateV1::Revoked => false,
            };
        }
    }
    if !allowed {
        return Err("unapproved, retired or revoked publisher key".into());
    }
    Ok(())
}

pub(super) fn verify(
    policy: &toml::Value,
    root: &Path,
    atto: &str,
    p: &LockedPackage,
    restoring: bool,
) -> Result<()> {
    let binding = policy
        .get("package")
        .and_then(|v| v.get(atto))
        .ok_or_else(|| format!("untrusted package {atto}"))?;
    let key = p.pinned_key().ok_or("missing Zed publisher pin")?;
    key.validate()?;
    if field(binding, "coordinate")? != p.full_name() || field(binding, "registry")? != p.source {
        return Err(format!("publisher or registry mismatch for {atto}"));
    }
    authorize(binding, &key, restoring)?;
    let path = directory(root, "archives", false)?.join(format!("{}.signed.toml", p.sha256));
    let signed: SignedVersionV1 = parse(&read(&path)?)?
        .try_into()
        .map_err(|e| format!("signed metadata: {e}"))?;
    signed.validate()?;
    let v = &signed.payload;
    if v.org != p.org
        || v.name != p.name
        || v.version != p.version
        || v.sha256 != p.sha256
        || v.size != p.size
        || v.format != p.format
        || v.vcs_tag != p.vcs_tag
        || Some(&v.vcs_commit) != p.vcs_commit.as_ref()
        || v.mirrors != p.mirrors
    {
        return Err(format!("signed release mismatch for {atto}"));
    }
    let vk = VerifyingKey::from_bytes(&key.public_key()?).map_err(|e| e.to_string())?;
    let message = signed.preimage()?;
    for sig in &signed.signatures {
        if sig.key_id == key.key_id
            && sig.algorithm == SIGNING_ALGORITHM
            && vk
                .verify_strict(&message, &Signature::from_bytes(&sig.signature_bytes()?))
                .is_ok()
        {
            return Ok(());
        }
    }
    Err(format!("invalid publisher signature for {atto}"))
}
fn checked(file: &Path, p: &LockedPackage) -> Result<Vec<u8>> {
    let data = read(file)?;
    if data.len() as u64 != p.size || format!("{:x}", Sha256::digest(&data)) != p.sha256 {
        return Err(format!("archive mismatch for {}", p.full_name()));
    }
    Ok(data)
}
pub(super) fn archive(root: &Path, p: &LockedPackage, cache: Option<&Path>) -> Result<Vec<u8>> {
    let filename = format!("{}.tar.gz", p.sha256);
    if let Some(dir) = cache {
        let target = dir.join(&filename);
        match fs::symlink_metadata(&target) {
            Ok(_) => return checked(&target, p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    checked(&directory(root, "archives", false)?.join(filename), p)
}
pub(super) fn cache(dir: &Path, p: &LockedPackage, data: &[u8]) -> Result<()> {
    let target = dir.join(format!("{}.tar.gz", p.sha256));
    if target.try_exists().map_err(|e| e.to_string())? {
        return checked(&target, p).map(|_| ());
    }
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    tmp.write_all(data)
        .and_then(|_| tmp.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    match tmp.persist_noclobber(&target) {
        Ok(_) => Ok(()),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => checked(&target, p).map(|_| ()),
        Err(e) => Err(e.to_string()),
    }
}
