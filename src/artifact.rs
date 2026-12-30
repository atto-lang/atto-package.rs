//! Inspect bytes under an independently trusted Zed binary lock. Never extract or run.
use super::{read, run, zed, Result, LIMIT};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read},
    path::Path,
};
use zed_interfaces::{
    binary_artifact::{
        BinaryArtifactLockV1 as Pin, BinaryArtifactManifestV1 as Descriptor, BINARY_DESCRIPTOR_PATH,
    },
    Manifest,
};
const MAX: usize = 32 * 1024 * 1024;
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

/// Read a trusted binary lock and compare a bounded ZIP with the verified
/// project selection. This is not an ABI or executable admission decision.
pub fn verify_binary(root: &Path, args: &[String]) -> Result<String> {
    let [target, lock, file] = args else {
        return Err("usage: atto-package verify-binary TARGET LOCK.json ARCHIVE.zip".into());
    };
    run(root, &["check".into()])?;
    let selection = zed::selection(&read(&root.join(".zpkg.lock"))?)?;
    let pin: Pin = serde_json::from_slice(&read(Path::new(lock))?).map_err(error)?;
    pin.validate().map_err(error)?;
    let source = selection
        .find(&pin.package.org, &pin.package.name)
        .ok_or("binary package missing from Zed selection")?;
    let revision = pin
        .source
        .as_ref()
        .ok_or("binary lacks source provenance")?;
    if pin.platform.target != *target
        || pin.registry != source.source
        || pin.package.version != source.version
        || revision.vcs_tag != source.vcs_tag
        || revision.vcs_commit != source.vcs_commit
    {
        return Err("binary target, registry, version or revision mismatch".into());
    }
    let meta = fs::symlink_metadata(file).map_err(error)?;
    if !meta.is_file() || meta.len() != pin.size || pin.size > MAX as u64 {
        return Err("invalid binary archive size or file type".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(file)
        .map_err(error)?
        .take(pin.size + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    inspect(&pin, &bytes)?;
    Ok(format!(
        "verified bytes {}@{} {} {}\n",
        source.full_name(),
        source.version,
        target,
        pin.sha256
    ))
}
fn inspect(pin: &Pin, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != pin.size || hash(bytes) != pin.sha256 {
        return Err("binary digest mismatch".into());
    }
    // Ordinary single-volume ZIP with no archive comment. Compare the raw count
    // because a library may coalesce duplicate central-directory names.
    let end = bytes.last_chunk::<22>().ok_or("short ZIP")?;
    if &end[..8] != b"PK\x05\x06\0\0\0\0" || end[20..] != [0, 0] || end[8..10] != end[10..12] {
        return Err("unsupported ZIP trailer".into());
    }
    let count = u16::from_le_bytes([end[10], end[11]]) as usize;
    if !(2..=4096).contains(&count) {
        return Err("binary entry count".into());
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(error)?;
    if zip.len() != count || zip.has_overlapping_files().map_err(error)? {
        return Err("duplicate or overlapping ZIP members".into());
    }
    let mut left = MAX as u64;
    let mut members = BTreeMap::new();
    for i in 0..count {
        let mut file = zip.by_index(i).map_err(error)?;
        let name = std::str::from_utf8(file.name_raw())
            .map_err(error)?
            .strip_prefix("pkg/")
            .ok_or("expected pkg/ prefix")?
            .to_owned();
        let mode = file.unix_mode().unwrap_or_default();
        if !name.split('/').all(super::component)
            || !file.is_file()
            || file.is_symlink()
            || file.encrypted()
            || !matches!(mode & 0o170000, 0 | 0o100000)
            || file.size() > left
        {
            return Err("unsupported ZIP member".into());
        }
        let mut data = Vec::new();
        let size = file.size();
        file.by_ref()
            .take(size + 1)
            .read_to_end(&mut data)
            .map_err(error)?;
        if size != data.len() as u64 || members.insert(name, (data, mode & 0o111 != 0)).is_some() {
            return Err("invalid ZIP member".into());
        }
        left -= size;
    }
    let (raw, exec) = members
        .remove(BINARY_DESCRIPTOR_PATH)
        .ok_or("missing descriptor")?;
    if exec || raw.len() > LIMIT || hash(&raw) != pin.descriptor_sha256 {
        return Err("descriptor digest or mode mismatch".into());
    }
    let desc: Descriptor = serde_json::from_slice(&raw).map_err(error)?;
    if desc.canonical_json_bytes().map_err(error)? != raw
        || desc.package != pin.package
        || desc.platform != pin.platform
        || desc.format != pin.format
        || desc.source != pin.source
        || desc.files.len() != members.len()
    {
        return Err("descriptor disagrees with lock or archive".into());
    }
    let manifest = &members.get(".zpkg.toml").ok_or("missing .zpkg.toml")?.0;
    if manifest.len() > LIMIT {
        return Err("oversized package manifest".into());
    }
    let manifest = Manifest::parse(std::str::from_utf8(manifest).map_err(error)?).map_err(error)?;
    desc.validate_against_manifest(&manifest).map_err(error)?;
    if desc
        .source
        .as_ref()
        .is_none_or(|s| s.repository != manifest.package.repository.url)
    {
        return Err("repository mismatch".into());
    }
    for entry in &desc.files {
        let (data, exec) = members
            .remove(&entry.path)
            .ok_or("missing declared binary file")?;
        if data.len() as u64 != entry.size
            || entry.executable != exec
            || hash(&data) != entry.sha256
        {
            return Err(format!("binary file mismatch: {}", entry.path));
        }
    }
    Ok(())
}
