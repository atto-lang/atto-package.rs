//! Single commit point: immutable trees first, atomic root lock replacement last.
//! The advisory lock serializes cooperating writers. Inputs must remain stable.
use super::{read, resolve, run, tree, Result};
use sha2::Digest;
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
fn err(e: io::Error) -> String {
    e.to_string()
}
fn dir(parent: &Path, name: &str) -> Result<PathBuf> {
    let child = parent.join(name);
    match fs::create_dir(&child) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(err(e)),
    }
    if !fs::symlink_metadata(&child).map_err(err)?.is_dir() {
        return Err("expected plain cache directory".into());
    }
    Ok(child)
}
pub(super) fn stage_file(stage: &Path, path: &str, data: &[u8]) -> Result<()> {
    // archive_tree already restricts names to portable relative components.
    let dest = stage.join(path);
    fs::create_dir_all(dest.parent().ok_or("missing parent")?).map_err(err)?;
    let mut f = File::create_new(dest).map_err(err)?;
    f.write_all(data).map_err(err)?;
    f.sync_all().map_err(err)
}
pub(super) fn publish_object(
    store: &Path,
    stage: tempfile::TempDir,
    digest: &str,
) -> Result<String> {
    let dest = store.join(digest);
    match fs::symlink_metadata(&dest) {
        Ok(m) if m.is_dir() => (),
        Ok(_) => return Err("invalid cache entry".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if tree(stage.path())?.0 != digest {
                return Err("staged tree mismatch".into());
            }
            fs::rename(stage.path(), &dest).map_err(err)?;
        }
        Err(e) => return Err(err(e)),
    }
    if tree(&dest)?.0 != digest {
        return Err(format!("corrupt cached object {digest}"));
    }
    Ok(format!(".atto/objects/{digest}"))
}
fn optional(p: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(p) {
        Ok(_) => read(p).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e)),
    }
}
fn validate(root: &Path, exe: &Path) -> Result<()> {
    if !exe.is_absolute() {
        return Err("--zed requires an absolute path to the trusted zed executable".into());
    }
    let status = Command::new(exe)
        .current_dir(root)
        .args([
            "validate",
            "--manifest",
            ".zpkg.toml",
            "--lock",
            ".zpkg.lock",
            "--require-lock",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map_err(err)?;
    if !status.success() {
        return Err(format!("zed validate failed ({status})"));
    }
    Ok(())
}
// Guard against replacing an already locked Zed release under the same identity.
// This compares adjacent reviewed locks, not the registry's entire history.
fn check_transition(previous: &[u8], next: &str) -> Result<()> {
    let old = super::parse(previous)?;
    let header = old.get("lock").ok_or("invalid prior lock")?;
    if header.get("uses").is_none() {
        return Ok(());
    }
    let new = super::parse(next.as_bytes())?;
    if new["lock"].get("uses") != header.get("uses") {
        return Err("cannot silently remove the Zed binding".into());
    }
    let releases =
        |lock: &toml::Value| -> Result<std::collections::BTreeMap<(String, String), String>> {
            let mut map = std::collections::BTreeMap::new();
            if let Some(entries) = lock.get("package") {
                for p in entries.as_array().ok_or("invalid package list")? {
                    let key = (
                        super::field(p, "name")?.to_owned(),
                        super::field(p, "version")?.to_owned(),
                    );
                    if map
                        .insert(key, super::field(p, "tree_sha256")?.to_owned())
                        .is_some()
                    {
                        return Err("duplicate release".into());
                    }
                }
            }
            Ok(map)
        };
    let pins = releases(&old)?;
    for ((name, version), digest) in releases(&new)? {
        if pins
            .get(&(name.clone(), version.clone()))
            .is_some_and(|old| *old != digest)
        {
            return Err(format!(
                "E_PACKAGE_DIGEST: {name}@{version} already locked with different content"
            ));
        }
    }
    Ok(())
}

/// Restore a Zed selection or publish a vendor-only lock. No registry access.
/// Existing locks are never refreshed implicitly.
pub fn install(root: &Path, args: &[String]) -> Result<String> {
    let mut locked = false;
    let mut refresh = false;
    let mut zed = None;
    let mut policy = None;
    let mut cache = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--offline" => (),
            "--trust" if policy.is_none() => {
                let path = Path::new(it.next().ok_or("missing policy path")?);
                if !path.is_absolute() {
                    return Err("expected absolute trust path".into());
                }
                policy = Some(super::parse(&read(path)?)?);
            }
            "--archive-store" if cache.is_none() => {
                let path = Path::new(it.next().ok_or("missing archive store path")?);
                if !path.is_absolute() || !fs::symlink_metadata(path).map_err(err)?.is_dir() {
                    return Err("expected existing absolute archive store directory".into());
                }
                cache = Some(path);
            }
            "--locked" | "--frozen" => locked = true,
            "--refresh" => refresh = true,
            "--zed" if zed.is_none() => {
                zed = Some(Path::new(it.next().ok_or("missing --zed executable")?))
            }
            _ => return Err(format!("unknown install argument {arg}")),
        }
    }
    if refresh && locked {
        return Err("cannot refresh a locked installation".into());
    }
    let root = root.canonicalize().map_err(err)?;
    let lock = root.join(".atto.lock");
    let state = dir(&root, ".atto")?;
    let guard = state.join("install.lock");
    if let Ok(meta) = fs::symlink_metadata(&guard) {
        if !meta.is_file() {
            return Err("invalid install guard".into());
        }
    }
    let writer = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(guard)
        .map_err(err)?;
    writer.lock().map_err(err)?;
    let prior = optional(&lock)?;
    if locked && prior.is_none() {
        return Err("missing .atto.lock".into());
    }
    let manager = optional(&root.join(".zpkg.lock"))?;
    let mut command = "print";
    let mut store = None;
    if let Some(bytes) = manager.as_deref() {
        let manifest = read(&root.join(".zpkg.toml"))?;
        super::zed::covers(&manifest, bytes)?;
        if let Some(exe) = zed {
            validate(&root, exe)?;
            if read(&root.join(".zpkg.toml"))? != manifest
                || optional(&root.join(".zpkg.lock"))? != manager
            {
                return Err("Zed inputs changed during validation".into());
            }
        }
        if (prior.is_none() || refresh) && zed.is_none() && policy.is_none() {
            return Err("new Zed installations require --zed or --trust".into());
        }
        command = "project";
        store = Some(dir(&state, "objects")?);
    } else if zed.is_some()
        || policy.is_some()
        || cache.is_some()
        || optional(&root.join(".zpkg.toml"))?.is_some()
    {
        return Err("missing .zpkg.lock".into());
    }
    if prior.is_some() && !refresh {
        let check = run(&root, &["check".into()]);
        if (check.is_ok() && policy.is_none() && cache.is_none()) || manager.is_none() {
            return check;
        }
        // Restore only the exact manager bytes previously approved by the lock.
        let sum = sha2::Sha256::digest(manager.as_deref().ok_or("missing manager")?);
        let expected = format!("{sum:x}");
        let old = super::parse(prior.as_deref().ok_or("missing lock")?)?;
        let header = old.get("lock").ok_or("missing lock header")?;
        if super::field(header, "uses")? != ".zpkg.lock"
            || super::field(header, "uses_sha256")? != expected
        {
            return check;
        }
    }
    let (candidate, _) = resolve(
        &root,
        &[command.into()],
        super::Inputs {
            store: store.as_deref(),
            cache,
            policy: policy.as_ref(),
            restoring: prior.is_some() && !refresh,
        },
    )?;
    if prior.is_some() && !refresh {
        if prior.as_deref() != Some(candidate.as_bytes()) {
            return Err("existing lock differs from restored graph".into());
        }
        return run(&root, &["check".into()]);
    }
    if let Some(old) = &prior {
        check_transition(old, &candidate)?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(&root).map_err(err)?;
    tmp.write_all(candidate.as_bytes()).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    if optional(&lock)? != prior || optional(&root.join(".zpkg.lock"))? != manager {
        return Err("input changed before commit".into());
    }
    tmp.persist(&lock).map_err(|e| err(e.error))?;
    #[cfg(unix)]
    File::open(&root)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("lock committed, directory sync failed: {e}"))?;
    Ok("published .atto.lock\n".into())
}
