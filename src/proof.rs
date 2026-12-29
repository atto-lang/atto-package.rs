//! Consumer-driven APB0 model replay. Only the supplied verifier is executed.
use super::{archive_tree, field, identity, parse, read, resolve, zed, Inputs, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::{Command, Stdio},
};

/// Match a trusted immutable APB0 snapshot to the verified project before
/// requesting replay. Every package row must explicitly declare its edges.
pub fn verify_receipts(root: &Path, args: &[String]) -> Result<String> {
    let [checker, snapshot, bundle, epoch, target] = args else {
        return Err(
            "usage: verify-receipts /absolute/verifier SNAPSHOT BUNDLE EPOCH TARGET".into(),
        );
    };
    let checker = Path::new(checker);
    if !checker.is_absolute() || !fs::symlink_metadata(checker).is_ok_and(|m| m.is_file()) {
        return Err("expected absolute trusted verifier executable".into());
    }
    let snapshot = Path::new(snapshot);
    if epoch.parse::<u32>().map(|v| v.to_string()).as_ref() != Ok(epoch)
        || target.is_empty()
        || target.starts_with('-')
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid policy epoch or target".into());
    }
    let (_, graph) = resolve(root, &["check".into()], Inputs::default())?;
    let lock = read(&root.join(".zpkg.lock"))?;
    if read(&snapshot.join(".zpkg.lock"))? != lock {
        return Err("proof lock differs from project".into());
    }
    let selection = zed::selection(&lock)?;
    let count = selection.packages.len();
    if count > 32 || graph.pins.len() != count || graph.seen.len() != count + 1 {
        return Err("expected 1..32 locked packages without live path dependencies".into());
    }
    let plan =
        String::from_utf8(read(&snapshot.join("consumer.plan"))?).map_err(|_| "plan encoding")?;
    let mut ids = Vec::<String>::new();
    let mut seen = BTreeSet::new();
    for (i, line) in plan.lines().enumerate() {
        let row: Vec<_> = line.split(' ').collect();
        if row.len() != 7 || i >= count || !seen.insert(row[0]) {
            return Err("expected unique proof rows with explicit dependencies".into());
        }
        let (org, n) = row[0].split_once('/').ok_or("expected Zed coordinate")?;
        let pin = selection
            .find(org, n)
            .ok_or("proof package missing from lock")?;
        let bytes = read(&snapshot.join(format!("{i}.tar.gz")))?;
        if pin.size != bytes.len() as u64 || format!("{:x}", Sha256::digest(&bytes)) != pin.sha256 {
            return Err("proof archive mismatch".into());
        }
        let (tree, manifest) = archive_tree(&bytes, None)?;
        let m = parse(&manifest)?;
        let id = identity(&m)?;
        let name = field(&m["package"], "name")?;
        if pin.version != field(&m["package"], "version")?
            || graph.pins.get(name).is_none_or(|(_, sha)| sha != &tree)
            || ids.contains(&id)
        {
            return Err("proof package does not match locked Atto tree".into());
        }
        let edges = graph.edges.get(&id).ok_or("unlocked proof node")?;
        let mut deps: Vec<usize> = edges
            .iter()
            .map(|d| {
                ids.iter()
                    .position(|prior| prior == d)
                    .ok_or("proof order is not dependencies first")
            })
            .collect::<std::result::Result<_, _>>()?;
        deps.sort_unstable();
        let expected = if deps.is_empty() {
            "-".into()
        } else {
            deps.iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        };
        if row[6] != expected {
            return Err(format!("proof dependency mismatch for {id}"));
        }
        ids.push(id);
    }
    if ids.len() != count {
        return Err("incomplete proof graph".into());
    }
    let result = Command::new(checker)
        .arg(snapshot)
        .args([bundle, epoch, target])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let ok = format!("HOST_MODEL disjoint-bytes-v0 nodes={count}\n");
    if !result.status.success() || result.stdout != ok.as_bytes() || !result.stderr.is_empty() {
        return Err("APB0 replay rejected or unexpected verifier output".into());
    }
    Ok(ok)
}
