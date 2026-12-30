//! Advisory comparisons only. A matching fingerprint cannot authorize code reuse.
use super::{field, parse, read, resolve, Graph, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};
struct Snapshot {
    graph: Graph,
    config: String,
    manager: Option<String>,
    interfaces: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
impl Snapshot {
    fn load(root: &Path, config: &Path) -> Result<Self> {
        let (_, graph) = resolve(root, &["check".into()], super::Inputs::default())?;
        let bytes = read(config)?;
        let settings = parse(&bytes)?;
        for k in [
            "target", "compiler", "backend", "linker", "runtime", "profile", "linkage",
        ] {
            if field(&settings, k)?.trim().is_empty() {
                return Err(format!("empty build field {k}"));
            }
        }
        let mut headers = BTreeMap::new();
        let mut interfaces = BTreeMap::new();
        for (name, (_, path, locked)) in &graph.seen {
            if !locked {
                continue;
            }
            let header = path.join("library.atto.h");
            match fs::symlink_metadata(&header) {
                Ok(_) => {
                    headers.insert(name.clone(), hash(&read(&header)?));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
            let file = path.join("interface.oresi");
            match fs::symlink_metadata(&file) {
                Ok(_) => {
                    let data = read(&file)?;
                    if !data.starts_with(b"ORESI\0\x01") || data.len() == 7 {
                        return Err(format!("unsupported interface header for {name}"));
                    }
                    interfaces.insert(name.clone(), hash(&data));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        }
        let lock = parse(&read(&root.join(".atto.lock"))?)?;
        let manager = lock["lock"]
            .get("uses_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        Ok(Self {
            graph,
            config: hash(&bytes),
            manager,
            interfaces,
            headers,
        })
    }
}
/// Compare verified project directories. Local path packages and the root are
/// always live. Propagate changes even across identical public interfaces because
/// generic bodies, inline dependencies and build effects may still be relevant.
pub fn build_plan(root: &Path, args: &[String]) -> Result<String> {
    let (config, base) = match args {
        [config] => (config, None),
        [config, old, old_config] => (
            config,
            Some(Snapshot::load(Path::new(old), Path::new(old_config))?),
        ),
        _ => {
            return Err(
                "usage: atto-package build-plan CONFIG [BASELINE_DIR BASELINE_CONFIG]".into(),
            )
        }
    };
    let now = Snapshot::load(root, Path::new(config))?;
    let mut changed = BTreeSet::new();
    let mut report = format!("config_sha256 {}\n", now.config);
    for id in &now.graph.order {
        let (name, _) = id.rsplit_once('@').ok_or("invalid package id")?;
        let pin = now.graph.pins.get(name);
        let interface = now.interfaces.get(name);
        let header = now.headers.get(name);
        let reason = match &base {
            _ if pin.is_none() => "RECHECK live project",
            None => "BUILD no baseline",
            Some(old) if old.config != now.config => "BUILD configuration changed",
            Some(old) if old.manager != now.manager => "RECHECK manager binding changed",
            Some(old) if !old.graph.pins.contains_key(name) => "BUILD new dependency",
            Some(old) if old.interfaces.get(name) != interface => "BUILD interface bytes changed",
            Some(old) if old.headers.get(name) != header => "BUILD native header changed",
            Some(old) if old.graph.pins.get(name) != pin => "BUILD tree or location changed",
            Some(_) if now.graph.edges[id].iter().any(|dep| changed.contains(dep)) => {
                "RECHECK dependency changed"
            }
            Some(_) => "UNCHANGED locked inputs",
        };
        if !reason.starts_with("UNCHANGED") {
            changed.insert(id.clone());
        }
        report.push_str(&format!("{id} {reason}"));
        if let Some((_, digest)) = pin {
            report.push_str(&format!(" tree_sha256={digest}"))
        }
        if let Some(digest) = interface {
            report.push_str(&format!(" interface_sha256={digest}"))
        }
        if let Some(digest) = header {
            report.push_str(&format!(" header_sha256={digest}"))
        }
        report.push('\n');
    }
    if let Some(old) = base {
        for n in old.graph.seen.keys() {
            if !now.graph.seen.contains_key(n) {
                report.push_str(&format!("{} REMOVED\n", old.graph.seen[n].0))
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    // Independent encoding of the checked LLVM scalar fixture, no general ABI claim.
    fn fixture(module: &str) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, value: &str) {
            out.extend((value.len() as u32).to_be_bytes());
            out.extend(value.as_bytes())
        }
        let mut out = b"ORESI\0\x01".to_vec();
        for item in [module, "atto-llvm-1", "llvm-aot-v1", "ownership-strict-v1"] {
            field(&mut out, item)
        }
        out.extend(2u32.to_be_bytes());
        for (kind, n, sig) in [(0, module, ""), (1, "value", "():int")] {
            field(&mut out, module);
            out.push(kind);
            field(&mut out, n);
            field(&mut out, sig)
        }
        out
    }
    #[test]
    fn scalar_vectors() {
        assert_eq!(
            hash(&fixture("cart")),
            "953146f806df330f53c6c2eea071f69065ffe667c2bdb85198d86803396a061e"
        );
        assert_eq!(
            hash(&fixture("tax")),
            "de69d621238e49e0fd4b4b76b68afda2c9172afc7136577ff3758bcef9f08c7c"
        );
    }
    fn setup(root: &Path) -> PathBuf {
        for (n, dep) in [("app", "a"), ("a", "b"), ("b", "")] {
            let dir = if n == "app" {
                root.to_owned()
            } else {
                root.join(format!("vendor/test.pkg.{n}"))
            };
            fs::create_dir_all(&dir).unwrap();
            let mut manifest = format!("[package]\nname='@test.pkg.{n}'\nversion='1.0.0'\n");
            if !dep.is_empty() {
                manifest.push_str(&format!("[dependencies]\n'@test.pkg.{dep}'='1.0.0'\n"))
            }
            fs::write(dir.join(".atto.pkg.toml"), manifest).unwrap();
        }
        fs::write(
            root.join("vendor/test.pkg.b/interface.oresi"),
            fixture("cart"),
        )
        .unwrap();
        let cfg = root.join("build.toml");
        fs::write(&cfg,"target='x'\ncompiler='1'\nbackend='llvm'\nlinker='lld'\nruntime='1'\nprofile='release'\nlinkage='static'").unwrap();
        crate::install(root, &[]).unwrap();
        cfg
    }
    #[test]
    fn propagation() {
        let base = tempfile::tempdir().unwrap();
        let new = tempfile::tempdir().unwrap();
        let old = setup(base.path());
        let current = setup(new.path());
        let args = [
            current.display().to_string(),
            base.path().display().to_string(),
            old.display().to_string(),
        ];
        let compare = || build_plan(new.path(), &args);
        assert_eq!(compare().unwrap().matches("UNCHANGED").count(), 2);
        let dep = new.path().join("vendor/test.pkg.b");
        fs::write(dep.join("body.atto"), "change").unwrap();
        assert!(compare().is_err());
        crate::install(new.path(), &["--refresh".into()]).unwrap();
        let report = compare().unwrap();
        assert!(report.contains("BUILD tree"));
        assert!(report.contains("RECHECK dependency changed"));
        fs::write(dep.join("library.atto.h"), "opaque").unwrap();
        crate::install(new.path(), &["--refresh".into()]).unwrap();
        let report = compare().unwrap();
        assert!(report.contains("BUILD native header changed"));
        assert!(report.contains(&format!("header_sha256={}", hash(b"opaque"))));
        fs::write(dep.join("interface.oresi"), fixture("tax")).unwrap();
        crate::install(new.path(), &["--refresh".into()]).unwrap();
        assert!(compare().unwrap().contains("BUILD interface bytes changed"));
        fs::write(
            &current,
            fs::read_to_string(&old).unwrap().replace("llvm", "other"),
        )
        .unwrap();
        assert_eq!(
            compare().unwrap().matches("configuration changed").count(),
            2
        );
    }
}
