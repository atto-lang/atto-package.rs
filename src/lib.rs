//! Offline Atto dependency graphs for trusted, stable project directories.
mod scalar;
pub use scalar::compile_pinned;
mod proof;
pub use proof::verify_receipts;
mod artifact;
pub use artifact::verify_binary;
mod plan;
pub use plan::build_plan;
mod install;
mod zed;
pub use install::install;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use toml::Value;
type Result<T> = std::result::Result<T, String>;
const MANIFEST: &str = ".atto.pkg.toml";
const LIMIT: usize = 65536;

fn read(p: &Path) -> Result<Vec<u8>> {
    let io = |e| format!("{}: {e}", p.display());
    if !fs::symlink_metadata(p).map_err(io)?.is_file() {
        return Err(format!("expected regular file {}", p.display()));
    }
    let mut data = Vec::new();
    fs::File::open(p)
        .map_err(io)?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(io)?;
    if data.len() > LIMIT {
        return Err(format!("{} exceeds 64 KiB", p.display()));
    }
    Ok(data)
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
fn directory(root: &Path, path: &str, local: bool) -> Result<PathBuf> {
    let mut dir = root.to_owned();
    for part in path.split('/') {
        if local && part == "." {
            continue;
        }
        if local && part == ".." {
            if !dir.pop() {
                return Err("path above filesystem root".into());
            }
            continue;
        }
        if !component(part)
            || !fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .any(|e| e.is_ok_and(|v| v.file_name() == part))
        {
            return Err(format!("invalid or absent folder {path}"));
        }
        dir.push(part);
        if !fs::symlink_metadata(&dir)
            .map_err(|e| e.to_string())?
            .is_dir()
        {
            return Err(format!("not a plain directory {path}"));
        }
    }
    Ok(dir)
}
fn tree(root: &Path) -> Result<(String, Vec<u8>)> {
    let mut files = BTreeMap::new();
    let mut dirs = vec![String::new()];
    let mut manifest = None;
    let mut count = 0;
    while let Some(prefix) = dirs.pop() {
        for e in fs::read_dir(root.join(&prefix)).map_err(|e| e.to_string())? {
            count += 1;
            let e = e.map_err(|e| e.to_string())?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| "invalid file name")?;
            let path = format!("{prefix}{name}");
            if !component(&name) || path.len() > 255 || count > 4096 {
                return Err("invalid tree path or entry limit exceeded".into());
            }
            if e.file_type().map_err(|e| e.to_string())?.is_dir() {
                dirs.push(format!("{path}/"));
                continue;
            }
            let bytes = read(&e.path())?;
            files.insert(path.clone(), Sha256::digest(&bytes));
            if path == MANIFEST {
                manifest = Some(bytes)
            }
        }
    }
    digest(files, manifest)
}
fn digest(
    files: BTreeMap<String, sha2::digest::Output<Sha256>>,
    manifest: Option<Vec<u8>>,
) -> Result<(String, Vec<u8>)> {
    let mut h = Sha256::new();
    h.update(b"atto-dependency-tree-v1\0");
    h.update((files.len() as u64).to_le_bytes());
    for (path, hash) in files {
        h.update((path.len() as u64).to_le_bytes());
        h.update(path);
        h.update(hash)
    }
    Ok((
        format!("{:x}", h.finalize()),
        manifest.ok_or("E_PACKAGE_MISSING")?,
    ))
}
// Project an already validated Zed selection. Never unpack archives on disk.
fn archive_tree(bytes: &[u8], stage: Option<&Path>) -> Result<(String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut decoder = flate2::bufread::GzDecoder::new(bytes);
    let max = 8 * 1024 * 1024;
    decoder
        .by_ref()
        .take(max + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > max || !decoder.into_inner().is_empty() {
        return Err("oversize or trailing gzip data".into());
    }
    let mut archive = tar::Archive::new(raw.as_slice());
    let mut files = BTreeMap::new();
    let mut manifest = None;
    let mut seen = BTreeSet::new();
    for item in archive.entries().map_err(|e| e.to_string())?.raw(true) {
        let mut entry = item.map_err(|e| e.to_string())?;
        let kind = entry.header().entry_type();
        let path =
            String::from_utf8(entry.path_bytes().into_owned()).map_err(|_| "invalid tar path")?;
        let path = if kind.is_dir() {
            path.strip_suffix('/').unwrap_or(&path)
        } else {
            &path
        };
        if path.len() > 255
            || !path.split('/').all(component)
            || !seen.insert(path.to_owned())
            || seen.len() > 4096
        {
            return Err("invalid or duplicate archive path".into());
        }
        if kind.is_dir() && entry.size() == 0 {
            continue;
        }
        if !kind.is_file() || entry.size() > LIMIT as u64 {
            return Err("unsupported archive entry".into());
        }
        let mut data = vec![];
        entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
        if data.len() as u64 != entry.size() {
            return Err("truncated archive entry".into());
        }
        if let Some(stage) = stage {
            install::stage_file(stage, path, &data)?;
        }
        files.insert(path.to_owned(), Sha256::digest(&data));
        if path == MANIFEST {
            manifest = Some(data)
        }
    }
    let rest = archive.into_inner();
    if rest.len() < 512 || rest.iter().any(|b| *b != 0) {
        return Err("missing tar terminator or trailing data".into());
    }
    digest(files, manifest)
}
#[derive(Clone, Copy, Default)]
struct Inputs<'a> {
    store: Option<&'a Path>,
    cache: Option<&'a Path>,
    policy: Option<&'a Value>,
    restoring: bool,
}
fn project(
    root: &Path,
    bytes: &[u8],
    inputs: Inputs<'_>,
) -> Result<BTreeMap<String, (String, String)>> {
    let store = inputs.store;
    let lock = zed::selection(bytes)?;
    let mut pins = BTreeMap::new();
    for p in &lock.packages {
        if p.format.extension() != "tar.gz" {
            return Err("unsupported archive format".into());
        }
        let data = zed::archive(root, p, inputs.cache)?;
        let stage = store
            .map(tempfile::tempdir_in)
            .transpose()
            .map_err(|e| e.to_string())?;
        let (digest, manifest) = archive_tree(&data, stage.as_ref().map(|s| s.path()))?;
        let m = parse(&manifest)?;
        let id = identity(&m)?;
        let n = field(&m["package"], "name")?;
        if p.version != field(&m["package"], "version")? || pins.contains_key(n) {
            return Err(format!("version mismatch or duplicate Atto identity {id}"));
        }
        if let Some(policy) = inputs.policy {
            zed::verify(policy, root, n, p, inputs.restoring)?
        }
        if let Some(dir) = inputs.cache {
            zed::cache(dir, p, &data)?
        }
        let folder = if let (Some(store), Some(stage)) = (store, stage) {
            install::publish_object(store, stage, &digest)?
        } else {
            format!("vendor/{}", &n[1..])
        };
        pins.insert(n.into(), (folder, digest));
    }
    Ok(pins)
}

fn name(s: &str) -> bool {
    s.strip_prefix('@').is_some_and(|n| {
        n.split('.').count() == 3
            && n.split('.').all(|p| {
                (1..=64).contains(&p.len())
                    && p.as_bytes()[0].is_ascii_alphanumeric()
                    && p.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
            })
    })
}
fn version(v: &str) -> bool {
    v.split('.').count() == 3
        && v.split('.').all(|p| {
            !p.is_empty()
                && (p == "0" || !p.starts_with('0'))
                && p.bytes().all(|b| b.is_ascii_digit())
        })
}
fn parse(b: &[u8]) -> Result<Value> {
    std::str::from_utf8(b)
        .map_err(|_| "invalid UTF-8")?
        .parse()
        .map_err(|e| format!("invalid TOML: {e}"))
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or invalid {k}"))
}
fn identity(m: &Value) -> Result<String> {
    let p = m.get("package").ok_or("missing [package]")?;
    let (n, v) = (field(p, "name")?, field(p, "version")?);
    if !name(n) || !version(v) {
        return Err("E_PACKAGE_MANIFEST: invalid identity".into());
    }
    Ok(format!("{n}@{v}"))
}
#[derive(Default)]
struct Graph {
    pins: BTreeMap<String, (String, String)>,
    seen: BTreeMap<String, (String, PathBuf, bool)>,
    active: BTreeSet<String>,
    edges: BTreeMap<String, Vec<String>>,
    records: BTreeMap<String, String>,
    order: Vec<String>,
    require_pins: bool,
}
impl Graph {
    fn visit(
        &mut self,
        root: &Path,
        dir: &Path,
        m: &Value,
        pin: Option<(&str, &str)>,
    ) -> Result<String> {
        let id = identity(m)?;
        let n = field(&m["package"], "name")?;
        if self.active.contains(n) {
            return Err(format!("E_PACKAGE_CYCLE: {id}"));
        }
        let item = (id.clone(), dir.to_owned(), pin.is_some());
        if let Some(old) = self.seen.get(n) {
            if old != &item {
                return Err(format!("E_PACKAGE_CONFLICT: {old:?} vs {item:?}"));
            }
            return Ok(id);
        }
        if self.seen.len() >= 512 || self.active.len() >= 64 {
            return Err("graph limit exceeded".into());
        }
        self.seen.insert(n.into(), item);
        self.active.insert(n.into());
        let mut deps = vec![];
        if let Some(table) = m.get("dependencies") {
            for (key, d) in table.as_table().ok_or("E_PACKAGE_MANIFEST: dependencies")? {
                if !name(key) {
                    return Err(format!("E_PACKAGE_MANIFEST: {key}"));
                }
                let (path, ver) = if let Some(s) = d.as_str() {
                    (None, Some(s))
                } else {
                    let t = d.as_table().ok_or("invalid dependency")?;
                    if t.iter()
                        .any(|(k, v)| !matches!(k.as_str(), "path" | "version") || !v.is_str())
                    {
                        return Err("invalid dependency field".into());
                    }
                    (
                        d.get("path").and_then(Value::as_str),
                        d.get("version").and_then(Value::as_str),
                    )
                };
                if ver.is_some_and(|v| !version(v)) {
                    return Err(format!("E_PACKAGE_MANIFEST: {key} needs an exact version"));
                }
                let dep = if let Some(path) = path {
                    if pin.is_some() {
                        return Err(format!("E_PACKAGE_LOCK: path inside {id}"));
                    }
                    let child = directory(dir, path, true)?;
                    let manifest = parse(&read(&child.join(MANIFEST))?)?;
                    let actual = identity(&manifest)?;
                    if field(&manifest["package"], "name")? != key
                        || ver.is_some_and(|v| actual != format!("{key}@{v}"))
                    {
                        return Err(format!(
                            "E_PACKAGE_IDENTITY: {id} requested {key}, found {actual}"
                        ));
                    }
                    self.visit(root, &child, &manifest, None)?
                } else {
                    let want = format!("{key}@{}", ver.ok_or("missing version")?);
                    if let Some((existing, _, true)) = self.seen.get(key) {
                        if existing != &want {
                            return Err(format!("E_PACKAGE_CONFLICT: {id} wants {want}, already selected {existing}"));
                        }
                        if self.active.contains(key) {
                            return Err(format!("E_PACKAGE_CYCLE: {want}"));
                        }
                        existing.clone()
                    } else {
                        let (folder, expected) = match self.pins.get(key) {
                            Some(pair) => pair.clone(),
                            None if !self.require_pins => {
                                (format!("vendor/{}", &key[1..]), String::new())
                            }
                            None => return Err(format!("E_PACKAGE_LOCK: {id} requires {want}")),
                        };
                        let child = directory(root, &folder, false)?;
                        let (digest, bytes) = tree(&child)?;
                        if self.require_pins && digest != expected {
                            return Err(format!("E_PACKAGE_DIGEST: {want}"));
                        }
                        let manifest = parse(&bytes)?;
                        let actual = identity(&manifest)?;
                        if actual != want {
                            return Err(format!(
                                "E_PACKAGE_IDENTITY: {id} requested {want}, found {actual}"
                            ));
                        }
                        self.visit(root, &child, &manifest, Some((&folder, &digest)))?
                    }
                };
                deps.push(dep)
            }
        }
        deps.sort();
        if let Some((folder, digest)) = pin {
            let v = field(&m["package"], "version")?;
            let edges = deps.join(",");
            self.records.insert(
                n.into(),
                format!(
                    r#"
[[package]]
name = "{n}"
version = "{v}"
source = "vendor:{folder}"
tree_sha256 = "{digest}"
deps = "{edges}"
"#
                ),
            );
        }
        self.edges.insert(id.clone(), deps);
        self.active.remove(n);
        self.order.push(id.clone());
        Ok(id)
    }
    fn why(&self, root: String, target: &str) -> Result<String> {
        let mut q = VecDeque::from([(root.clone(), root)]);
        let mut seen = BTreeSet::new();
        while let Some((id, path)) = q.pop_front() {
            if id.rsplit_once('@').is_some_and(|(n, _)| n == target) {
                return Ok(format!("{path}\n"));
            }
            for dep in &self.edges[&id] {
                if seen.insert(dep.clone()) {
                    q.push_back((dep.clone(), format!("{path} -> {dep}")))
                }
            }
        }
        Err(format!("unreachable {target}"))
    }
}
/// Read-only graph inspection and candidate generation.
pub fn run(root: &Path, args: &[String]) -> Result<String> {
    resolve(root, args, Inputs::default()).map(|(output, _)| output)
}
fn resolve(root: &Path, args: &[String], inputs: Inputs<'_>) -> Result<(String, Graph)> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mode = args.first().map(String::as_str).unwrap_or("");
    if !matches!(
        (mode, args.len()),
        ("project" | "print" | "check" | "deps", 1) | ("why", 2)
    ) {
        return Err("usage: lock project|print|check|deps|why NAME".into());
    }
    let mut g = Graph {
        require_pins: mode != "print",
        ..Graph::default()
    };
    let verify_lock = matches!(mode, "check" | "deps" | "why");
    let mut old = vec![];
    if verify_lock {
        old = read(&root.join(".atto.lock"))?;
        let lock = parse(&old)?;
        if let Some(entries) = lock.get("package") {
            for entry in entries.as_array().ok_or("invalid packages")? {
                let key = field(entry, "name")?;
                let folder = field(entry, "source")?
                    .strip_prefix("vendor:")
                    .ok_or("E_PACKAGE_LOCK: vendor first")?;
                if g.pins
                    .insert(
                        key.into(),
                        (folder.into(), field(entry, "tree_sha256")?.into()),
                    )
                    .is_some()
                {
                    return Err(format!("E_PACKAGE_LOCK: duplicate {key}"));
                }
            }
        }
    }
    let z = root.join(".zpkg.lock");
    let mut header = String::new();
    let mut binding = String::new();
    match fs::symlink_metadata(&z) {
        Ok(_) => {
            if !g.require_pins {
                return Err(
                    "print requires a vendor-only project. Use project with validated Zed inputs"
                        .into(),
                );
            }
            let manager = read(&z)?;
            if mode == "project" {
                g.pins = project(&root, &manager, inputs)?;
            }
            header = " from .zpkg.lock".into();
            binding = format!(
                "uses = \".zpkg.lock\"\nuses_sha256 = \"{:x}\"\n",
                Sha256::digest(manager)
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    let m = parse(&read(&root.join(MANIFEST))?)?;
    let id = identity(&m)?;
    let mut out=format!("# .atto.lock v1: generated{header}; do not edit by hand\n[lock]\nversion = \"1\"\nroot = \"{id}\"\noffline = \"true\"\n{binding}");
    if mode == "project" && binding.is_empty() {
        return Err("missing .zpkg.lock".into());
    }
    if verify_lock && !old.starts_with(out.as_bytes()) {
        return Err("E_PACKAGE_LOCK: noncanonical header, stale root or manager binding".into());
    }
    g.visit(&root, &root, &m, None)?;
    for record in g.records.values() {
        out.push_str(record)
    }
    if out.len() > LIMIT {
        return Err("lock exceeds 64 KiB".into());
    }
    if mode == "project" && g.records.len() != g.pins.len() {
        return Err("unreachable Zed selection".into());
    }
    if verify_lock && out.as_bytes() != old {
        return Err("E_PACKAGE_LOCK: stale or noncanonical .atto.lock".into());
    }
    let output = match mode {
        "why" => g.why(id, &args[1]),
        "deps" => Ok(format!("{}\n", g.order.join("\n"))),
        "check" => Ok(format!("verified {} vendored packages\n", g.records.len())),
        _ => Ok(out),
    }?;
    Ok((output, g))
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Project(PathBuf);
    impl Drop for Project {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap()
        }
    }
    impl Project {
        fn new() -> Self {
            static ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "atto-lock-{}-{}",
                std::process::id(),
                ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            let p = Self(dir);
            p.pkg(".", "app", "\"@test.pkg.a\"='1.0.0'");
            p.pkg(
                "vendor/test.pkg.a",
                "a",
                "\"@test.pkg.b\"={version='1.0.0'}",
            );
            p.pkg("vendor/test.pkg.b", "b", "");
            p
        }
        fn put(&self, path: &str, b: impl AsRef<[u8]>) {
            let file = self.0.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b).unwrap()
        }
        fn pkg(&self, dir: &str, n: &str, d: &str) {
            self.put(
                &format!("{dir}/{MANIFEST}"),
                format!("[package]\nname='@test.pkg.{n}'\nversion='1.0.0'\n[dependencies]\n{d}\n"),
            )
        }
        fn cmd(&self, s: &str) -> Result<String> {
            run(
                &self.0,
                &s.split_whitespace().map(String::from).collect::<Vec<_>>(),
            )
        }
        fn lock(&self) -> String {
            let l = self.cmd("print").unwrap();
            self.put(".atto.lock", &l);
            l
        }
    }
    #[test]
    fn spec_vector() {
        let p = Project::new();
        p.put("vector/src/lib.atto", "pub fnc one(): int { return 1; }\n");
        p.put(
            "vector/.atto.pkg.toml",
            "[package]\nname = \"@acme.net.http\"\nversion = \"1.4.2\"\n",
        );
        p.put("vector/src-x.atto", "");
        assert_eq!(
            tree(&p.0.join("vector")).unwrap().0,
            "481337c02a05e8341659756ad8c6ef7bb9dfa7a4e656a426ccab4bb5bef7f555"
        )
    }
    #[test]
    fn transitive() {
        let p = Project::new();
        let l = p.lock();
        assert_eq!(l, p.cmd("print").unwrap());
        assert_eq!(
            p.cmd("deps").unwrap(),
            "@test.pkg.b@1.0.0\n@test.pkg.a@1.0.0\n@test.pkg.app@1.0.0\n"
        );
        assert_eq!(
            p.cmd("why @test.pkg.b").unwrap(),
            "@test.pkg.app@1.0.0 -> @test.pkg.a@1.0.0 -> @test.pkg.b@1.0.0\n"
        );
        assert!(p.cmd("why @test.pkg.c").is_err());
    }
    #[test]
    fn path_to_locked() {
        let p = Project::new();
        p.pkg(".", "app", "\"@test.pkg.local\"={path='./local'}");
        p.pkg("local", "local", "\"@test.pkg.b\"='1.0.0'");
        let l = p.lock();
        assert!(!l.contains("local"));
        assert!(p.cmd("check").is_ok());
        p.pkg("local", "local", "");
        assert!(p.cmd("check").is_err())
    }
    #[test]
    fn tamper_before_parse() {
        let p = Project::new();
        p.lock();
        p.put("vendor/test.pkg.b/.atto.pkg.toml", "[");
        assert!(p.cmd("check").unwrap_err().contains("E_PACKAGE_DIGEST"))
    }
    #[test]
    fn extra_file() {
        let p = Project::new();
        p.lock();
        p.put("vendor/test.pkg.b/new", "");
        assert!(p.cmd("check").is_err())
    }
    #[test]
    fn manager_binding() {
        let p = Project::new();
        let l = p.lock();
        p.put(".zpkg.lock", b"opaque\0bytes");
        assert!(p.cmd("check").is_err());
        assert!(p.cmd("print").is_err());
        let bound = l
            .replace("generated;", "generated from .zpkg.lock;")
            .replace(
                "offline = \"true\"\n",
                &format!(
                    "offline = \"true\"\nuses = \".zpkg.lock\"\nuses_sha256 = \"{:x}\"\n",
                    Sha256::digest(b"opaque\0bytes")
                ),
            );
        p.put(".atto.lock", bound);
        p.cmd("check").unwrap();
        p.put(".zpkg.lock", "changed");
        assert!(p.cmd("check").is_err())
    }
    #[test]
    fn stale() {
        let p = Project::new();
        let l = p.lock();
        for bad in [
            l.replace("deps = \"@test.pkg.b@1.0.0\"", "deps = \"\""),
            l.replace('\n', "\r\n"),
            l.replace("vendor/test.pkg.a", "../test.pkg.a"),
            l.replace("@test.pkg.app", "@test.pkg.other"),
            l.replace("vendor:", "registry:"),
        ] {
            p.put(".atto.lock", bad);
            assert!(p.cmd("check").is_err())
        }
    }
    #[test]
    fn cycle() {
        let p = Project::new();
        p.pkg("vendor/test.pkg.b", "b", "\"@test.pkg.a\"='1.0.0'");
        assert!(p.cmd("print").unwrap_err().contains("CYCLE"))
    }
    #[test]
    fn conflict() {
        let p = Project::new();
        p.pkg(
            ".",
            "app",
            "\"@test.pkg.a\"='1.0.0'\n\"@test.pkg.b\"='2.0.0'",
        );
        assert!(p.cmd("print").unwrap_err().contains("CONFLICT"))
    }
    #[test]
    fn invalid() {
        let p = Project::new();
        for x in [
            "'^1.0.0'",
            "'01.0.0'",
            "{version='1.0.0',unknown=1}",
            "{path=42}",
            "{}",
        ] {
            p.pkg(".", "app", &format!("\"@test.pkg.a\"={x}"));
            assert!(p.cmd("print").is_err())
        }
        p.pkg(".", "app", "\"@test.pkg.a\"='1.0.0'");
        p.pkg(
            "vendor/test.pkg.a",
            "a",
            "\"@test.pkg.b\"={path='../test.pkg.b'}",
        );
        assert!(p.cmd("print").is_err())
    }
    #[cfg(unix)]
    #[test]
    fn symlink() {
        let p = Project::new();
        p.lock();
        std::os::unix::fs::symlink(MANIFEST, p.0.join("vendor/test.pkg.a/link")).unwrap();
        assert!(p.cmd("check").is_err())
    }
    #[test]
    fn chain() {
        let p = Project::new();
        for i in 0..64 {
            let path = if i == 0 {
                ".".into()
            } else {
                format!("vendor/test.pkg.p{i}")
            };
            let edge = if i == 63 {
                String::new()
            } else {
                format!("\"@test.pkg.p{}\"='1.0.0'", i + 1)
            };
            p.pkg(&path, &format!("p{i}"), &edge)
        }
        p.lock();
        p.cmd("check").unwrap();
    }
    fn zed(p: &Project) -> String {
        let mut z = String::from("version=1\n");
        for n in ["a", "b"] {
            let data = fs::read(p.0.join(format!("vendor/test.pkg.{n}/{MANIFEST}"))).unwrap();
            let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
                vec![],
                flate2::Compression::default(),
            ));
            let mut h = tar::Header::new_ustar();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, MANIFEST, data.as_slice()).unwrap();
            let bytes = tar.into_inner().unwrap().finish().unwrap();
            let hash = format!("{:x}", Sha256::digest(&bytes));
            z.push_str(&format!(
                r#"[[package]]
org="test"
name="{n}"
version="1.0.0"
source="https://registry.example.org"
vcs_tag="v1.0.0"
vcs_commit="artifact-sha256:{hash}"
format="tar.gz"
sha256="{hash}"
size={}
"#,
                bytes.len()
            ));
            p.put(&format!("archives/{hash}.tar.gz"), bytes)
        }
        p.put(".zpkg.lock", &z);
        z
    }
    #[test]
    fn projection() {
        let p = Project::new();
        zed(&p);
        let lock = p.cmd("project").unwrap();
        p.put(".atto.lock", lock);
        p.cmd("check").unwrap();
        p.put("vendor/test.pkg.b/extra", "extra");
        assert!(p.cmd("project").unwrap_err().contains("E_PACKAGE_DIGEST"));
    }
    #[test]
    fn archive_tamper() {
        let p = Project::new();
        zed(&p);
        let file = fs::read_dir(p.0.join("archives"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut data = fs::read(&file).unwrap();
        data[5] ^= 1;
        fs::write(file, data).unwrap();
        assert!(p.cmd("project").unwrap_err().contains("archive mismatch"));
    }
    #[test]
    fn manager_mismatch() {
        let p = Project::new();
        let z = zed(&p);
        for bad in [
            z.replace("tar.gz", "zip"),
            z.replace("1.0.0", "2.0.0"),
            z.replace("version=1", "version=2"),
            z.replace("name=\"b\"", "name=\"a\""),
        ] {
            p.put(".zpkg.lock", bad);
            assert!(p.cmd("project").is_err())
        }
        p.put(".zpkg.lock", z);
        p.pkg(".", "app", "");
        assert!(p.cmd("project").unwrap_err().contains("unreachable"))
    }
    #[test]
    fn frozen_and_atomic_refresh() {
        let p = Project::new();
        assert!(install(&p.0, &["--frozen".into()]).is_err());
        install(&p.0, &[]).unwrap();
        let lock = fs::read(p.0.join(".atto.lock")).unwrap();
        p.put("vendor/test.pkg.a/new", "data");
        assert!(install(&p.0, &[]).is_err());
        assert!(install(&p.0, &["--locked".into(), "--refresh".into()]).is_err());
        assert_eq!(fs::read(p.0.join(".atto.lock")).unwrap(), lock);
        install(&p.0, &["--refresh".into()]).unwrap();
        p.cmd("check").unwrap();
    }
    #[test]
    fn concurrent_install() {
        let p = Project::new();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| install(&p.0, &[]).unwrap());
            }
        });
        assert_eq!(
            fs::read_to_string(p.0.join(".atto.lock")).unwrap(),
            p.cmd("print").unwrap()
        );
    }
    #[cfg(unix)]
    fn validator(p: &Project) -> Vec<String> {
        use std::os::unix::fs::PermissionsExt;
        p.put(".zpkg.toml", "[package]\norg='test'\nname='app'\nversion='1.0.0'\n[package.repository]\nvcs='git'\nurl='https://github.com/test/app'\n[dependencies]\n'test/a'='1.0.0'\n");
        p.put("fake-zed","#!/bin/sh\ntest \"$*\" = 'validate --manifest .zpkg.toml --lock .zpkg.lock --require-lock' && test ! -e reject\n");
        let exe = p.0.join("fake-zed");
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        vec!["--zed".into(), exe.display().to_string()]
    }
    #[test]
    #[cfg(unix)]
    fn install_restore_and_denial() {
        let p = Project::new();
        zed(&p);
        let args = validator(&p);
        assert!(install(&p.0, &[]).is_err());
        fs::rename(p.0.join("vendor"), p.0.join("old")).unwrap();
        p.put("reject", "");
        assert!(install(&p.0, &args).is_err());
        assert!(!p.0.join(".atto.lock").exists());
        fs::remove_file(p.0.join("reject")).unwrap();
        install(&p.0, &args).unwrap();
        let before = fs::read_to_string(p.0.join(".atto.lock")).unwrap();
        assert!(before.contains("vendor:.atto/objects/"));
        fs::rename(p.0.join(".atto/objects"), p.0.join("previous")).unwrap();
        install(&p.0, &["--frozen".into()]).unwrap();
        assert_eq!(before, fs::read_to_string(p.0.join(".atto.lock")).unwrap());
        p.cmd("check").unwrap();
        p.put("reject", "");
        let mut refresh = args;
        refresh.push("--refresh".into());
        assert!(install(&p.0, &refresh).is_err());
        assert_eq!(before, fs::read_to_string(p.0.join(".atto.lock")).unwrap());
    }
    #[test]
    #[cfg(unix)]
    fn cache_corruption_and_failed_update() {
        let p = Project::new();
        zed(&p);
        let mut args = validator(&p);
        install(&p.0, &args).unwrap();
        let before = fs::read(p.0.join(".atto.lock")).unwrap();
        args.push("--refresh".into());
        let entry = fs::read_dir(p.0.join(".atto/objects"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(entry.join("extra"), "").unwrap();
        assert!(install(&p.0, &args).unwrap_err().contains("corrupt cached"));
        assert_eq!(before, fs::read(p.0.join(".atto.lock")).unwrap());
    }
    #[cfg(unix)]
    #[test]
    fn immutable_manager_release() {
        let p = Project::new();
        zed(&p);
        let mut args = validator(&p);
        install(&p.0, &args).unwrap();
        let before = fs::read(p.0.join(".atto.lock")).unwrap();
        p.pkg("vendor/test.pkg.b", "b", "# source republished");
        zed(&p);
        args.push("--refresh".into());
        assert!(install(&p.0, &args).unwrap_err().contains("already locked"));
        assert_eq!(before, fs::read(p.0.join(".atto.lock")).unwrap());
    }
    fn signed_inputs(p: &Project) -> Vec<String> {
        sign_as(p, 23, "testkey")
    }
    fn sign_as(p: &Project, seed: u8, kid: &str) -> Vec<String> {
        use ed25519_dalek::{Signer, SigningKey};
        use zed_interfaces::signing::{
            encode_multibase_base58btc, DetachedSignatureV1, SignedVersionV1, VersionAttestationV1,
            SIGNED_VERSION_SCHEMA_V1,
        };
        let key = SigningKey::from_bytes(&[seed; 32]);
        let public = encode_multibase_base58btc(&key.verifying_key().to_bytes());
        let original = zed(p);
        let mut lock = zed::selection(original.as_bytes()).unwrap();
        let mut policy = String::new();
        for item in &mut lock.packages {
            item.signed_by = Some(kid.into());
            item.signing_key = Some(public.clone());
            let mut metadata = SignedVersionV1 {
                schema: SIGNED_VERSION_SCHEMA_V1.into(),
                payload: VersionAttestationV1 {
                    org: item.org.clone(),
                    name: item.name.clone(),
                    version: item.version.clone(),
                    sha256: item.sha256.clone(),
                    size: item.size,
                    format: item.format,
                    vcs_tag: item.vcs_tag.clone(),
                    vcs_commit: item.vcs_commit.clone().unwrap(),
                    published_at: "2026-12-01T00:00:00Z".into(),
                    mirrors: vec![],
                },
                signatures: vec![],
            };
            let sig = key.sign(&metadata.preimage().unwrap());
            metadata
                .signatures
                .push(DetachedSignatureV1::new(kid, &sig.to_bytes()));
            p.put(
                &format!("archives/{}.signed.toml", item.sha256),
                toml::to_string(&metadata).unwrap(),
            );
            policy+=&format!("[package.'@test.pkg.{}']\ncoordinate='{}'\nregistry='{}'\nkey_id='{kid}'\npublic_key='{public}'\n",item.name,item.full_name(),item.source);
        }
        p.put(".zpkg.lock", lock.to_toml_string().unwrap());
        p.put(".zpkg.toml","[package]\norg='test'\nname='app'\nversion='1.0.0'\n[package.repository]\nvcs='git'\nurl='https://github.com/test/app'\n[dependencies]\n'test/a'='1.0.0'\n");
        p.put("policy.toml", policy);
        vec![
            "--trust".into(),
            p.0.join("policy.toml").display().to_string(),
        ]
    }
    #[test]
    fn verify_authority_on_warm_cache() {
        let p = Project::new();
        let args = signed_inputs(&p);
        install(&p.0, &args).unwrap();
        let before = fs::read(p.0.join(".atto.lock")).unwrap();
        let policy = fs::read_to_string(p.0.join("policy.toml")).unwrap();
        for bad in [
            policy.replace("registry.example", "wrong.example"),
            policy.replace("test/a", "test/c"),
            policy.replace("testkey", "other"),
            policy.replace("public_key='z", "public_key='z1"),
        ] {
            p.put("policy.toml", bad);
            assert!(install(&p.0, &args).is_err())
        }
        p.put("policy.toml", policy);
        let lock = zed::selection(&fs::read(p.0.join(".zpkg.lock")).unwrap()).unwrap();
        let meta =
            p.0.join(format!("archives/{}.signed.toml", lock.packages[1].sha256));
        let original = fs::read_to_string(&meta).unwrap();
        fs::write(&meta, original.replace("2026-12-01", "2026-12-02")).unwrap();
        assert!(install(&p.0, &args)
            .unwrap_err()
            .contains("invalid publisher signature"));
        assert_eq!(before, fs::read(p.0.join(".atto.lock")).unwrap())
    }
    #[test]
    fn archive_reuse() {
        let first = Project::new();
        let second = Project::new();
        let store = tempfile::tempdir().unwrap();
        for p in [&first, &second] {
            let mut args = signed_inputs(p);
            args.extend(["--archive-store".into(), store.path().display().to_string()]);
            if p.0 == second.0 {
                for f in fs::read_dir(p.0.join("archives")).unwrap() {
                    let file = f.unwrap().path();
                    if file.extension().unwrap() == "gz" {
                        fs::remove_file(file).unwrap()
                    }
                }
            }
            install(&p.0, &args).unwrap();
            p.cmd("check").unwrap();
            if p.0 == second.0 {
                let path = fs::read_dir(store.path())
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                fs::write(path, "bad").unwrap();
                assert!(install(&p.0, &args)
                    .unwrap_err()
                    .contains("archive mismatch"))
            }
        }
    }
    #[test]
    fn native_coverage() {
        let p = Project::new();
        signed_inputs(&p);
        let file = p.0.join(".zpkg.toml");
        let good = fs::read_to_string(&file).unwrap();
        fs::write(file, good.replace("'test/a'='1.0.0'", "'test/a'='2.0.0'")).unwrap();
        assert!(install(&p.0, &[])
            .unwrap_err()
            .contains("requirement mismatch"));
        assert!(!p.0.join(".atto.lock").exists())
    }

    #[test]
    fn unknown_manager_extensions_are_rejected() {
        let p = Project::new();
        let lock = zed(&p);
        assert!(zed::selection(format!("metadata='other'\n{lock}").as_bytes()).is_err());
        assert!(zed::selection(format!("{lock}unexpected=1\n").as_bytes()).is_err());
    }

    #[test]
    #[ignore = "requires ATTO_TEST_ZED pointing at a compiled zed-cli"]
    fn external_zed_validation() {
        let p = Project::new();
        let mut args = signed_inputs(&p);
        let exe = std::env::var("ATTO_TEST_ZED").unwrap();
        args.extend(["--zed".into(), exe.clone()]);
        install(&p.0, &args).unwrap();
        p.cmd("check").unwrap();
        let before = fs::read(p.0.join(".atto.lock")).unwrap();
        let path = p.0.join(".zpkg.toml");
        let manifest = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("unsupported_key=1\n{manifest}")).unwrap();
        assert!(install(&p.0, &args)
            .unwrap_err()
            .contains("zed validate failed"));
        assert_eq!(before, fs::read(p.0.join(".atto.lock")).unwrap());
    }
    #[test]
    fn binary_bound_to_source_and_target() {
        use std::io::{Cursor, Write};
        use zed_interfaces::binary_artifact::{
            BinaryArtifactLockV1 as Pin, BinaryArtifactManifestV1 as Descriptor,
        };
        let p = Project::new();
        let args = signed_inputs(&p);
        install(&p.0, &args).unwrap();
        let selection = zed::selection(&fs::read(p.0.join(".zpkg.lock")).unwrap()).unwrap();
        let source = selection.find("test", "a").unwrap();
        let hash = |b: &[u8]| format!("{:x}", Sha256::digest(b));
        let manifest=b"[package]\norg='test'\nname='a'\nversion='1.0.0'\n[package.repository]\nvcs='git'\nurl='https://github.com/test/a'\n[bin]\ntool='bin/tool'\n";
        let tool = b"test data";
        let target = "x86_64-unknown-linux-gnu";
        let descriptor:Descriptor=serde_json::from_value(serde_json::json!({
 "schema":Descriptor::SCHEMA_V1,"package":{"org":"test","name":"a","version":"1.0.0"},
 "platform":{"os":"linux","arch":"x86_64","target":target},
 "package_manifest":".zpkg.toml","expanded_size":manifest.len()+tool.len(),
 "files":[{"path":".zpkg.toml","size":manifest.len(),"sha256":hash(manifest),"executable":false},
 {"path":"bin/tool","size":tool.len(),"sha256":hash(tool),"executable":true}],
 "entrypoints":{"tool":"bin/tool"},
 "source":{"repository":"https://github.com/test/a","vcs_tag":source.vcs_tag,"vcs_commit":source.vcs_commit}
 })).unwrap();
        let json = descriptor.canonical_json_bytes().unwrap();
        let make = |body: &[u8]| {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for (file, data, mode) in [
                ("pkg/.zpkg-binary.json", json.as_slice(), 0o644),
                ("pkg/.zpkg.toml", manifest.as_slice(), 0o644),
                ("pkg/bin/tool", body, 0o755),
            ] {
                zip.start_file(
                    file,
                    zip::write::SimpleFileOptions::default().unix_permissions(mode),
                )
                .unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap().into_inner()
        };
        let archive = make(tool);
        let mut pin = Pin {
            schema: Pin::SCHEMA_V1.into(),
            package: descriptor.package,
            platform: descriptor.platform,
            format: descriptor.format,
            sha256: hash(&archive),
            size: archive.len() as u64,
            descriptor_sha256: hash(&json),
            registry: source.source.clone(),
            download_url: None,
            source: descriptor.source,
            attachments: vec![],
        };
        let check = |target: &str, pin: &Pin, data: &[u8]| {
            p.put("binary.json", serde_json::to_vec(pin).unwrap());
            p.put("tool.zip", data);
            verify_binary(
                &p.0,
                &[
                    target.into(),
                    p.0.join("binary.json").display().to_string(),
                    p.0.join("tool.zip").display().to_string(),
                ],
            )
        };
        check(target, &pin, &archive).unwrap();
        assert!(check("other", &pin, &archive).is_err());
        let changed = make(b"fake data");
        assert!(check(target, &pin, &changed).is_err());
        pin.sha256 = hash(&changed);
        pin.size = changed.len() as u64;
        assert!(check(target, &pin, &changed)
            .unwrap_err()
            .contains("binary file mismatch"));
    }
    #[test]
    fn key_lifecycle() {
        use ed25519_dalek::SigningKey;
        use zed_interfaces::signing::encode_multibase_base58btc;
        let p = Project::new();
        let args = signed_inputs(&p);
        let key = |seed: u8, kid: &str, state: &str| {
            let public = encode_multibase_base58btc(
                &SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes(),
            );
            format!("{{ key_id='{kid}', public_key_multibase='{public}', algorithm='ed25519', state='{state}' }}")
        };
        let policy = |keys: &str| {
            let mut out = String::new();
            for name in ["a", "b"] {
                out+=&format!("[package.'@test.pkg.{name}']\ncoordinate='test/{name}'\nregistry='https://registry.example.org'\nkeys=[{keys}]\n");
            }
            p.put("policy.toml", out)
        };
        let retired = key(23, "testkey", "retired");
        let active = key(44, "next", "active");
        policy(&retired);
        assert!(install(&p.0, &args).is_err());
        policy(&key(23, "testkey", "active"));
        install(&p.0, &args).unwrap();
        let mut refresh = args.clone();
        refresh.push("--refresh".into());
        policy(&format!("{retired},{active}"));
        install(&p.0, &args).unwrap();
        assert!(install(&p.0, &refresh).is_err());
        policy(&key(23, "testkey", "revoked"));
        assert!(install(&p.0, &args).is_err());
        sign_as(&p, 44, "next");
        policy(&format!("{retired},{active}"));
        install(&p.0, &refresh).unwrap();
        let before = fs::read(p.0.join(".atto.lock")).unwrap();
        for duplicate in [key(44, "alias", "revoked"), key(45, "next", "active")] {
            policy(&format!("{active},{duplicate}"));
            assert!(install(&p.0, &args).is_err())
        }
        policy(&key(44, "next", "revoked"));
        assert!(install(&p.0, &args).is_err());
        assert_eq!(before, fs::read(p.0.join(".atto.lock")).unwrap())
    }
}
