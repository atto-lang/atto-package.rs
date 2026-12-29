//! Offline package-dependencies-v1 reference command. Operate on a stable checkout.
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
    checking: bool,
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
                            None if !self.checking => {
                                (format!("vendor/{}", &key[1..]), String::new())
                            }
                            None => return Err(format!("E_PACKAGE_LOCK: {id} requires {want}")),
                        };
                        let child = directory(root, &folder, false)?;
                        let (digest, bytes) = tree(&child)?;
                        if self.checking && digest != expected {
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
fn run(root: &Path, args: &[String]) -> Result<String> {
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let mode = args.first().map(String::as_str).unwrap_or("");
    if !matches!(
        (mode, args.len()),
        ("print" | "check" | "deps", 1) | ("why", 2)
    ) {
        return Err("usage: lock print|check|deps|why NAME".into());
    }
    let mut g = Graph {
        checking: mode != "print",
        ..Graph::default()
    };
    let mut old = vec![];
    if g.checking {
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
            if !g.checking {
                return Err("print requires a vendor-only project. Generate the projection with the package manager".into());
            }
            header = " from .zpkg.lock".into();
            binding = format!(
                "uses = \".zpkg.lock\"\nuses_sha256 = \"{:x}\"\n",
                Sha256::digest(read(&z)?)
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    let m = parse(&read(&root.join(MANIFEST))?)?;
    let id = identity(&m)?;
    let mut out=format!("# .atto.lock v1: generated{header}; do not edit by hand\n[lock]\nversion = \"1\"\nroot = \"{id}\"\noffline = \"true\"\n{binding}");
    if g.checking && !old.starts_with(out.as_bytes()) {
        return Err("E_PACKAGE_LOCK: noncanonical header, stale root or manager binding".into());
    }
    g.visit(&root, &root, &m, None)?;
    for record in g.records.values() {
        out.push_str(record)
    }
    if out.len() > LIMIT {
        return Err("lock exceeds 64 KiB".into());
    }
    if g.checking && out.as_bytes() != old {
        return Err("E_PACKAGE_LOCK: stale or noncanonical .atto.lock".into());
    }
    match mode {
        "why" => g.why(id, &args[1]),
        "deps" => Ok(format!("{}\n", g.order.join("\n"))),
        "check" => Ok(format!("verified {} vendored packages\n", g.records.len())),
        _ => Ok(out),
    }
}
fn main() {
    match run(
        Path::new("."),
        &std::env::args().skip(1).collect::<Vec<_>>(),
    ) {
        Ok(s) => print!("{s}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2)
        }
    }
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
}
