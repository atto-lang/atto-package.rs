use crate::input;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use toml::Value;

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.bytes().enumerate().all(|(i, c)| {
        c == b'_' || c.is_ascii_lowercase() || (i > 0 && c.is_ascii_digit())
    })
}

struct Graph<'a> {
    root: &'a Path,
    grant: Option<(&'a str, &'a str)>,
    seen: HashSet<PathBuf>,
    found: bool,
}

impl Graph<'_> {
    fn visit(&mut self, dir: &Path, doc: &Value, depth: usize) -> Result<(), String> {
        if depth >= 32 || self.seen.len() >= 128 {
            return Err("dependency graph limit".into());
        }
        if !self.seen.insert(dir.to_owned()) {
            return Ok(());
        }
        if doc.get("schema_version").and_then(Value::as_str) != Some("1")
            || doc.get("project").and_then(|p| p.get("root")).and_then(Value::as_str) != Some(".")
        {
            return Err("unsupported dependency schema".into());
        }
        for key in doc.as_table().ok_or("expected manifest table")?.keys() {
            if !matches!(key.as_str(), "schema_version" | "project" | "entrypoints" | "dependencies" | "native") {
                return Err(format!("unsupported manifest section {key}"));
            }
        }
        if let Some(native) = doc.get("native") {
            let (name, hash) = self.grant.ok_or("native access denied")?;
            let entries = native.as_table().ok_or("invalid native table")?;
            if entries.len() != 1 || entries.get(name).and_then(Value::as_str) != Some(hash) {
                return Err("native package or digest denied".into());
            }
            self.found = true;
        }
        if let Some(deps) = doc.get("dependencies") {
            let deps = deps.as_table().ok_or("invalid dependencies")?;
            if deps.len() > 128 {
                return Err("dependency fanout limit".into());
            }
            for (name, path) in deps {
                let path = Path::new(path.as_str().ok_or("expected local path")?);
                if !identifier(name) || path.as_os_str().is_empty()
                    || !path.components().all(|p| matches!(p, Component::Normal(_)))
                {
                    return Err("invalid local dependency".into());
                }
                let child = dir.join(path).canonicalize().map_err(|e| e.to_string())?;
                // Strict descent also excludes symlink cycles.
                if child == dir || !child.starts_with(dir) || !child.starts_with(self.root) {
                    return Err("dependency must descend within its package".into());
                }
                let file = child.join(".atto.pkg.toml").canonicalize().map_err(|e| e.to_string())?;
                if file.parent() != Some(child.as_path()) {
                    return Err("dependency manifest escape".into());
                }
                let file = input::open_file(file).map_err(|e| e.to_string())?;
                let text = input::text(file, 64 * 1024).map_err(|e| e.to_string())?;
                let parsed = text.parse::<Value>().map_err(|e| e.to_string())?;
                self.visit(&child, &parsed, depth + 1)?;
            }
        }
        Ok(())
    }
}

pub fn admit(root: &Path, manifest: &Value, args: &[String]) -> Result<(), String> {
    let grant = match args {
        [] => None,
        [flag, p] if flag == "--profile" && (p == "tenant" || p == "regular") => None,
        [flag, p, allow, name, hash]
            if flag == "--profile" && p == "regular" && allow == "--allow-native"
                && identifier(name) && hash.len() == 64
                && hash.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) =>
        {
            Some((name.as_str(), hash.as_str()))
        }
        _ => return Err("invalid native grant or profile".into()),
    };
    let mut graph = Graph { root, grant, found: false, seen: HashSet::new() };
    graph.visit(root, manifest, 0)?;
    if grant.is_some() && !graph.found {
        return Err("native grant has no declaration".into());
    }
    Ok(())
}

// The embedding host owns the full CLI including executable, digest and store.
// Project data must never select a process or add arguments.
pub fn execute(args: &[String]) -> Result<u8, String> {
    let [_, _, profile, _, name, hash, _, helper, store, action @ ..] = args else {
        return Err("missing native host arguments".into());
    };
    if profile != "regular" || !Path::new(helper).is_absolute() || !Path::new(store).is_absolute() {
        return Err("regular profile and absolute host paths required".into());
    }
    match action {
        [op, _] if op == "install" => {}
        [op, symbol] if op == "serve-bytes" && identifier(symbol) => {}
        [op, symbol, a, b] if op == "call" && identifier(symbol)
            && a.parse::<i64>().is_ok() && b.parse::<i64>().is_ok() => {}
        [op, symbol, length] if op == "call-bytes" && identifier(symbol)
            && length.bytes().all(|c| c.is_ascii_digit())
            && (length == "0" || !length.starts_with('0'))
            && length.parse::<u32>().is_ok_and(|n| n <= 16 * 1024 * 1024) => {}
        _ => return Err("expected install FILE, call SYMBOL I64 I64, call-bytes SYMBOL LENGTH or serve-bytes SYMBOL".into()),
    }
    crate::run("", &args[..6])?;
    let mut command = std::process::Command::new(helper);
    command.env_clear()
        .args([profile, name, name, hash, store])
        .args(action);
    // Keep the PID observed by the caller. A cancelled manager must not
    // leave a native call running in a second process.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec().to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("native helper requires Linux".into())
    }
}
