use crate::input;
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use toml::Value;

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.bytes().enumerate().all(|(i, c)| {
        c == b'_' || c.is_ascii_lowercase() || (i > 0 && c.is_ascii_digit())
    })
}

pub type Pins = BTreeMap<String, String>;

fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

struct Graph<'a> {
    root: &'a Path,
    pins: Pins,
    seen: HashSet<PathBuf>,
    declared: HashSet<String>,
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
            let entries = native.as_table().ok_or("invalid native table")?;
            if entries.is_empty() || self.pins.is_empty() {
                return Err("native access denied".into());
            }
            for (name, value) in entries {
                let expected = self.pins.get(name).ok_or("unapproved native package")?;
                if value.as_str() != Some(expected.as_str()) {
                    return Err("native package or digest denied".into());
                }
                self.declared.insert(name.clone());
            }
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

pub fn admit(root: &Path, manifest: &Value, args: &[String], pins: Option<Pins>) -> Result<(), String> {
    let approved = match args {
        [] if pins.is_none() => Pins::new(),
        [flag, p] if pins.is_none() && flag == "--profile" && (p == "tenant" || p == "regular") => Pins::new(),
        [flag, p, allow, name, hash]
            if flag == "--profile" && p == "regular" && allow == "--allow-native"
                && identifier(name) && digest(hash) =>
        {
            match pins {
                Some(set) if set.get(name) == Some(hash) => set,
                Some(_) => return Err("native grant does not match lock".into()),
                None => Pins::from([(name.clone(), hash.clone())]),
            }
        }
        _ => return Err("invalid native grant or profile".into()),
    };
    let mut graph = Graph {
        root,
        pins: approved,
        declared: HashSet::new(),
        seen: HashSet::new(),
    };
    graph.visit(root, manifest, 0)?;
    if graph.declared.len() != graph.pins.len() {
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
    let mut pins = None;
    let action = match action {
        [flag, ..] if flag == "--native-lock" => {
            let (request, approved) = buffer_action(action, name, hash)?;
            pins = Some(approved);
            request
        }
        [op, _] if op == "install" => action,
        [op, symbol] if op == "serve-bytes" && identifier(symbol) => action,
        [op, symbol, a, b] if op == "call" && identifier(symbol)
            && a.parse::<i64>().is_ok() && b.parse::<i64>().is_ok() => action,
        [op, symbol, length] if op == "call-bytes" && identifier(symbol)
            && canonical_length(length) => action,
        _ => return Err("expected install, call, call-bytes, serve-bytes or --native-lock".into()),
    };
    crate::run(pins, &args[..6])?;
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

// Trusted, immutable operator input. A matching project declaration alone
// cannot authorize a symbol, a binary or a different machine architecture.
fn buffer_action<'a>(action: &'a [String], name: &str, hash: &str) -> Result<(&'a [String], Pins), String> {
    let [flag, path, rest @ ..] = action else {
        return Err("missing buffer lock".into());
    };
    if flag != "--native-lock" || !Path::new(path).is_absolute() {
        return Err("expected absolute native lock".into());
    }
    let symbol = match rest {
        [op, _] if op == "install" => None,
        [op, symbol, n] if op == "call-buffer" && identifier(symbol)
            && canonical_length(n) => Some(symbol.as_str()),
        _ => return Err("expected install FILE or call-buffer SYMBOL LENGTH".into()),
    };
    let file = input::open_file(path).map_err(|e| e.to_string())?;
    let text = input::text(file, 64 * 1024).map_err(|e| e.to_string())?;
    let parsed = text.parse::<Value>().map_err(|_| "invalid native lock")?;
    // A single record remains the original closed schema. A multi-module
    // lock must exactly match the union of [native] entries across the graph.
    let records = match parsed.get("modules") {
        None => std::slice::from_ref(&parsed),
        Some(Value::Array(records)) if (2..=128).contains(&records.len())
            && parsed.as_table().is_some_and(|t| t.len() == 2)
            && parsed.get("schema_version").and_then(Value::as_str) == Some("1") => records.as_slice(),
        _ => return Err("invalid native module list".into()),
    };
    let mut approved = Pins::new();
    let target = format!("linux-{}", std::env::consts::ARCH);
    for record in records {
        let table = record.as_table().ok_or("invalid native lock")?;
        let field = |key: &str| table.get(key).and_then(Value::as_str);
        let package = field("package").ok_or("missing native package")?;
        let pin = field("sha256").ok_or("missing native digest")?;
        let export = field("symbol").ok_or("missing native symbol")?;
        if table.len() != 6 || field("abi") != Some("1.2")
            || field("target") != Some(target.as_str()) || field("signature") != Some("bytes->bytes")
            || !identifier(package) || !digest(pin) || !identifier(export)
            || (package == name && (pin != hash || symbol.is_some_and(|s| s != export)))
        {
            return Err("native lock mismatch".into());
        }
        if approved.insert(package.to_owned(), pin.to_owned()).is_some() {
            return Err("duplicate native package".into());
        }
    }
    // Dispatch forwards only the selected grant and its checked operation.
    // The remaining pins authorize graph declarations, never extra calls.
    Ok((rest, approved))
}

fn canonical_length(n: &str) -> bool {
    n.len() <= 8 && n.bytes().all(|c| c.is_ascii_digit())
        && (n == "0" || !n.starts_with('0'))
        && n.parse::<u32>().is_ok_and(|value| value <= 16 * 1024 * 1024)
}
