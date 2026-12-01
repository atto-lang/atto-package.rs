use std::io::{self, Read};
use std::process::ExitCode;

fn run(_input: &str, args: &[String]) -> Result<String, String> {
    use std::{
        fs,
        path::{Component, Path},
    };
    let [path] = args else {
        return Err("usage: atto-package MANIFEST".into());
    };
    let path = Path::new(path);
    if path.file_name().and_then(|s| s.to_str()) != Some(".atto.pkg.toml") {
        return Err("expected .atto.pkg.toml".into());
    }
    let root = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let manifest = path.canonicalize().map_err(|e| e.to_string())?;
    if manifest.parent() != Some(root.as_path()) {
        return Err("manifest resolves outside project root".into());
    }
    let text = fs::read_to_string(manifest).map_err(|e| e.to_string())?;
    let parsed = text.parse::<toml::Value>().map_err(|e| e.to_string())?;
    let required = |table: &str, key: &str| {
        parsed
            .get(table)
            .and_then(|v| v.get(key))
            .and_then(toml::Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("missing {table}.{key}"))
    };
    if parsed.get("schema_version").and_then(toml::Value::as_str) != Some("1")
        || required("project", "root")? != "."
    {
        return Err("unsupported project schema or root".into());
    }
    let name = required("project", "name")?;
    let version = required("project", "version")?;
    if [name, version]
        .iter()
        .any(|s| s.chars().any(char::is_whitespace))
    {
        return Err("name and version must be single tokens".into());
    }
    let entry = required("entrypoints", "main")?;
    let relative = Path::new(entry);
    if relative.extension().and_then(|s| s.to_str()) != Some("atto")
        || !relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("entrypoint must use a normal relative .atto path".into());
    }
    let source = root
        .join(relative)
        .canonicalize()
        .map_err(|e| format!("entrypoint: {e}"))?;
    if !source.starts_with(&root) || !source.is_file() {
        return Err("entrypoint resolves outside the package or is not a file".into());
    }
    Ok(format!("{name} {version}\nmain {entry}\n"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input = String::new();
    let result = io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| format!("stdin: {error}"))
        .and_then(|_| run(&input, &args));
    match result {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn example() {
        assert_eq!(
            run("", &["examples/demo/.atto.pkg.toml".to_owned()]).unwrap(),
            "example 0.1.0\nmain src/main.atto\n"
        );
    }
}
