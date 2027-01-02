mod input;
mod native;
use std::process::ExitCode;

// Only the CLI dispatches subcommands. The native host calls run directly
// so it always validates a manifest and its complete grant.
fn cli(args: &[String]) -> Result<String, String> {
    use std::path::Path;
    let root = Path::new(".");
    match args.first().map(String::as_str) {
        Some("lock") => {
            if args.len() == 2 && args[1] == "--check" {
                return atto_package::run(root, &["check".into()]);
            }
            atto_package::run(root, &args[1..])
        }
        Some("deps" | "why") => atto_package::run(root, args),
        Some("compile-pinned") => atto_package::compile_pinned(root, &args[1..]),
        Some("verify-receipts") => atto_package::verify_receipts(root, &args[1..]),
        Some("verify-binary") => atto_package::verify_binary(root, &args[1..]),
        Some("build-plan") => atto_package::build_plan(root, &args[1..]),
        Some("install") => atto_package::install(root, &args[1..]),
        _ => run(None, args),
    }
}

fn run(pins: Option<native::Pins>, args: &[String]) -> Result<String, String> {
    use std::path::{Component, Path};
    let [path, options @ ..] = args else {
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
    let text = input::text(
        input::open_file(manifest).map_err(|e| e.to_string())?,
        64 * 1024,
    )
    .map_err(|e| e.to_string())?;
    let parsed = text.parse::<toml::Value>().map_err(|e| e.to_string())?;
    native::admit(&root, &parsed, options, pins)?;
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
    if entry.chars().any(char::is_control) {
        return Err("entrypoint contains a control character".into());
    }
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
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "arguments must be UTF-8"))
        .collect::<Result<Vec<_>, _>>();
    let args = match args {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if args.get(6).map(String::as_str) == Some("--host") {
        return match native::execute(&args) {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(2)
            }
        };
    }
    let result = cli(&args);
    match result {
        Ok(output) => {
            use std::io::Write;
            match std::io::stdout().lock().write_all(output.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("stdout: {error}");
                    ExitCode::from(2)
                }
            }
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
            run(None, &["examples/demo/.atto.pkg.toml".to_owned()]).unwrap(),
            "example 0.1.0\nmain src/main.atto\n"
        );
    }
}
