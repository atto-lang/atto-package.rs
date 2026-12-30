//! Opt-in SC-01 consumer. Only the caller-supplied compiler executes.
use super::{identity, parse, read, resolve, Inputs, Result, MANIFEST};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

const ABI: &str = "atto-sc01-v2:baseline:checked-i64-by-value:sync:nonblocking:noheap:may-trap";

const LOCK: &str = ".atto.build.lock";

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn compiler_hash(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    std::io::copy(&mut file, &mut digest).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", digest.finalize()))
}

fn authenticated(path: &Path, expected: &str) -> Result<Vec<u8>> {
    let bytes = read(path)?;
    if hash(&bytes) != expected {
        return Err("build lock pin mismatch".into());
    }
    // Reject ambiguous or malformed records even if the caller pinned them.
    let parsed = parse(&bytes)?;
    for key in ["graph_sha256", "pair_sha256", "app_sha256"] {
        let value = super::field(&parsed, key)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid build lock digest".into());
        }
    }
    if parsed.as_table().map(|t| t.len()) != Some(11) {
        return Err("unexpected build lock fields".into());
    }
    Ok(bytes)
}

/// Require both an exact direct lock edge and an independent header/object pin.
/// The trusted compiler checks the target, canonical encoding and call sites.
pub fn compile_pinned(root: &Path, args: &[String]) -> Result<String> {
    let [compiler, id, pin, source, output, options @ ..] = args else {
        return Err(
            "usage: compile-pinned /absolute/oresc @NAME@VERSION PAIR_SHA256 APP.atto OUTDIR [--reuse DIR LOCK_SHA256] [--frozen LOCK_SHA256]"
                .into(),
        );
    };
    let (reuse, rest) = match options {
        [flag, dir, sha, rest @ ..] if flag == "--reuse" => (Some((Path::new(dir), sha)), rest),
        _ => (None, options),
    };
    let frozen = match rest {
        [] => None,
        [flag, sha] if flag == "--frozen" => Some(authenticated(&root.join(LOCK), sha)?),
        _ => return Err("invalid compile-pinned options".into()),
    };
    let compiler = Path::new(compiler);
    if !compiler.is_absolute() || !fs::symlink_metadata(compiler).is_ok_and(|m| m.is_file()) {
        return Err("expected absolute trusted compiler executable".into());
    }
    let (_, graph) = resolve(root, &["check".into()], Inputs::default())?;
    let consumer = identity(&parse(&read(&root.join(MANIFEST))?)?)?;
    let (name, _) = id.rsplit_once('@').ok_or("missing dependency version")?;
    let (_, dir, _) = graph
        .seen
        .get(name)
        .filter(|(actual, _, locked)| {
            *locked && actual == id && graph.edges[&consumer].contains(id)
        })
        .ok_or("expected direct locked dependency at exact version")?;
    let header = read(&dir.join("library.atto.h"))?;
    let object = read(&dir.join("library.o"))?;
    let pair = format!(
        "atto-native-pair-v1:{:x}:{:x}",
        Sha256::digest(&header),
        Sha256::digest(&object)
    );
    if object.is_empty() || *pin != format!("{:x}", Sha256::digest(pair)) {
        return Err("native artifact pin mismatch".into());
    }
    let h: serde_json::Value = serde_json::from_slice(&header).map_err(|e| e.to_string())?;
    if h["abi"] != ABI || h["provider"] != "zed" || h["package"] != name {
        return Err("expected matching Zed SC-01 v2 interface".into());
    }
    let target = h["target"]
        .as_str()
        .filter(|s| super::component(s))
        .ok_or("missing native target")?;
    let source = read(Path::new(source))?;
    // SC-01 v2 constructs the consumer solely from this interface and source.
    // Keep every codegen input in the reusable part of the record.
    let inputs = format!(
        "schema = 1\nmode = \"sc01-v2\"\n\
         consumer = \"{consumer}\"\ndependency = \"{id}\"\ntarget = \"{target}\"\n\
         compiler_sha256 = \"{}\"\nsource_sha256 = \"{}\"\nheader_sha256 = \"{}\"\n",
        compiler_hash(compiler)?,
        hash(&source),
        hash(&header)
    );
    let selection = format!(
        "graph_sha256 = \"{}\"\npair_sha256 = \"{pin}\"\n",
        hash(&read(&root.join(".atto.lock"))?)
    );
    let current = format!("{inputs}{selection}");
    if frozen
        .as_ref()
        .is_some_and(|b| !b.starts_with(current.as_bytes()))
    {
        return Err("frozen build inputs changed".into());
    }
    let io = |e: std::io::Error| e.to_string();
    let out = Path::new(output);
    if !matches!(fs::symlink_metadata(out),Err(e) if e.kind()==std::io::ErrorKind::NotFound) {
        return Err("expected absent output directory".into());
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::tempdir_in(parent).map_err(io)?;
    let path = stage.path();
    let checked = path.join("checked");
    let action = if let Some((dir, sha)) = reuse {
        let prior = authenticated(&dir.join(LOCK), sha)?;
        let app = read(&dir.join("app.o"))?;
        let app_line = format!("app_sha256 = \"{}\"\n", hash(&app));
        if app.is_empty()
            || !prior.starts_with(inputs.as_bytes())
            || !prior.ends_with(app_line.as_bytes())
        {
            return Err("consumer inputs or cached object changed".into());
        }
        fs::create_dir(&checked).map_err(io)?;
        fs::write(checked.join("app.o"), app).map_err(io)?;
        fs::write(checked.join("library.o"), &object).map_err(io)?;
        "reused"
    } else {
        fs::write(path.join("library.atto.h"), header).map_err(io)?;
        fs::write(path.join("library.o"), &object).map_err(io)?;
        fs::write(path.join("app.atto"), source).map_err(io)?;
        let status = Command::new(compiler)
            .current_dir(path)
            .stdin(Stdio::null())
            .args([
                "--use-pinned",
                "pkg:zed",
                name,
                pin,
                "library.atto.h",
                "library.o",
                "app.atto",
                "checked",
            ])
            .status()
            .map_err(io)?;
        if !status.success()
            || !fs::symlink_metadata(&checked).is_ok_and(|m| m.is_dir())
            || read(&checked.join("library.o"))? != object
            || read(&checked.join("app.o"))?.is_empty()
        {
            return Err("compiler rejected pair or returned invalid outputs".into());
        }
        "compiled"
    };
    let record = format!(
        "{current}app_sha256 = \"{}\"\n",
        hash(&read(&checked.join("app.o"))?)
    );
    if frozen.as_ref().is_some_and(|b| b != record.as_bytes()) {
        return Err("frozen consumer output changed".into());
    }
    super::install::stage_file(&checked, LOCK, record.as_bytes())?;
    fs::rename(checked, out).map_err(io)?;
    Ok(format!(
        "SC-01 v2 {id} pair={pin} {action} build_lock={}\n",
        hash(record.as_bytes())
    ))
}

#[cfg(all(test, unix))]
#[test]
fn staged_compiler_contract() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dep = root.join("vendor/org.project.math");
    fs::create_dir_all(&dep).unwrap();
    fs::write(root.join(MANIFEST), "[package]\nname='@org.project.app'\nversion='1.0.0'\n[dependencies]\n'@org.project.math'='1.0.0'\n").unwrap();
    fs::write(
        dep.join(MANIFEST),
        "[package]\nname='@org.project.math'\nversion='1.0.0'\n",
    )
    .unwrap();
    let header =
        serde_json::json!({"abi":ABI,"target":"x86_64-unknown-linux-gnu","provider":"zed","package":"@org.project.math"}).to_string();
    fs::write(dep.join("library.atto.h"), &header).unwrap();
    fs::write(dep.join("library.o"), "original").unwrap();
    crate::install(root, &[]).unwrap();
    let pair = format!(
        "atto-native-pair-v1:{:x}:{:x}",
        Sha256::digest(header),
        Sha256::digest("original")
    );
    let pin = format!("{:x}", Sha256::digest(pair));
    let compiler = root.join("driver");
    let source = root.join("app.atto");
    let out = root.join("result");
    fs::write(
        &compiler,
        r#"#!/bin/sh
set -eu
test "$1 $2 $3" = "--use-pinned pkg:zed @org.project.math"
mkdir "$8"
cp "$7" "$8/app.o"
cp "$6" "$8/library.o"
if grep -q substitute "$7"; then echo changed >"$8/library.o"; fi
"#,
    )
    .unwrap();
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o700)).unwrap();
    let run = |expected: &str| {
        compile_pinned(
            root,
            &[
                compiler.display().to_string(),
                "@org.project.math@1.0.0".into(),
                expected.into(),
                source.display().to_string(),
                out.display().to_string(),
            ],
        )
    };
    fs::write(&source, "substitute").unwrap();
    assert!(run("bad").unwrap_err().contains("pin mismatch"));
    assert!(run(&pin).unwrap_err().contains("invalid outputs"));
    assert!(!out.exists());
    fs::write(&source, "consumer").unwrap();
    run(&pin).unwrap();
    assert_eq!(read(&out.join("library.o")).unwrap(), b"original");
    assert!(run(&pin).is_err());
    let lock = read(&out.join(LOCK)).unwrap();
    let digest = hash(&lock);
    fs::write(root.join(LOCK), &lock).unwrap();
    let reuse = || {
        compile_pinned(
            root,
            &[
                compiler.display().to_string(),
                "@org.project.math@1.0.0".into(),
                pin.clone(),
                source.display().to_string(),
                root.join("reuse").display().to_string(),
                "--reuse".into(),
                out.display().to_string(),
                digest.clone(),
                "--frozen".into(),
                digest.clone(),
            ],
        )
    };
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(reuse().unwrap().contains(" reused "));
    assert_eq!(read(&root.join("reuse").join(LOCK)).unwrap(), lock);
    fs::remove_dir_all(root.join("reuse")).unwrap();
    fs::write(&compiler, "different compiler").unwrap();
    assert!(reuse().unwrap_err().contains("frozen build inputs"));
    assert!(!root.join("reuse").exists());
}
