//! Opt-in SC-01 consumer. Only the caller-supplied compiler executes.
use super::{identity, parse, read, resolve, Inputs, Result, MANIFEST};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

const ABI: &str = "atto-sc01-v2:baseline:checked-i64-by-value:sync:nonblocking:noheap:may-trap";

/// Require both an exact direct lock edge and an independent header/object pin.
/// The trusted compiler checks the target, canonical encoding and call sites.
pub fn compile_pinned(root: &Path, args: &[String]) -> Result<String> {
    let [compiler, id, pin, source, output] = args else {
        return Err(
            "usage: compile-pinned /absolute/oresc @NAME@VERSION PAIR_SHA256 APP.atto OUTDIR"
                .into(),
        );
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
    fs::write(path.join("library.atto.h"), header).map_err(io)?;
    fs::write(path.join("library.o"), &object).map_err(io)?;
    fs::write(path.join("app.atto"), read(Path::new(source))?).map_err(io)?;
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
    let checked = path.join("checked");
    if !status.success()
        || !fs::symlink_metadata(&checked).is_ok_and(|m| m.is_dir())
        || read(&checked.join("library.o"))? != object
        || read(&checked.join("app.o"))?.is_empty()
    {
        return Err("compiler rejected pair or returned invalid outputs".into());
    }
    fs::rename(checked, out).map_err(io)?;
    Ok(format!("SC-01 v2 {id} pair={pin}\n"))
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
        serde_json::json!({"abi":ABI,"provider":"zed","package":"@org.project.math"}).to_string();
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
}
