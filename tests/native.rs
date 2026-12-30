use std::fs;
use std::process::Command;

#[test]
fn native_graph() {
    let root = std::env::temp_dir().join(format!("atto-native-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let child = root.join("child");
    fs::create_dir(&child).unwrap();
    fs::write(root.join("main.atto"), "").unwrap();
    let base = "schema_version='1'\n[project]\nname='test'\nversion='1'\nroot='.'\n[entrypoints]\nmain='main.atto'\n";
    let manifest = root.join(".atto.pkg.toml");
    let hash = "a".repeat(64);
    let regular = ["--profile", "regular", "--allow-native", "math", hash.as_str()];
    let check = |args: &[&str], success: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_atto-package"))
            .arg(&manifest).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(if success { 0 } else { 2 }), "{out:?}");
        assert_eq!(out.stdout.is_empty(), !success);
    };
    fs::write(&manifest, base).unwrap();
    check(&["--profile", "tenant"], true);
    check(&regular, false);
    let native = format!("{base}[native]\nmath='{hash}'\n");
    fs::write(&manifest, &native).unwrap();
    check(&[], false);
    check(&regular, true);
    fs::write(&manifest, format!("{base}[dependencies]\nchild='child'\n")).unwrap();
    let leaf = child.join(".atto.pkg.toml");
    fs::write(&leaf, &native).unwrap();
    check(&regular, true);
    check(&["--profile", "tenant"], false);
    check(&["--profile", "tenant", "--allow-native", "math", &hash], false);
    check(&["--profile", "regular", "--allow-native", "math", &"b".repeat(64)], false);
    fs::write(&leaf, format!("{base}[dependencies]\nx='../escape'\n")).unwrap();
    check(&regular, false);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&root, child.join("cycle")).unwrap();
        fs::write(&leaf, format!("{base}[dependencies]\nx='cycle'\n")).unwrap();
        check(&[], false);
    }
    fs::remove_dir_all(root).unwrap();
}
