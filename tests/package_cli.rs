use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::Instant,
};

fn cli(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_atto-package"));
    c.current_dir(root);
    c
}
fn run(root: &Path, args: &[&str]) -> Output {
    cli(root).args(args).output().unwrap()
}
fn make(count: usize) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let mut main =
        String::from("[package]\nname='@test.pkg.root'\nversion='1.0.0'\n[dependencies]\n");
    for i in 0..count {
        let dir = d.path().join(format!("vendor/test.pkg.p{i}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".atto.pkg.toml"),
            format!("[package]\nname='@test.pkg.p{i}'\nversion='1.0.0'\n"),
        )
        .unwrap();
        fs::write(dir.join("lib.atto"), "pub fnc value(): int { return 1; }\n").unwrap();
        main.push_str(&format!("'@test.pkg.p{i}'='1.0.0'\n"));
    }
    fs::write(d.path().join(".atto.pkg.toml"), main).unwrap();
    d
}
#[test]
fn process_writers_and_frozen_rejection() {
    let d = make(10);
    let root = d.path();
    let writers: Vec<_> = (0..6)
        .map(|_| {
            cli(root)
                .arg("install")
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut w in writers {
        assert!(w.wait().unwrap().success())
    }
    let old = fs::read(root.join(".atto.lock")).unwrap();
    assert_eq!(run(root, &["lock", "print"]).stdout, old);
    assert!(run(root, &["lock", "--check"]).status.success());
    assert_eq!(
        run(root, &["why", "@test.pkg.p4"]).stdout,
        b"@test.pkg.root@1.0.0 -> @test.pkg.p4@1.0.0\n"
    );
    assert_eq!(
        String::from_utf8(run(root, &["deps"]).stdout)
            .unwrap()
            .lines()
            .count(),
        11
    );
    fs::write(root.join("vendor/test.pkg.p0/lib.atto"), "changed").unwrap();
    let failure = run(root, &["install", "--frozen"]);
    assert_eq!(failure.status.code(), Some(2));
    assert!(failure.stdout.is_empty());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("E_PACKAGE_DIGEST"));
    assert_eq!(old, fs::read(root.join(".atto.lock")).unwrap());
}
#[test]
fn offline_graph_timings() {
    for n in [10, 100] {
        let d = make(n);
        let root = d.path();
        let start = Instant::now();
        assert!(run(root, &["install", "--offline"]).status.success());
        let initial = start.elapsed();
        let mut timings = vec![];
        for _ in 0..7 {
            let start = Instant::now();
            assert!(run(root, &["install", "--locked"]).status.success());
            timings.push(start.elapsed());
        }
        timings.sort();
        eprintln!(
            "{n} direct packages, initial {initial:?}, median of seven locked checks {:?}",
            timings[3]
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a trusted ATTO_TEST_ORESC and native Linux linker"]
fn native_scalar_consumption() {
    let compiler = std::env::var_os("ATTO_TEST_ORESC").expect("ATTO_TEST_ORESC");
    let status = Command::new("bash")
        .arg("tests/scalar.sh")
        .arg(compiler)
        .arg(env!("CARGO_BIN_EXE_atto-package"))
        .status()
        .unwrap();
    assert!(status.success());
}
