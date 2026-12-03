use std::io::Write;
use std::process::{Command, Output, Stdio};

fn invoke(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_atto-package"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch tool");
    if let Err(error) = child
        .stdin
        .take()
        .expect("pipe stdin")
        .write_all(input.as_bytes())
    {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().expect("collect output")
}

fn check(args: &[&str], input: &str, code: i32, expected: &str) {
    let result = invoke(args, input);
    let stderr = String::from_utf8(result.stderr).expect("UTF-8 diagnostics");
    assert_eq!(result.status.code(), Some(code), "{stderr}");
    if code == 2 {
        assert!(
            result.stdout.is_empty(),
            "invalid input published partial stdout"
        );
        assert!(
            stderr.contains(expected),
            "expected {expected:?} in {stderr:?}"
        );
    } else {
        assert!(stderr.is_empty(), "{stderr}");
        assert_eq!(String::from_utf8(result.stdout).unwrap(), expected);
    }
}

#[test]
fn checks_manifest_without_stdin() {
    check(
        &["examples/demo/.atto.pkg.toml"],
        "",
        0,
        "example 0.1.0\nmain src/main.atto\n",
    );
}

#[test]
fn rejects_other_manifest_names() {
    check(&["README.md"], "", 2, "expected .atto.pkg.toml");
}

#[test]
fn rejects_entry_point_traversal() {
    let temporary =
        std::env::temp_dir().join(format!("atto-package-traversal-{}", std::process::id()));
    std::fs::create_dir(&temporary).unwrap();
    let path = temporary.join(".atto.pkg.toml");
    std::fs::write(
        &path,
        include_str!("../examples/demo/.atto.pkg.toml").replace("src/main.atto", "../outside.atto"),
    )
    .unwrap();
    let result = invoke(&[path.to_str().unwrap()], "");
    std::fs::remove_dir_all(&temporary).unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("normal relative .atto path"));
}
