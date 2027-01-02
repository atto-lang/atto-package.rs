#![cfg(target_os = "linux")]
use std::fs;
use std::process::Command;

#[test]
fn buffer_requires_host_grant_lock_graph_and_canonical_request() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let lock = root.join("approved.toml");
    let manifest = root.join(".atto.pkg.toml");
    let digest = "12".repeat(32);
    let declaration = format!(
        "schema_version='1'\n[project]\nroot='.'\nname='demo'\nversion='1'\n\
         [entrypoints]\nmain='main.atto'\n[native]\nreverse='{digest}'\n"
    );
    let approved = format!(
        "package='reverse'\nsha256='{digest}'\nabi='1.2'\ntarget='linux-{}'\n\
         symbol='reverse_blocking'\nsignature='bytes->bytes'\n",
        std::env::consts::ARCH
    );
    fs::write(&manifest, &declaration).unwrap();
    fs::write(root.join("main.atto"), "").unwrap();
    fs::write(&lock, &approved).unwrap();

    // Echo is a positive exec sentinel. Rejection must happen in the manager.
    let check = |profile: &str, with_lock: bool, action: &[&str], ok: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_atto-package"));
        command.arg(&manifest).args([
            "--profile",profile,"--allow-native","reverse",&digest,"--host","/bin/echo","/store"
        ]);
        if with_lock {
            command.arg("--native-lock").arg(&lock);
        }
        let result = command.args(action).output().unwrap();
        assert_eq!(result.status.code(), Some(if ok {0} else {2}), "{result:?}");
        if ok {
            let expected = format!("regular reverse reverse {digest} /store {}\n", action.join(" "));
            assert_eq!(result.stdout, expected.as_bytes());
        } else {
            assert!(result.stdout.is_empty());
        }
    };
    let call = ["call-buffer","reverse_blocking","0"];
    check("regular", true, &["install","/image"], true);
    check("regular", true, &call, true);
    check("regular", true, &["call-buffer","reverse_blocking","16777216"], true);
    check("tenant", true, &call, false);
    check("regular", false, &call, false);
    check("regular", true, &["call-buffer","other","0"], false);
    check("regular", true, &["call-bytes","reverse_blocking","0"], false);
    for n in ["","+1","00","-1"," 1","16777217","1000000000000000"] {
        check("regular", true, &["call-buffer","reverse_blocking",n], false);
    }
    for invalid in [
        approved.replace("linux-", "other-"), approved.replace("1.2","1.1"),
        approved.replace("reverse'", "other'"), approved.replace(&digest,&"0".repeat(64)),
        approved.replace("bytes->bytes","bytes->i64"), format!("{approved}extra=1\n"),
        format!("{approved}abi='1.2'\n"), " ".repeat(65537),
    ] {
        fs::write(&lock,invalid).unwrap();
        check("regular", true, &call, false);
        check("regular", true, &["install","/image"], false);
    }
    fs::write(&lock,approved).unwrap();
    fs::create_dir(root.join("nested")).unwrap();
    fs::write(&manifest,format!("{declaration}[dependencies]\nnested='nested'\n")).unwrap();
    fs::write(root.join("nested/.atto.pkg.toml"),declaration.replace(&digest,&"0".repeat(64))).unwrap();
    check("regular", true, &call, false);
}

#[test]
fn multi_module_lock_requires_exact_graph_and_dispatches_only_the_selected_grant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let manifest = root.join(".atto.pkg.toml");
    let nested = root.join("nested/.atto.pkg.toml");
    let lock = root.join("operator.toml");
    let a = "12".repeat(32);
    let b = "34".repeat(32);
    let base = "schema_version='1'\n[project]\nname='test'\nversion='1'\nroot='.'\n[entrypoints]\nmain='main.atto'\n";
    let first = format!("{base}[dependencies]\nnested='nested'\n[native]\nreverse='{a}'\n");
    let second = format!("{base}[native]\nbits='{b}'\nreverse='{a}'\n");
    fs::create_dir(root.join("nested")).unwrap();
    fs::write(root.join("main.atto"), "").unwrap();
    fs::write(&manifest, &first).unwrap();
    fs::write(&nested, &second).unwrap();
    let record = |name: &str, pin: &str| format!(
        "package='{name}'\nsha256='{pin}'\nabi='1.2'\ntarget='linux-{}'\nsymbol='{name}_blocking'\nsignature='bytes->bytes'\n",
        std::env::consts::ARCH
    );
    let one = record("reverse", &a);
    let two = record("bits", &b);
    let both = format!("schema_version='1'\n[[modules]]\n{one}[[modules]]\n{two}");
    fs::write(&lock,&both).unwrap();
    let call = |profile: &str, name: &str, pin: &str, symbol: &str, ok: bool| {
        let out = Command::new(env!("CARGO_BIN_EXE_atto-package"))
            .arg(&manifest)
            .args(["--profile",profile,"--allow-native",name,pin,"--host","/bin/echo","/store","--native-lock"])
            .arg(&lock)
            .args(["call-buffer",symbol,"0"]).output().unwrap();
        assert_eq!(out.status.code(),Some(if ok {0} else {2}),"{out:?}");
        if ok {
            let expected = format!("regular {name} {name} {pin} /store call-buffer {symbol} 0\n");
            assert_eq!(out.stdout,expected.as_bytes());
        } else {
            assert!(out.stdout.is_empty());
        }
    };
    call("regular","reverse",&a,"reverse_blocking",true);
    call("regular","bits",&b,"bits_blocking",true);
    call("tenant","bits",&b,"bits_blocking",false);
    call("regular","reverse",&a,"bits_blocking",false);
    call("regular","reverse",&b,"reverse_blocking",false);
    call("regular","third",&a,"reverse_blocking",false);
    let deny = || call("regular","reverse",&a,"reverse_blocking",false);
    for invalid in [
        one, both.replace("bits'", "reverse'"), both.replace("bits_blocking","bad!"),
        both.replace(&b, &"f".repeat(64)), both.replace(&b, "bad"),
        both.replace("schema_version='1'", "schema_version='2'"),
        format!("extra=true\n{both}"), format!("{both}extra=true\n"),
        format!("{both}[[modules]]\n{two}"), format!("{both}[[modules]]\n{}",record("other",&b)),
    ] {
        fs::write(&lock,invalid).unwrap();
        deny();
    }
    fs::write(&lock,both).unwrap();
    for invalid in [second.replace(&a,&b), second.replace("bits=", "other="), base.into()] {
        fs::write(&nested,invalid).unwrap();
        deny();
    }
    // The unlocked install route still admits only one declaration.
    fs::write(&nested,second).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_atto-package")).arg(&manifest)
        .args(["--profile","regular","--allow-native","reverse",&a,"--host","/bin/echo","/store","install","/image"])
        .output().unwrap();
    assert_eq!(out.status.code(),Some(2));
    assert!(out.stdout.is_empty());
}
