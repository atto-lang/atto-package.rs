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
