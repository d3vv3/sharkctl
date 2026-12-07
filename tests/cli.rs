use std::process::Command;

#[test]
fn help_lists_all_commands() {
    let out = Command::new(env!("CARGO_BIN_EXE_mako"))
        .arg("--help")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    for cmd in [
        "login",
        "logout",
        "whoami",
        "locations",
        "fetch",
        "connect",
        "disconnect",
        "status",
        "key",
        "config",
        "completions",
    ] {
        assert!(stdout.contains(cmd), "help is missing `{cmd}`:\n{stdout}");
    }
}
