use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsudo"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn non_interactive_execution_obeys_the_current_token() {
    let status = run(&["status", "--json"]);
    assert!(status.status.success());
    assert!(status.stderr.is_empty());
    let output = run(&["-n", "cmd", "/d", "/c", "echo executed & exit /b 37"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    match status["elevated"].as_bool().unwrap() {
        false => {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("administrator privileges required")
            );
        }
        true => {
            assert_eq!(output.status.code(), Some(37));
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "executed");
            assert!(output.stderr.is_empty());
        }
    }
}

#[test]
fn setup_and_internal_worker_reject_unelevated_callers() {
    let status: serde_json::Value =
        serde_json::from_slice(&run(&["status", "--json"]).stdout).unwrap();
    if status["elevated"] == true {
        return;
    }
    for (args, message) in [
        (&["install"][..], "require administrator elevation"),
        (&["uninstall"], "require administrator elevation"),
        (
            &["broker-helper", "not-a-broker"],
            "must already be elevated",
        ),
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(1), "{args:?}: {result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains(message));
    }
}

#[test]
fn incompatible_prompt_flags_fail_before_launch() {
    let result = run(&["-n", "--uac", "whoami"]);
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("--uac"));
}

#[test]
fn missing_program_is_reported_before_requesting_elevation() {
    let result = run(&["--uac", r".\missing-rsudo-test-program.exe"]);
    assert_eq!(result.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&result.stderr).contains("missing-rsudo-test-program.exe"));
}

#[test]
fn unsupported_modes_fail_before_launch() {
    for args in [
        &["--new", "--inline", "whoami"][..],
        &["--no-input", "-b", "whoami"],
        &["--shell", "cmd", "status"],
        &["-i", "-D", "."],
    ] {
        let result = run(args);
        assert_eq!(result.status.code(), Some(2), "{args:?}: {result:?}");
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn inline_denied_by_policy_does_not_trigger_a_new_window() {
    let status: serde_json::Value =
        serde_json::from_slice(&run(&["status", "--json"]).stdout).unwrap();
    if status["elevated"] == false && status["windows_sudo"] != "inline" {
        let output = run(&["--uac", "--inline", "whoami"]);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("does not permit"));
    }
}

#[test]
fn direct_execution_keeps_stderr_separate_and_respects_the_child_directory() {
    let status: serde_json::Value =
        serde_json::from_slice(&run(&["status", "--json"]).stdout).unwrap();
    if status["elevated"] != true {
        return;
    }
    let cwd = tempfile::tempdir().unwrap();
    let result = run(&[
        "-n",
        "-D",
        cwd.path().to_str().unwrap(),
        "cmd",
        "/d",
        "/c",
        "cd & echo problem 1>&2 & exit /b 42",
    ]);
    assert_eq!(result.status.code(), Some(42));
    assert_eq!(
        std::path::Path::new(String::from_utf8_lossy(&result.stdout).trim()).file_name(),
        cwd.path().file_name()
    );
    assert_eq!(String::from_utf8_lossy(&result.stderr).trim(), "problem");
}

#[test]
fn edit_does_not_launch_a_privileged_editor_or_write_an_unchanged_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("text with spaces.txt");
    std::fs::write(&file, b"second\r\nfirst\r\n").unwrap();
    let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
    // sort.exe reads its only file argument and sends the sorted lines to
    // stdout, so we can observe the scratch contents without touching the file.
    let result = run(&["-e", "--editor", "sort.exe", file.to_str().unwrap()]);
    let status: serde_json::Value =
        serde_json::from_slice(&run(&["status", "--json"]).stdout).unwrap();
    if status["elevated"] == true {
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("non-elevated terminal"));
    } else {
        assert!(result.status.success(), "{result:?}");
        assert_eq!(
            String::from_utf8_lossy(&result.stdout)
                .lines()
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"second\r\nfirst\r\n");
    assert_eq!(
        std::fs::metadata(&file).unwrap().modified().unwrap(),
        modified
    );
}
