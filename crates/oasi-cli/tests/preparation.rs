use std::process::Command;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/preparation/valid"
);

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_oasi"))
        .current_dir(FIXTURES)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn check_commands_distinguish_envelopes_from_transcripts() {
    assert!(
        cli(&[
            "check",
            "prepared.json",
            "../../service.json",
            "../../granted.json"
        ])
        .status
        .success()
    );
    for path in [
        "../invalid/participant-old-version.json",
        "../../invalid/old-version.json",
    ] {
        assert!(!cli(&["check", path]).status.success());
    }
    let prefix = [
        "check-preparation",
        "100",
        "urn:example:participant:setup",
        "participant.json",
        "prepare.json",
        "input_required.json",
    ];
    for (tail, state) in [
        (&[][..], "waiting"),
        (&["decline.json"][..], "declined"),
        (&["cancel.json"][..], "cancelled"),
        (&["input_response.json", "prepared.json"][..], "prepared"),
    ] {
        let output = cli(&[&prefix[..], tail].concat());
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(state) && stdout.contains("no access decision"));
        assert!(!stdout.contains("project-a"));
    }
    for next in [
        "prepared.json",
        "../../service.json",
        "../../request.json",
        "../../approved.json",
        "../../granted.json",
    ] {
        assert!(!cli(&[&prefix[..], &[next]].concat()).status.success());
    }
}
