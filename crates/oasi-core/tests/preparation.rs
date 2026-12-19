use oasi_core::preparation::{Body, Delivery, Frame, Preparation, Sender, State};
use oasi_core::{Packet, parse, parse_packet, trust};
use std::fs;
use std::path::PathBuf;

const PEER: &str = "urn:example:participant:setup";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance")
}

fn frame(name: &str) -> Frame {
    let path = root().join(format!("preparation/valid/{name}.json"));
    let Packet::Preparation(f) = parse_packet(&fs::read(path).unwrap()).unwrap() else {
        panic!()
    };
    f
}

#[test]
fn preparation_round_trips_only_as_a_packet() {
    for directory in ["valid", "invalid"] {
        for entry in fs::read_dir(root().join("preparation").join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let bytes = fs::read(&path).unwrap();
            let result = parse_packet(&bytes);
            if directory == "invalid" {
                assert!(result.is_err(), "{}", path.display());
            } else {
                let packet = result.unwrap_or_else(|e| panic!("{} — {e}", path.display()));
                assert_eq!(
                    parse_packet(&serde_json::to_vec(&packet).unwrap()).unwrap(),
                    packet
                );
                assert!(parse(&bytes).is_err());
                assert!(trust::parse(&bytes).is_err());
            }
        }
    }
}

#[test]
fn reject_ambiguous_frames_before_decoding() {
    for data in [
        r#"{"version":"draft-01","kind":"prepared","id":"a","\u0069d":"a","revision":1}"#,
        r#"{"version":"draft-01","kind":"prepared","id":"a","revision":1.0}"#,
        r#"{"version":"draft-01","kind":"prepared","id":"a","revision":1,"extensions":{}}"#,
        r#"{"version":"draft-01","kind":"prepared","id":"a","revision":1,"critical":[]}"#,
        r#"{"version":"draft-01","kind":"prepared","id":"a","revision":1,"grant":null}"#,
    ] {
        assert!(parse_packet(data.as_bytes()).is_err(), "{data}");
    }
}

#[test]
fn companion_records_keep_their_own_version() {
    for name in ["admission", "authority", "mandate"] {
        let data = fs::read_to_string(root().join(format!("trust/{name}.json"))).unwrap();
        assert!(trust::parse(data.as_bytes()).is_ok());
        let next = data.replace("draft-01", "draft-99");
        assert!(trust::parse(next.as_bytes()).is_err());
        assert!(parse_packet(next.as_bytes()).is_err());
    }
}

#[test]
fn caller_supplies_peer_sender_feature_support_and_time() {
    let ad = frame("participant");
    assert!(Preparation::new(&ad, "urn:wrong:peer", true, 100).is_err());
    assert!(Preparation::new(&ad, PEER, true, 200).is_err());
    let mut session = Preparation::new(&ad, PEER, false, 100).unwrap();
    let mut start = frame("prepare");
    assert!(session.record(Sender::Host, &start, 100).is_err());
    let Body::Prepare { features, .. } = &mut start.body else {
        panic!()
    };
    features.clear();
    assert!(session.record(Sender::Participant, &start, 101).is_err());
    assert!(session.record(Sender::Host, &start, 100).is_err());
    assert_eq!(session.state(), State::Advertised);
    assert_eq!(
        session.record(Sender::Host, &start, 101),
        Ok(Delivery::Accepted)
    );
    assert!(
        session
            .record(Sender::Participant, &frame("input_required"), 102)
            .is_err()
    );
    assert_eq!(session.state(), State::Open);
    let finish = frame("prepared");
    assert!(session.record(Sender::Participant, &finish, 200).is_err());
    assert!(session.record(Sender::Participant, &finish, 199).is_err());
    assert_eq!(session.state(), State::Open);
}

#[test]
fn retries_are_identifiable_and_cannot_reopen_a_closed_draft() {
    let ad = frame("participant");
    for (response, expected) in [
        ("cancel", State::Cancelled),
        ("decline", State::Declined),
        ("input_response", State::Open),
    ] {
        let mut session = Preparation::new(&ad, PEER, true, 100).unwrap();
        for name in ["prepare", "input_required", response] {
            let msg = frame(name);
            assert_eq!(
                session.record(msg.sender(), &msg, 101),
                Ok(Delivery::Accepted)
            );
            assert_eq!(
                session.record(msg.sender(), &msg, 101),
                Ok(Delivery::Replay)
            );
        }
        assert_eq!(session.state(), expected);
        let done = frame("prepared");
        if expected == State::Open {
            assert_eq!(
                session.record(done.sender(), &done, 102),
                Ok(Delivery::Accepted)
            );
            assert_eq!(session.state(), State::Prepared);
            assert_eq!(
                session.record(done.sender(), &done, 103),
                Ok(Delivery::Replay)
            );
        } else {
            assert!(session.record(done.sender(), &done, 102).is_err());
        }
        assert!(
            session
                .record(Sender::Host, &frame("prepare"), 104)
                .is_err()
        );
        assert!(session.record(Sender::Participant, &ad, 105).is_err());
    }
}
