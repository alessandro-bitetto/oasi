//! Bounded comparison of the draft-01 client's decision handling and a word oracle.
use oasi_client::Exchange;
use oasi_core::{Decision, Message, Permission, Request, Source, parse};
use std::collections::BTreeMap;

const NOW: u64 = 1_900_000_000;
const LIMIT: usize = 6;
type Alphabet = BTreeMap<char, Decision>;

fn fixture(name: &str) -> Message {
    let path = format!(
        "{}/../../conformance/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    parse(&std::fs::read(path).unwrap()).unwrap()
}

fn fresh(req: &Request) -> Exchange {
    Exchange::new(
        req.clone(),
        "https://authority.example".into(),
        "https://provisioner.example".into(),
    )
    .unwrap()
}

#[derive(Debug, PartialEq)]
enum Response {
    Reject,
    Accept,
    Candidate,
}

// Remove any initial wait and collapse exact retries of nonterminal stages.
// The resulting complete word must belong to this finite list of skeletons.
// This oracle never consults the client's state or any Status method.
fn oracle(word: &str) -> Response {
    let mut skeleton = word.trim_start_matches('P').as_bytes().to_vec();
    skeleton.dedup_by(|a, b| a == b && b"AIV".contains(a));
    match skeleton.as_slice() {
        b"" | b"O" | b"D" | b"A" | b"AF" | b"AI" | b"AIF" | b"AIV" | b"AIVF" => {
            Response::Accept
        }
        b"AIVG" => Response::Candidate,
        _ => Response::Reject,
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    rejected: usize,
    grants: usize,
    after_grant: usize,
    rejected_at_end: usize,
}

fn replay(word: &str, req: &Request, events: &Alphabet, counts: &mut Counts) {
    counts.total += 1;
    let mut client = fresh(req);
    let mut saw_grant = false;
    for (i, event) in word.char_indices() {
        let expected = oracle(&word[..=i]);
        let actual = match client.receive(&events[&event], NOW) {
            Err(_) => Response::Reject,
            Ok(None) => Response::Accept,
            Ok(Some(grant)) => {
                assert_eq!(Some(grant), events[&'G'].grant.as_ref());
                Response::Candidate
            }
        };
        assert_eq!(actual, expected, "word {word}, decision {}", i + 1);
        match actual {
            Response::Reject => {
                counts.rejected += 1;
                // A first-error prefix is counted exactly once, as its own word.
                counts.rejected_at_end += usize::from(i + 1 == word.len());
                counts.after_grant += usize::from(saw_grant);
                return;
            }
            Response::Candidate => saw_grant = true,
            Response::Accept => {}
        }
    }
    counts.grants += usize::from(saw_grant);
}

fn enumerate(word: &mut String, req: &Request, events: &Alphabet, rows: &mut [Counts]) {
    if let Some((counts, rest)) = rows.split_first_mut() {
        for &symbol in events.keys() {
            word.push(symbol);
            replay(word, req, events, counts);
            enumerate(word, req, events, rest);
            word.pop();
        }
    }
}

fn prefix(req: &Request, events: &Alphabet, word: &str) -> Exchange {
    let mut client = fresh(req);
    for symbol in word.chars() {
        assert_eq!(client.receive(&events[&symbol], NOW), Ok(None));
    }
    client
}

#[derive(Default)]
struct Cases {
    accepted: usize,
    rejected: usize,
}

impl Cases {
    fn check(&mut self, client: &mut Exchange, decision: &Decision, now: u64, accept: bool) {
        // The modified decision must still be valid in isolation.
        decision.validate().unwrap();
        let result = client.receive(decision, now);
        assert_eq!(result.is_ok(), accept, "{decision:?} returned {result:?}");
        if accept {
            assert_eq!(result.unwrap(), decision.grant.as_ref());
            self.accepted += 1;
        } else {
            self.rejected += 1;
        }
    }

    fn report(self, group: &str) {
        println!(
            "{group}: {} accepted, {} rejected",
            self.accepted, self.rejected
        );
    }
}

fn bindings(req: &Request, events: &Alphabet) {
    let mut cases = Cases::default();
    for (&symbol, event) in events {
        let before = match symbol {
            'I' | 'F' => "A",
            'V' => "AI",
            'G' => "AIV",
            _ => "",
        };
        let mut check = |changed: Decision| {
            cases.check(&mut prefix(req, events, before), &changed, NOW, false);
        };
        check(Decision {
            id: "other".into(),
            ..event.clone()
        });
        check(Decision {
            revision: 2,
            ..event.clone()
        });
        check(Decision {
            service: "https://other.example".into(),
            ..event.clone()
        });
        check(Decision {
            authority: "https://other.example".into(),
            ..event.clone()
        });
        if event.provisioner.is_some() {
            check(Decision {
                provisioner: Some("https://other.example".into()),
                ..event.clone()
            });
        }
    }
    cases.report("Binding");
}

fn permissions(req: &Request, events: &Alphabet) {
    // A synthetic two-permission method allows observable order and constraint changes.
    let mut req = req.clone();
    req.integration.source = Source::Inferred;
    req.integration.method.profile = "https://example.org/profiles/test".into();
    let mut second = events[&'O'].offer.as_ref().unwrap()[0].clone();
    second.resource = "https://calendar.example/second".into();
    req.integration.method.requires.push(second);
    let mut event = events[&'G'].clone();
    event.grant.as_mut().unwrap().permissions = req.integration.method.requires.clone();
    let mut cases = Cases::default();
    cases.check(&mut prefix(&req, events, "AIV"), &event, NOW, true);
    let changes: [fn(&mut Vec<Permission>); 7] = [
        |p| {
            p.pop();
        },
        |p| {
            p.push(Permission {
                action: "write".into(),
                ..p[0].clone()
            })
        },
        |p| p.swap(0, 1),
        |p| p[0].resource.push_str("/other"),
        |p| p[0].action = "write".into(),
        |p| p[1].constraints = None,
        |p| p[1].constraints.as_mut().unwrap()["max_uses"] = 2.into(),
    ];
    for change in changes {
        let mut changed = event.clone();
        change(&mut changed.grant.as_mut().unwrap().permissions);
        cases.check(&mut prefix(&req, events, "AIV"), &changed, NOW, false);
    }
    cases.report("Permissions");
}

fn retries(req: &Request, events: &Alphabet) {
    let mut cases = Cases::default();
    for word in ["P", "A", "AI", "AIV"] {
        let event = &events[&word.chars().last().unwrap()];
        let mut reason = event.clone();
        reason.reason = Some("updated".into());
        cases.check(&mut prefix(req, events, word), &reason, NOW, word == "P");
        let mut extension = event.clone();
        extension
            .extensions
            .insert("https://example.org/extra".into(), true.into());
        cases.check(&mut prefix(req, events, word), &extension, NOW, false);
    }
    cases.report("Retries");
}

fn expiry(req: &Request, events: &Alphabet) {
    let mut cases = Cases::default();
    let event = &events[&'G'];
    let end = event.grant.as_ref().unwrap().expires_at;
    let mut renewed = event.clone();
    renewed.grant.as_mut().unwrap().expires_at += 10;
    for now in [end - 1, end, end + 1] {
        let mut client = prefix(req, events, "AIV");
        cases.check(&mut client, event, now, now < end);
        cases.check(&mut client, &renewed, now, false);
    }
    cases.report("Expiry and replay");
}

fn main() {
    let Message::Request(req) = fixture("request") else {
        panic!()
    };
    let events: Alphabet = [
        ('P', "pending"),
        ('O', "offered"),
        ('D', "denied"),
        ('A', "approved"),
        ('I', "provisioning"),
        ('V', "verified"),
        ('G', "granted"),
        ('F', "failed"),
    ]
    .into_iter()
    .map(|(symbol, name)| {
        let Message::Decision(d) = fixture(name) else {
            panic!()
        };
        (symbol, d)
    })
    .collect();
    assert_eq!(events.len(), 8);
    let mut rows: [Counts; LIMIT] = Default::default();
    enumerate(&mut String::new(), &req, &events, &mut rows);
    println!("length words accepted rejected accepted_with_grant rejected_after_grant");
    let mut previous = 1; // The empty word.
    let mut valid = 0;
    let mut invalid = 0;
    for (i, c) in rows.iter().enumerate() {
        let accepted = c.total - c.rejected;
        assert_eq!(accepted + c.rejected_at_end, previous * events.len());
        previous = accepted;
        valid += accepted;
        invalid += c.rejected_at_end;
        assert_eq!(c.total, 8usize.pow((i + 1) as u32));
        println!(
            "{} {} {} {} {} {}",
            i + 1,
            c.total,
            c.total - c.rejected,
            c.rejected,
            c.grants,
            c.after_grant
        );
    }
    println!(
        "Distinct nonempty prefixes tested: {} ({valid} valid, {invalid} first errors)",
        valid + invalid
    );
    bindings(&req, &events);
    permissions(&req, &events);
    retries(&req, &events);
    expiry(&req, &events);
    println!("No mismatches.");
}
