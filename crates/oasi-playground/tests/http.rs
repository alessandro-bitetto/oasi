use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Playground(Child);

impl Drop for Playground {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn loopback_ui_and_access_flow() {
    let mut server = Playground(
        Command::new(env!("CARGO_BIN_EXE_oasi-playground"))
            .args(["--port", "0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (_, url) = line.split_once("http://").unwrap();
    let addr: SocketAddr = url.split_once('/').unwrap().0.parse().unwrap();
    assert!(addr.ip().is_loopback());
    let host = addr.to_string();
    let origin = format!("http://{host}");

    // HTTP/1.0 keeps even large fixture responses unchunked.
    let request = |route: &str, host: &str, origin: &str, body: &str, expected: u16| {
        let timeout = Duration::from_secs(5);
        let mut socket = TcpStream::connect_timeout(&addr, timeout).unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        let request = format!(
            "{route} HTTP/1.0\r\nHost: {host}\r\nOrigin: {origin}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(request.as_bytes()).unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).unwrap();
        let boundary = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&response[..boundary]).unwrap();
        assert_eq!(
            headers
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap(),
            expected,
            "{headers}"
        );
        (headers.to_owned(), response.split_off(boundary + 4))
    };
    let send = |route: &str, host: &str, origin: &str, body: &str, expected: u16| {
        String::from_utf8(request(route, host, origin, body, expected).1).unwrap()
    };
    let index = send("GET /", &host, &origin, "", 200);
    for asset in [
        "/app.js",
        "/brand/logo/svg/oasi-wordmark.svg",
        "/brand/fonts/web/fonts.css",
    ] {
        assert!(index.contains(asset));
    }
    send("GET /", "other.example", &origin, "", 403);
    send(
        "GET /brand/fonts/web/fonts.css",
        "other.example",
        &origin,
        "",
        403,
    );
    send("GET /brand/../Cargo.toml", &host, &origin, "", 404);
    let licenses = send("GET /brand/fonts/licenses.txt", &host, &origin, "", 200);
    for font in ["Outfit", "Inter", "IBM"] {
        assert!(licenses.contains(font));
    }
    for (name, mime, signature) in [
        ("favicon/favicon-32.png", "image/png", b"\x89PNG".as_slice()),
        ("logo/svg/oasi-wordmark.svg", "image/svg+xml", b"<svg"),
        ("symbols/pending.svg", "image/svg+xml", b"<svg"),
        ("symbols/denied.svg", "image/svg+xml", b"<svg"),
        ("symbols/granted.svg", "image/svg+xml", b"<svg"),
        ("tokens/tokens.css", "text/css", b":root"),
        ("fonts/web/fonts.css", "text/css", b"/*"),
        ("fonts/web/Outfit-Variable.woff2", "font/woff2", b"wOF2"),
        ("fonts/web/Inter-Variable.woff2", "font/woff2", b"wOF2"),
        ("fonts/web/IBMPlexMono-Regular.woff2", "font/woff2", b"wOF2"),
        ("fonts/web/IBMPlexMono-Medium.woff2", "font/woff2", b"wOF2"),
    ] {
        let (headers, bytes) = request(&format!("GET /brand/{name}"), &host, &origin, "", 200);
        assert!(headers.contains(&format!("Content-Type: {mime}\r\n")));
        assert!(headers.contains("Content-Security-Policy: default-src 'self'"));
        assert!(bytes.starts_with(signature), "{name}");
    }

    let examples: Value =
        serde_json::from_str(&send("GET /api/examples", &host, &origin, "", 200)).unwrap();
    let status = examples["options"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["choice"] == "getInstance.status")
        .unwrap();
    let start = json!({
        "op":"start", "goal":status["description"], "model":false,
        "mode":"delegated", "test":"exact"
    });
    send(
        "POST /api/run",
        &host,
        "https://other.example",
        &start.to_string(),
        403,
    );
    let post = |data: Value, code| {
        serde_json::from_str::<Value>(&send(
            "POST /api/run",
            &host,
            &origin,
            &data.to_string(),
            code,
        ))
        .unwrap()
    };
    let begin = |mut roles: Value, code| {
        roles["op"] = json!("start");
        roles["goal"] = status["description"].clone();
        roles["model"] = json!(false);
        roles["test"] = json!("exact");
        post(roles, code)
    };
    for (approval, provisioning, legacy, initial) in [
        ("manual", "manual", Some("manual"), "pending"),
        ("manual", "delegated", Some("delegated"), "pending"),
        ("delegated", "manual", None, "approved"),
        ("delegated", "delegated", Some("policy"), "granted"),
    ] {
        let view = begin(
            json!({"approval":approval, "provisioning":provisioning}),
            200,
        );
        assert_eq!(view["approval"], approval);
        assert_eq!(view["provisioning"], provisioning);
        assert_eq!(
            view["decisions"].as_array().unwrap().last().unwrap()["status"],
            initial
        );
        assert_eq!(view["live"], initial == "granted");
        if let Some(mode) = legacy {
            assert_eq!(view["mode"], mode);
            let old = begin(json!({"mode":mode}), 200);
            for key in [
                "approval",
                "provisioning",
                "mode",
                "authority",
                "provisioner",
                "live",
            ] {
                assert_eq!(old[key], view[key]);
            }
        } else {
            assert!(view.get("mode").is_none());
            let applied = post(
                json!({"op":"step", "id":view["request"]["id"], "action":"apply"}),
                200,
            );
            assert_eq!(applied["approval"], "delegated");
            assert_eq!(applied["provisioning"], "manual");
            assert_eq!(applied["decisions"][2]["status"], "provisioning");
        }
    }
    for invalid in [
        json!({}),
        json!({"mode":"policy", "subject":"urn:example:subject:another"}),
        json!({"mode":"policy", "authority":"urn:example:person:owner"}),
        json!({"mode":"policy", "admission":true}),
        json!({"approval":"manual"}),
        json!({"provisioning":"delegated"}),
        json!({"mode":"policy", "approval":"manual"}),
        json!({"mode":"manual", "approval":"manual", "provisioning":"manual"}),
        json!({"mode":null, "approval":"manual", "provisioning":"delegated"}),
        json!({"mode":"policy", "provisioning":null}),
        json!({"mode":"invalid"}),
        json!({"approval":"policy", "provisioning":"manual"}),
        json!({"approval":"delegated", "provisioning":"policy"}),
        json!({"approval":false, "provisioning":"manual"}),
        json!({"approval":"manual", "provisioning":{"manual":null}}),
    ] {
        assert!(begin(invalid, 400)["error"].is_string());
    }
    let duplicate = start.to_string().replacen('{', r#"{"mode":"manual","#, 1);
    send("POST /api/run", &host, &origin, &duplicate, 400);
    let mut copy = start.clone();
    copy["test"] = json!("unadmitted");
    copy["mode"] = json!("policy");
    let refused = post(copy, 200);
    assert_eq!(refused["trust"]["status"], "refused");
    assert_eq!(refused["decisions"], json!([]));
    post(
        json!({"op":"step","id":refused["request"]["id"],"action":"approve"}),
        400,
    );
    let view = post(start, 200);
    assert_eq!(view["live"], false);
    let step = |action: &str, code| {
        post(
            json!({"op":"step","id":view["request"]["id"],"action":action}),
            code,
        )
    };
    assert!(step("invalid", 400)["error"].is_string());
    assert!(step("read", 400)["error"].is_string());
    assert_eq!(step("approve", 200)["live"], true);
    assert_eq!(step("read", 200)["result"], json!({"status":"ready"}));
    let withdrawn = step("withdraw", 200);
    assert_eq!(withdrawn["trust"]["status"], "withdrawn");
    assert_eq!(withdrawn["live"], false);
    assert!(step("read", 400)["error"].is_string());
}
