mod host;
mod planner;
#[cfg(test)]
mod tests;

use host::{Action, Modes, Run, TestCase};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response, Server};

type Check<T> = Result<T, &'static str>;
type Error = Box<dyn std::error::Error + Send + Sync>;

const HELP: &str = "oasi-playground [--port 8787] [--apple] [--openapi FILE]
Local simulator. Use --port 0 for an ephemeral port. --apple enables the
optional sibling oasi-apple binary. Only load trusted, synthetic examples.";

// Only these files ship in the binary. The local server never walks a directory.
macro_rules! brand {
    ($path:literal, $mime:literal) => {
        (
            concat!("/brand/", $path),
            $mime,
            include_bytes!(concat!("../../../assets/brand/", $path)),
        )
    };
}

const BRAND: &[(&str, &str, &[u8])] = &[
    brand!("logo/svg/oasi-wordmark.svg", "image/svg+xml"),
    brand!("favicon/favicon-32.png", "image/png"),
    brand!("symbols/pending.svg", "image/svg+xml"),
    brand!("symbols/granted.svg", "image/svg+xml"),
    brand!("symbols/denied.svg", "image/svg+xml"),
    brand!("tokens/tokens.css", "text/css"),
    brand!("fonts/web/fonts.css", "text/css"),
    brand!("fonts/web/Outfit-Variable.woff2", "font/woff2"),
    brand!("fonts/web/Inter-Variable.woff2", "font/woff2"),
    brand!("fonts/web/IBMPlexMono-Regular.woff2", "font/woff2"),
    brand!("fonts/web/IBMPlexMono-Medium.woff2", "font/woff2"),
    (
        "/brand/fonts/licenses.txt",
        "text/plain; charset=utf-8",
        concat!(
            include_str!("../../../assets/brand/fonts/outfit/OFL.txt"),
            "\n",
            include_str!("../../../assets/brand/fonts/inter/OFL.txt"),
            "\n",
            include_str!("../../../assets/brand/fonts/ibm-plex-mono/OFL.txt"),
        )
        .as_bytes(),
    ),
];

// An explicit null must not be mistaken for an omitted mode selector.
fn selector<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Input {
    Start {
        goal: String,
        model: bool,
        #[serde(default, deserialize_with = "selector")]
        approval: Option<String>,
        #[serde(default, deserialize_with = "selector")]
        provisioning: Option<String>,
        #[serde(default, deserialize_with = "selector")]
        mode: Option<String>,
        test: TestCase,
    },
    Step {
        id: String,
        action: Action,
    },
}

struct App {
    reads: Vec<planner::Read>,
    model: Option<PathBuf>,
    runs: VecDeque<Run>,
    next: u128,
}

impl App {
    fn update(&mut self, input: Input) -> Check<Value> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "Clock unavailable")?
            .as_secs();
        match input {
            Input::Start {
                goal,
                model,
                approval,
                provisioning,
                mode,
                test,
            } => {
                let modes = Modes::from_input(
                    approval.as_deref(),
                    provisioning.as_deref(),
                    mode.as_deref(),
                )?;
                let program = if model {
                    Some(self.model.as_deref().ok_or("Model unavailable")?)
                } else {
                    None
                };
                let read = planner::select(&self.reads, &goal, program)?;
                self.next += 1;
                let id = format!("run-{:x}", self.next);
                let run = Run::start(&self.reads, read, id, goal, modes, test, now)?;
                let view = run.view(now);
                self.runs.push_front(run);
                self.runs.truncate(16);
                Ok(view)
            }
            Input::Step { id, action } => {
                let run = self
                    .runs
                    .iter_mut()
                    .find(|r| r.id() == id)
                    .ok_or("Run expired. Create a new request.")?;
                run.act(action, now)?;
                Ok(run.view(now))
            }
        }
    }

    fn route(&mut self, mut req: Request, host: &str) -> std::io::Result<()> {
        let header = |key| {
            req.headers()
                .iter()
                .find(|h| h.field.equiv(key))
                .map(|h| h.value.as_str())
        };
        if header("Host") != Some(host) {
            return send(req, 403, "text/plain", "Invalid host");
        }
        let json_type = "application/json";
        match (req.method(), req.url()) {
            (&Method::Get, "/") => send(
                req,
                200,
                "text/html; charset=utf-8",
                include_str!("../web/index.html"),
            ),
            (&Method::Get, "/app.css") => {
                send(req, 200, "text/css", include_str!("../web/app.css"))
            }
            (&Method::Get, "/app.js") => {
                send(req, 200, "text/javascript", include_str!("../web/app.js"))
            }
            (&Method::Get, "/api/examples") => {
                let info = json!({"model":self.model.is_some(), "options":self.reads});
                send(req, 200, json_type, info.to_string())
            }
            (&Method::Get, path) => match BRAND.iter().find(|asset| asset.0 == path) {
                Some(&(_, mime, data)) => send(req, 200, mime, data),
                None => send(req, 404, "text/plain", "Not found"),
            },
            (&Method::Post, "/api/run") => {
                if header("Origin") != Some(format!("http://{host}").as_str())
                    || header("Content-Type") != Some(json_type)
                {
                    return send(req, 403, "text/plain", "Use the local Playground");
                }
                let mut data = Vec::new();
                req.as_reader().take(4097).read_to_end(&mut data)?;
                let result = if data.len() > 4096 {
                    Err("Input too large.")
                } else {
                    serde_json::from_slice(&data)
                        .map_err(|_| "Malformed input.")
                        .and_then(|input| self.update(input))
                };
                match result {
                    Ok(value) => send(req, 200, json_type, value.to_string()),
                    Err(error) => send(req, 400, json_type, json!({"error":error}).to_string()),
                }
            }
            _ => send(req, 404, "text/plain", "Not found"),
        }
    }
}

fn send(req: Request, code: u16, mime: &str, body: impl Into<Vec<u8>>) -> std::io::Result<()> {
    let mut res = Response::from_data(body).with_status_code(code);
    for (name, value) in [
        ("Content-Type", mime),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
        ),
    ] {
        res.add_header(Header::from_bytes(name, value).unwrap());
    }
    req.respond(res)
}

fn main() -> Result<(), Error> {
    let mut port: u16 = 8787;
    let mut model = None;
    let mut extra = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = args.next().ok_or(HELP)?.parse()?,
            "--apple" => {
                let binary = std::env::current_exe()?.with_file_name("oasi-apple");
                if !binary.is_file() {
                    return Err("Build examples/playground/Planner.swift first.".into());
                }
                model = Some(binary);
            }
            "--openapi" => {
                let mut raw = String::new();
                std::fs::File::open(args.next().ok_or(HELP)?)?
                    .take(262145)
                    .read_to_string(&mut raw)?;
                if raw.len() > 262144 {
                    return Err("Use an example smaller than 256 KiB.".into());
                }
                extra = Some(raw);
            }
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(());
            }
            _ => return Err(HELP.into()),
        }
    }
    let mut app = App {
        reads: planner::discover(extra.as_deref())?,
        model,
        runs: VecDeque::new(),
        next: SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
    };
    let server = Server::http(("127.0.0.1", port))?;
    let host = server.server_addr().to_string();
    println!("OASI Playground · http://{host}/ · simulated access only");
    for req in server.incoming_requests() {
        if let Err(e) = app.route(req, &host) {
            eprintln!("Response failed — {e}");
        }
    }
    Ok(())
}
