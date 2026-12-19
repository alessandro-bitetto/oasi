//! Single-use loopback fixture. Map two pinned logical URLs to a private
//! test listener. Never follow URLs supplied in incoming messages.
use crate::{Result, demo};
use oasi_core::{Decision, Message, Request, Source, parse};
use oasi_server::Session;
use std::io::Read;
use std::thread;
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};

const TIMEOUT: Duration = Duration::from_secs(5);

pub struct Loopback {
    base: String,
    client: ureq::Agent,
    worker: thread::JoinHandle<Result<()>>,
}

impl Loopback {
    pub fn start(deny: bool) -> Result<Self> {
        let server = Server::http("127.0.0.1:0")?;
        let base = format!("http://{}", server.server_addr());
        let client = ureq::Agent::config_builder()
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(TIMEOUT))
            .build()
            .into();
        let worker = thread::spawn(move || serve(server, deny));
        Ok(Self {
            base,
            client,
            worker,
        })
    }

    pub fn discover(&self) -> Result<Message> {
        let response = self
            .client
            .get(format!("{}/integration.json", self.base))
            .call()?;
        decode(response)
    }

    pub fn submit(&self, request: &Request) -> Result<Decision> {
        let response = self
            .client
            .post(format!("{}/access", self.base))
            .send_json(Message::Request(request.clone()))?;
        let Message::Decision(d) = decode(response)? else {
            return Err("expected decision".into());
        };
        Ok(d)
    }

    pub fn join(self) -> Result<()> {
        self.worker.join().map_err(|_| "fixture thread failed")?
    }
}

fn decode(response: ureq::http::Response<ureq::Body>) -> Result<Message> {
    if response.status() != ureq::http::StatusCode::OK
        || response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            != Some("application/json")
    {
        return Err("unexpected HTTP response".into());
    }
    let bytes = response
        .into_body()
        .into_with_config()
        .limit(262_144)
        .read_to_vec()?;
    Ok(parse(&bytes)?)
}

fn route(session: &mut Session, input: &[u8], deny: bool) -> Result<Decision> {
    let Message::Request(r) = parse(input)? else {
        return Err("expected request".into());
    };
    let Message::Service(s) = parse(demo::DOCUMENT)? else {
        return Err("expected service".into());
    };
    if r.integration.source != Source::Native {
        return Err("expected native method".into());
    }
    s.matches_native(&r)?;
    demo::decide(session, &r, deny)
}

fn serve(server: Server, deny: bool) -> Result<()> {
    let mut session = Session::default();
    for index in 0..=demo::STEPS {
        let (method, path) = if index == 0 {
            (Method::Get, "/integration.json")
        } else {
            (Method::Post, "/access")
        };
        let mut req = server
            .recv_timeout(TIMEOUT)?
            .ok_or("timed out waiting for demo client")?;
        if req.method() != &method || req.url() != path {
            req.respond(Response::empty(400))?;
            return Err("unexpected demo request".into());
        }
        let (bytes, done) = if method == Method::Get {
            (demo::DOCUMENT.to_vec(), false)
        } else {
            let mut input = Vec::new();
            req.as_reader().take(262_145).read_to_end(&mut input)?;
            let decision = match route(&mut session, &input, deny) {
                Ok(d) => d,
                Err(error) => {
                    req.respond(Response::empty(400))?;
                    return Err(error);
                }
            };
            let done = decision.status.is_terminal();
            (serde_json::to_vec(&Message::Decision(decision))?, done)
        };
        let json =
            Header::from_bytes("Content-Type", "application/json").map_err(|_| "bad header")?;
        req.respond(Response::from_data(bytes).with_header(json))?;
        if done {
            return Ok(());
        }
    }
    Err("incomplete calendar exchange".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_method_is_an_http_input_error() {
        let provider = Loopback::start(false).unwrap();
        provider.discover().unwrap();
        let Message::Request(mut request) =
            parse(include_bytes!("../../../conformance/request.json")).unwrap()
        else {
            panic!()
        };
        request.integration.method.profile = "urn:example:unknown".into();
        let error = provider.submit(&request).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::StatusCode(400))
        ));
        assert!(provider.join().is_err());
    }
}
