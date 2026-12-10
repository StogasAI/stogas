#![cfg(feature = "staging")]

use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn proxy_process_closes_cleanly_on_signals_and_parent_pipe_loss() {
    // Windows has no kill(1), and a console's Ctrl-C reaches every process attached to it, so it
    // checks only the parent's pipe, which applications that start the proxy rely on.
    let triggers: &[&str] = if cfg!(unix) {
        &["-INT", "-TERM", "stdin", "-TERM-with-stdin"]
    } else {
        &["stdin"]
    };
    for &trigger in triggers {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stogas"));
        command
            .args([
                "serve",
                "--environment",
                "staging",
                "--listen",
                "127.0.0.1:0",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // A program that starts the endpoint closes its stdin to stop it and reads the URLs as
        // JSON, and a person stops it with a signal and reads lines of text.
        let program = trigger.contains("stdin");
        if program {
            command.args(["--exit-on-stdin-close", "--json"]);
        }
        let mut child = Process(command.spawn().unwrap());
        let stdout = child.0.stdout.take().unwrap();
        let (sent, received) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut lines = BufReader::new(stdout).lines().map_while(Result::ok);
            let urls = if program {
                let urls: serde_json::Value =
                    serde_json::from_str(&lines.next().unwrap_or_default()).unwrap_or_default();
                [
                    "openai_base_url",
                    "anthropic_base_url",
                    "evidence_refresh_url",
                ]
                .map(|name| urls[name].as_str().map(str::to_owned))
            } else {
                [
                    "OpenAI base URL: ",
                    "Anthropic base URL: ",
                    "Evidence refresh URL: ",
                ]
                .map(|label| {
                    lines
                        .next()
                        .and_then(|line| line.strip_prefix(label).map(str::to_owned))
                })
            };
            sent.send(urls).unwrap();
        });
        // Like the native ownership qualification, this verifies current staging
        // evidence during startup. It sends no inference or customer credentials.
        let [base, anthropic, refresh] = received.recv_timeout(Duration::from_secs(20)).unwrap();
        reader.join().unwrap();
        let base = base.unwrap();
        assert_eq!(format!("{}/v1", anthropic.unwrap()), base);
        assert!(refresh.unwrap().starts_with("http://127.0.0.1:"));
        let url = url::Url::parse(&base).unwrap();
        let address = format!("127.0.0.1:{}", url.port().unwrap());
        // Leave a connection awaiting HTTP headers: close remains bounded.
        let idle = TcpStream::connect(&address).unwrap();
        if trigger == "stdin" {
            drop(child.0.stdin.take());
        } else {
            let signal = if trigger == "-INT" { "-INT" } else { "-TERM" };
            assert!(
                Command::new("kill")
                    .args([signal, &child.0.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let deadline = Instant::now() + Duration::from_secs(7);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "proxy failed to close within its budget"
            );
            thread::sleep(Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "proxy did not finish gracefully: {status}"
        );
        drop(idle);
        assert!(
            TcpStream::connect(&address).is_err(),
            "proxy listener survived shutdown"
        );
    }
}
