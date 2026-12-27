//! `longship link` prints the page's address with the token of the server that is running, and
//! what the Docker version's start log says instead. Process tests against the real binary.

use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};

fn longship() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_longship"));
    for name in ["LONGSHIP_PASSPHRASE", "LONGSHIP_PORT", "LONGSHIP_TOKEN_FILE"] {
        c.env_remove(name);
    }
    c
}

/// A port nothing listens on right now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A running server with its token file, killed when dropped.
struct Running {
    child: Child,
    port: u16,
    token_file: PathBuf,
    /// Kept open: a server that cannot print any more ends.
    stdout: BufReader<ChildStdout>,
    log: String,
}

impl Running {
    /// Starts a server in `dir` and waits until it listens.
    fn start(dir: &Path, flags: &[&str]) -> Self {
        let (port, token_file) = (free_port(), dir.join("token"));
        let mut child = longship()
            .args(["--port", &port.to_string(), "--network", "regtest", "--tick-secs", "0"])
            .arg("--vault-dir")
            .arg(dir.join("vaults"))
            .arg("--token-file")
            .arg(&token_file)
            .args(flags)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut running = Self { child, port, token_file, stdout, log: String::new() };
        while !running.log.contains("longship is running") {
            assert_ne!(running.stdout.read_line(&mut running.log).unwrap(), 0, "the server ended: {}", running.log);
        }
        running
    }

    fn token(&self) -> String {
        std::fs::read_to_string(&self.token_file).unwrap().trim().to_string()
    }

    /// Ends the server and gives everything it wrote to its log.
    fn stop(mut self) -> String {
        self.child.kill().unwrap();
        self.stdout.read_to_string(&mut self.log).unwrap();
        std::mem::take(&mut self.log)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn link(port: u16, token_file: &Path) -> Output {
    longship().args(["link", "--port", &port.to_string(), "--token-file"]).arg(token_file).output().unwrap()
}

#[test]
fn prints_the_address_with_the_token_of_the_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(dir.path(), &[]);
    let expected = format!("http://127.0.0.1:{}/#token={}\n", server.port, server.token());

    let out = link(server.port, &server.token_file);
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
    assert_eq!(out.status.code(), Some(0));

    // The Docker version's file gives both values in the environment.
    let out = longship()
        .arg("link")
        .env("LONGSHIP_PORT", server.port.to_string())
        .env("LONGSHIP_TOKEN_FILE", &server.token_file)
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
}

/// Runs `link` where it must fail: nothing on stdout, exit status 1. Gives what it said.
fn refused(port: u16, token_file: &Path) -> String {
    let out = link(port, token_file);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn without_a_usable_token_file_it_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    let shown = file.display();
    let port = free_port();
    assert_eq!(refused(port, &file), format!("no link: there is no token file at {shown}. Is longship running?\n"));
    for content in ["", "\n", "one two", "abc\r\nHost: other"] {
        std::fs::write(&file, content).unwrap();
        assert_eq!(refused(port, &file), format!("no link: {shown} does not hold a token\n"), "{content:?}");
    }
}

#[test]
fn a_server_that_does_not_answer_gives_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "deadbeefcafef00d\n").unwrap();

    let port = free_port();
    let said = refused(port, &file);
    assert!(said.starts_with(&format!("no link: longship does not answer on port {port} (")), "{said}");

    // Something listens and never replies.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let said = refused(port, &file);
    assert!(said.starts_with(&format!("no link: longship does not answer on port {port} (no reply in time)")), "{said}");
}

#[test]
fn a_token_of_another_run_gives_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(dir.path(), &[]);
    let old = dir.path().join("old-token");
    std::fs::write(&old, "deadbeefcafef00d\n").unwrap();
    assert_eq!(
        refused(server.port, &old),
        "no link: the running longship does not accept the token in the file, which is from another run\n"
    );
}

#[test]
fn wrong_arguments_are_refused_by_name() {
    for (args, reason) in [
        (&[][..], "link needs --token-file PATH, the file longship was started with"),
        (&["--token-file"][..], "--token-file requires a value"),
        (&["--token-file", "t", "--port", "door"][..], "--port must be a port number, got 'door'"),
        (&["--token-file", "t", "--docker"][..], "link takes --port N and --token-file PATH, not '--docker'"),
    ] {
        let out = longship().arg("link").args(args).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stderr), format!("argument error: {reason}\n"));
        assert_eq!(out.status.code(), Some(2));
    }
}

/// In a container the server listens on 0.0.0.0, which nobody can open, and its log is kept by
/// Docker: the start log names the command that prints the link, and holds no token.
#[test]
fn the_docker_versions_start_log_names_the_command_and_holds_no_token() {
    let dir = tempfile::tempdir().unwrap();
    let server = Running::start(dir.path(), &["--docker", "--bind", "0.0.0.0"]);
    let token = server.token();
    // It answers, so it has written its whole start log.
    assert_eq!(link(server.port, &server.token_file).status.code(), Some(0));
    let log = server.stop();
    assert!(log.contains("docker compose exec longship longship link\n"), "{log}");
    assert!(!log.contains("http://"), "{log}");
    assert!(!log.contains("--token-file"), "{log}");
    assert!(!log.contains(&token), "{log}");
}
