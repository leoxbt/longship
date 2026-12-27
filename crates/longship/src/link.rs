//! `longship link`: prints the page's address with the token of the server running on this
//! computer (in the Docker version: in this container).
//!
//! The server writes its token to `--token-file` at every start and never to its log. This
//! command reads that file and asks the server whether it takes the token, so a printed link
//! works: a file left over from an earlier run gives an error instead.
//!
//! Exit status: 0 printed · 1 no link to give · 2 wrong arguments.

use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long the server may take to accept a connection, and then to answer.
const PATIENCE: Duration = Duration::from_secs(5);

/// Run with the arguments after `link`. Gives the exit status.
pub fn run(args: impl Iterator<Item = OsString>) -> i32 {
    let (port, token_file) = match parse(args) {
        Ok(found) => found,
        Err(e) => {
            eprintln!("argument error: {e}");
            return 2;
        }
    };
    match read_token(&token_file).and_then(|token| ask_server(port, &token).map(|()| token)) {
        Ok(token) => {
            println!("http://127.0.0.1:{port}/#token={token}");
            0
        }
        Err(e) => {
            eprintln!("no link: {e}");
            1
        }
    }
}

/// The port and the token file: from the arguments, else from the environment, where the
/// Docker version's compose file puts them.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<(u16, PathBuf), String> {
    let mut port = std::env::var_os("LONGSHIP_PORT").map(|v| ("LONGSHIP_PORT", v));
    let mut token_file = std::env::var_os("LONGSHIP_TOKEN_FILE").map(PathBuf::from);
    while let Some(flag) = args.next() {
        let flag = flag.to_string_lossy();
        let mut value = || args.next().ok_or_else(|| format!("{flag} requires a value"));
        match &*flag {
            "--port" => port = Some(("--port", value()?)),
            "--token-file" => token_file = Some(PathBuf::from(value()?)),
            other => return Err(format!("link takes --port N and --token-file PATH, not '{other}'")),
        }
    }
    let port = match port {
        Some((name, v)) => {
            let v = v.to_string_lossy();
            v.parse().map_err(|_| format!("{name} must be a port number, got '{v}'"))?
        }
        None => crate::DEFAULT_PORT,
    };
    let token_file = token_file.ok_or("link needs --token-file PATH, the file longship was started with")?;
    Ok((port, token_file))
}

fn read_token(path: &Path) -> Result<String, String> {
    let file = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => format!("there is no token file at {file}. Is longship running?"),
        _ => format!("cannot read the token file {file}: {e}"),
    })?;
    let token = text.trim();
    // The token goes into a request header and a link: nothing but letters and digits.
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("{file} does not hold a token"));
    }
    Ok(token.to_string())
}

/// Whether the server on `port` takes the token, or why not.
fn ask_server(port: u16, token: &str) -> Result<(), String> {
    match status_of(port, token) {
        Ok(200) => Ok(()),
        Ok(401) => Err("the running longship does not accept the token in the file, which is from another run".into()),
        Ok(status) => Err(format!("the program on port {port} answered with status {status}. Is it longship?")),
        Err(e) => Err(format!("longship does not answer on port {port} ({e}). If it has just started, try again in a few seconds")),
    }
}

/// The HTTP status of one request that needs the token and no open vault. By hand, because
/// the binary has no HTTP client of its own and one that honours a proxy setting would be wrong.
fn status_of(port: u16, token: &str) -> std::io::Result<u16> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), PATIENCE)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    write!(
        stream,
        "GET /api/vault/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Longship-Token: {token}\r\nConnection: close\r\n\r\n"
    )?;
    // "HTTP/1.1 200": the status is all that is needed.
    let mut start = [0u8; 12];
    stream.read_exact(&mut start).map_err(|e| match e.kind() {
        // What a read timeout is called differs between systems.
        ErrorKind::WouldBlock | ErrorKind::TimedOut => std::io::Error::new(ErrorKind::TimedOut, "no reply in time"),
        _ => e,
    })?;
    std::str::from_utf8(&start)
        .ok()
        .and_then(|s| s.strip_prefix("HTTP/1.")?.get(2..)?.parse().ok())
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidData, "not an HTTP reply"))
}
