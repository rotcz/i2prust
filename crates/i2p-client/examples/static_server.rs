//! Minimal static HTTP/1.1 server used by the throughput tests.
//!
//! It serves files from a directory over plain TCP so that a local router, or a
//! local I2P instance whose `httpserver` tunnel points at this listener, has a
//! deterministic body of a known size. The repository had no large-object source:
//! every address-book target answers with a policy page (403), a redirect or
//! nothing at all, which is why they could not be measured past a few hundred
//! bytes.
//!
//! The example is started with the following command, which names the root
//! directory and the port:
//!   cargo run -p i2p-client --example static_server -- <dir> <port>
//!
//! The server answers GET and HEAD only, one request per connection
//! (`Connection: close`), so the client sees the same framing that a real
//! eepsite would produce for a file.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: static_server <dir> <port>");
        std::process::exit(2);
    }
    let root = PathBuf::from(&args[1]);
    let port: u16 = args[2].parse().expect("port");
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("static server on 127.0.0.1:{port} serving {}", root.display());
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let root = root.clone();
                std::thread::spawn(move || {
                    if let Err(e) = serve(s, &root) {
                        eprintln!("request failed: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accept failed: {e}"),
        }
    }
    Ok(())
}

fn serve(mut stream: TcpStream, root: &Path) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = stream.read(&mut buf)?;
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let mut lines = head.lines();
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    // Nothing outside the document root is ever served: every `..` sequence is
    // stripped from the requested path before it is joined to the root, so a
    // traversal attempt falls back to a harmless name within it.
    let rel = path.trim_start_matches('/').replace("..", "");
    let file = if rel.is_empty() {
        root.join("index.html")
    } else {
        root.join(rel)
    };
    if method != "GET" && method != "HEAD" {
        return respond(&mut stream, 405, "Method Not Allowed", b"", method == "HEAD");
    }
    match std::fs::read(&file) {
        Ok(body) => {
            let mime = if file.extension().and_then(|e| e.to_str()) == Some("html") {
                "text/html"
            } else {
                "application/octet-stream"
            };
            respond(&mut stream, 200, mime, &body, method == "HEAD")
        }
        Err(_) => respond(&mut stream, 404, "Not Found", b"not found\n", method == "HEAD"),
    }
}

fn respond(
    stream: &mut TcpStream,
    code: u16,
    ctype: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}
