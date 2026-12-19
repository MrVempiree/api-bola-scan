//! Minimal zero-dependency HTTP/1.1 client.
//!
//! `http://` targets use a native std::net implementation. The binary has
//! no TLS stack, so `https://` targets are fetched through the system
//! `curl` subprocess when it is on PATH (the same approach as
//! bundle-secrets-rust); without curl they get a clear error instead of a
//! fake scan. Headers and body are handed to curl via a config file on
//! stdin (`curl -K -`), never via argv, so credentials do not show up in
//! the process list and are never echoed in errors or logs.
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Response { pub status: u16, pub body: String }
#[derive(Debug, Clone)]
pub struct Url { pub https: bool, pub host: String, pub port: u16, pub base_path: String }

impl Url {
    fn scheme(&self) -> &'static str { if self.https { "https" } else { "http" } }
    fn authority(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        if self.port == default { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

pub fn parse_url(raw: &str) -> Result<Url, String> {
    let raw = raw.trim().trim_end_matches('/');
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("target must start with http:// or https://".into());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') { return Err("invalid host".into()); }
    if authority.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\') {
        return Err("invalid host".into());
    }
    let default_port = if https { 443 } else { 80 };
    // Bracketed IPv6 literal, optionally with :port.
    let (host, port) = if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']').map(|i| i + 1)) {
        let host = &authority[..=end];
        match authority[end + 1..].strip_prefix(':') {
            Some(p) => (host.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?),
            None if authority.len() == end + 1 => (host.to_string(), default_port),
            None => return Err("invalid host".into()),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?),
            _ => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() { return Err("invalid host".into()); }
    Ok(Url { https, host, port, base_path: path.to_string() })
}

fn full_path(url: &Url, path: &str) -> String {
    if url.base_path.is_empty() || path.starts_with(&url.base_path) { path.to_string() }
    else { format!("{}{}", url.base_path, path) }
}

pub fn request(url: &Url, method: &str, path: &str, headers: &[(String,String)], body: Option<&str>, timeout: Duration) -> Result<Response, String> {
    if url.https {
        return curl_request("curl", url, method, path, headers, body, timeout);
    }
    native_request(url, method, path, headers, body, timeout)
}

fn native_request(url: &Url, method: &str, path: &str, headers: &[(String,String)], body: Option<&str>, timeout: Duration) -> Result<Response, String> {
    let host = url.host.trim_start_matches('[').trim_end_matches(']');
    let addr = (host, url.port).to_socket_addrs().map_err(|e| e.to_string())?
        .next().ok_or("host did not resolve")?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let full = full_path(url, path);
    let mut req = format!("{method} {full} HTTP/1.1\r\nHost: {}\r\nUser-Agent: vempire-security-tool\r\nAccept: application/json\r\nConnection: close\r\n", url.authority());
    for (k, v) in headers { req.push_str(&format!("{k}: {v}\r\n")); }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if let Some(b) = body { req.push_str(b); }
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => { raw.extend_from_slice(&buf[..n]); if raw.len() > 2_000_000 { break; } }
            Err(e) if raw.is_empty() => return Err(e.to_string()),
            Err(_) => break,
        }
    }
    parse_response(&String::from_utf8_lossy(&raw))
}

/// Parse a raw HTTP response (status line + headers + body). Interim 1xx
/// header blocks (e.g. 100 Continue) are skipped. Chunked bodies are
/// dechunked; curl normally decodes those itself.
fn parse_response(text: &str) -> Result<Response, String> {
    let mut rest = text;
    loop {
        let status: u16 = rest.split_whitespace().nth(1)
            .and_then(|s| s.parse().ok()).ok_or("malformed HTTP response")?;
        let (head, body) = match rest.split_once("\r\n\r\n") {
            Some((h, b)) => (h, b),
            None => match rest.split_once("\n\n") {
                Some((h, b)) => (h, b),
                None => return Err("malformed HTTP response".into()),
            },
        };
        if (100..200).contains(&status) && status != 101 && body.starts_with("HTTP/") {
            rest = body;
            continue;
        }
        let mut body = body.to_string();
        if head.to_lowercase().contains("transfer-encoding: chunked") { body = dechunk(&body); }
        if body.len() > 2_000_000 { body.truncate(2_000_000); }
        return Ok(Response { status, body });
    }
}

/// Escape a value for a double-quoted curl config string.
fn curl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn validate_header(k: &str, v: &str) -> Result<(), String> {
    let token = |c: char| c.is_ascii_alphanumeric()
        || matches!(c, '!' | '#' | '$' | '%' | '&' | '\'' | '*' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~');
    if k.is_empty() || !k.chars().all(token) { return Err("invalid header name".into()); }
    if v.chars().any(|c| c == '\r' || c == '\n' || (c.is_control() && c != '\t')) {
        return Err("invalid header value".into());
    }
    Ok(())
}

/// Build the curl config handed over on stdin. Kept separate so tests can
/// prove credentials travel in the config (stdin), not in argv.
fn curl_config(url: &Url, method: &str, path: &str, headers: &[(String,String)], body: Option<&str>, timeout: Duration) -> Result<String, String> {
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return Err("invalid method".into());
    }
    let full = full_path(url, path);
    if full.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\') {
        return Err("invalid path".into());
    }
    let secs = timeout.as_secs_f64().max(0.1);
    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{}://{}{}\"\n", url.scheme(), url.authority(), curl_escape(&full)));
    cfg.push_str(&format!("request = \"{}\"\n", method));
    cfg.push_str("user-agent = \"vempire-security-tool\"\n");
    cfg.push_str("header = \"Accept: application/json\"\n");
    for (k, v) in headers {
        validate_header(k, v)?;
        cfg.push_str(&format!("header = \"{}: {}\"\n", k, curl_escape(v)));
    }
    if let Some(b) = body {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        cfg.push_str(&format!("data-binary = \"{}\"\n", curl_escape(b)));
    }
    cfg.push_str(&format!("max-time = {secs:.3}\n"));
    cfg.push_str(&format!("connect-timeout = {secs:.3}\n"));
    // Bound memory like the native client; oversized bodies fail cleanly.
    cfg.push_str("max-filesize = 4000000\n");
    Ok(cfg)
}

fn curl_request(program: &str, url: &Url, method: &str, path: &str, headers: &[(String,String)], body: Option<&str>, timeout: Duration) -> Result<Response, String> {
    let cfg = curl_config(url, method, path, headers, body, timeout)?;
    // -s: silent, -i: include response headers so status/body parsing
    // matches the native client. No -L: redirects are reported, not
    // followed, exactly like the native client.
    let mut child = Command::new(program)
        .args(["-s", "-i", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "https:// targets need curl on PATH (this zero-dependency build has no TLS stack); install curl or use an http:// staging/local endpoint you are authorised to test".to_string()
            } else {
                "could not run curl for https:// target".to_string()
            }
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        // Ignore broken-pipe here; the exit status below reports failure.
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child.wait_with_output()
        .map_err(|_| "curl failed while fetching https:// target".to_string())?;
    if !out.status.success() {
        // Never surface curl stderr verbatim: keep errors free of any
        // header/body material. Exit code is enough to debug (e.g. 6 DNS,
        // 7 connect, 28 timeout, 60 TLS verification).
        let code = out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
        return Err(format!("curl failed for https:// target (exit {code}); check the host, TLS certificate and network"));
    }
    parse_response(&String::from_utf8_lossy(&out.stdout))
}

fn dechunk(s: &str) -> String {
    let mut out = String::new(); let mut rest = s;
    loop {
        let Some(nl) = rest.find("\r\n") else { break };
        let Ok(size) = usize::from_str_radix(rest[..nl].trim(), 16) else { break };
        if size == 0 { break; }
        let start = nl + 2; let end = (start + size).min(rest.len());
        out.push_str(&rest[start..end]);
        if end + 2 > rest.len() { break; }
        rest = &rest[end + 2..];
    }
    if out.is_empty() { s.to_string() } else { out }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c) }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_https_defaults() {
        let u = parse_url("https://example.com/graphql").unwrap();
        assert!(u.https);
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.base_path, "/graphql");
        assert_eq!(u.authority(), "example.com");
        let u = parse_url("https://example.com:8443").unwrap();
        assert_eq!(u.port, 8443);
        assert_eq!(u.authority(), "example.com:8443");
        let u = parse_url("http://127.0.0.1:8765").unwrap();
        assert!(!u.https);
        assert_eq!(u.port, 8765);
    }

    #[test]
    fn parse_rejects_bad_targets() {
        assert!(parse_url("ftp://example.com").is_err());
        assert!(parse_url("https://user:pass@example.com").is_err());
        assert!(parse_url("https://").is_err());
        assert!(parse_url("https://example.com:notaport").is_err());
    }

    #[test]
    fn curl_config_keeps_secrets_out_of_argv_shape() {
        let u = parse_url("https://example.com/graphql").unwrap();
        let headers = vec![("Authorization".to_string(), "Bearer s3cr3t-value".to_string())];
        let cfg = curl_config(&u, "POST", "/graphql", &headers, Some("{\"query\":\"{ __typename }\"}"), Duration::from_secs(5)).unwrap();
        assert!(cfg.contains("url = \"https://example.com/graphql\""));
        assert!(cfg.contains("request = \"POST\""));
        assert!(cfg.contains("header = \"Authorization: Bearer s3cr3t-value\""));
        assert!(cfg.contains("data-binary = \"{\\\"query\\\":\\\"{ __typename }\\\"}\""));
        assert!(cfg.contains("header = \"Content-Type: application/json\""));
    }

    #[test]
    fn curl_config_rejects_header_injection() {
        let u = parse_url("https://example.com").unwrap();
        let bad = vec![("Authorization".to_string(), "Bearer x\r\nInjected: 1".to_string())];
        assert!(curl_config(&u, "GET", "/", &bad, None, Duration::from_secs(1)).is_err());
        let bad_name = vec![("Bad Name".to_string(), "v".to_string())];
        assert!(curl_config(&u, "GET", "/", &bad_name, None, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn parse_response_status_and_body() {
        let r = parse_response("HTTP/2 200\r\ncontent-type: application/json\r\n\r\n{\"data\":{}}").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, "{\"data\":{}}");
        let r = parse_response("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"no\"}").unwrap();
        assert_eq!(r.status, 401);
        assert!(parse_response("garbage").is_err());
    }

    #[test]
    fn missing_curl_clear_error_no_secret() {
        let u = parse_url("https://example.com/graphql").unwrap();
        let headers = vec![("Authorization".to_string(), "Bearer s3cr3t-value".to_string())];
        let e = curl_request("curl-definitely-not-installed-xyz", &u, "POST", "/graphql", &headers, Some("{}"), Duration::from_secs(1))
            .err().unwrap();
        assert!(e.contains("curl on PATH"), "{e}");
        assert!(!e.contains("s3cr3t-value"));
    }

    #[cfg(unix)]
    #[test]
    fn fake_curl_roundtrip_headers_body_status() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vempire-fake-curl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("curl");
        let capture = dir.join("stdin.txt");
        let argv = dir.join("argv.txt");
        std::fs::write(&script, format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nprintf 'HTTP/2 201\\r\\ncontent-type: application/json\\r\\n\\r\\n{{\"ok\":true}}'\n",
            argv.display(), capture.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let u = parse_url("https://example.com:8443/graphql").unwrap();
        let headers = vec![("Authorization".to_string(), "Bearer s3cr3t-value".to_string())];
        let r = curl_request(script.to_str().unwrap(), &u, "POST", "/graphql", &headers,
            Some("{\"query\":\"{ __typename }\"}"), Duration::from_secs(5)).unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.body, "{\"ok\":true}");
        let stdin_cfg = std::fs::read_to_string(&capture).unwrap();
        assert!(stdin_cfg.contains("https://example.com:8443/graphql"));
        assert!(stdin_cfg.contains("Authorization: Bearer s3cr3t-value"));
        let argv_text = std::fs::read_to_string(&argv).unwrap();
        assert!(!argv_text.contains("s3cr3t-value"), "secret leaked into argv: {argv_text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
