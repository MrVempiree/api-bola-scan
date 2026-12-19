use api_bola_scan::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn serve(vulnerable: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (status, body): (u16, String) = if !vulnerable {
                (401, "{\"error\":\"unauthorized\"}".into())
            } else if path == "/api/users/1" || path == "/api/users/2" {
                let id = path.rsplit('/').next().unwrap();
                (200, format!("{{\"id\":{id},\"name\":\"user{id}\"}}"))
            } else if path == "/api/users" {
                (200, "[{\"id\":1,\"password_hash\":\"$2b$12$abcdefghijklmnopqrstuv\"},{\"id\":2}]".into())
            } else if path.starts_with("/api/users/") && path.contains("/orders/1") {
                (200, "{\"id\":1,\"owner_id\":1}".into())
            } else if path.starts_with("/api/orders?user_id=") {
                let id = path.rsplit('=').next().unwrap();
                (200, format!("[{{\"id\":9,\"user_id\":{id}}}]"))
            } else if path == "/api/me" || path == "/api/profile" {
                (200, "{\"id\":1,\"email\":\"a@example.com\"}".into())
            } else if path == "/api/admin" {
                (200, "{\"admin\":true}".into())
            } else if path == "/api/debug" {
                (500, "Traceback in /var/www/app.py exception error".into())
            } else { (404, "{\"error\":\"not found\"}".into()) };
            let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[test] fn extract_ids() {
    assert_eq!(extract_id("{\"id\": 42}").as_deref(), Some("42"));
    assert_eq!(extract_id("{\"user_id\":\"abc-1\"}").as_deref(), Some("abc-1"));
    assert_eq!(extract_id("{}"), None);
}
#[test] fn sensitive_labels_only() {
    let p = sensitive_patterns("{\"password_hash\":\"$2b$12$secretvalue\"}");
    assert!(p.contains(&"bcrypt password hash"));
    assert!(!format!("{p:?}").contains("secretvalue"));
}
#[test] fn jwt_detection() {
    assert!(is_jwt("{\"t\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart\"}"));
    assert!(!is_jwt("hello.world"));
}
#[test] fn verbose_detection() {
    assert!(!verbose_patterns("Traceback (most recent call last)").is_empty());
    assert!(verbose_patterns("{\"error\":\"not found\"}").is_empty());
}
#[test] fn https_target_accepted() {
    // HTTPS is fetched via the system curl subprocess; construction must
    // accept the target (no network call is made here).
    let s = Scanner::new("https://example.com", vec!["1".into(),"2".into()], Duration::from_secs(1), Duration::ZERO).unwrap();
    assert!(s.url.https);
    assert_eq!(s.url.port, 443);
}
#[test] fn vulnerable_fixture_flagged() {
    let target = serve(true);
    let mut s = Scanner::new(&target, vec!["1".into(),"2".into()], Duration::from_secs(2), Duration::ZERO).unwrap();
    let findings = s.scan().unwrap();
    let checks: Vec<&str> = findings.iter().map(|x| x.check).collect();
    for expected in ["bola_idor","nested_bola","query_param_idor","unauthenticated_user_context","broken_authentication","excessive_data_exposure","verbose_error_disclosure"] {
        assert!(checks.contains(&expected), "missing {expected}: {checks:?}");
    }
    // No secret value echoed anywhere
    assert!(!format!("{findings:?}").contains("abcdefghijklmnopqrstuv"));
}
#[test] fn clean_fixture_silent() {
    let target = serve(false);
    let mut s = Scanner::new(&target, vec!["1".into(),"2".into()], Duration::from_secs(2), Duration::ZERO).unwrap();
    assert!(s.scan().unwrap().is_empty());
}
#[test] fn json_output_escapes() {
    let j = to_json("http://x\"y", &[], 3);
    assert!(j.contains("\\\"") && j.contains("\"finding_count\":0"));
}
