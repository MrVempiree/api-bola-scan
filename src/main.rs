use api_bola_scan::{to_json, Scanner};
use std::process::exit;
use std::time::Duration;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("api-bola-scan — BOLA/IDOR + broken-auth scanner (read-only GET probes)\n\nUsage: api-bola-scan <http(s)://target> [--ids 1,2] [--timeout 5] [--delay-ms 100] [--json]\nAuthorised testing only: scan APIs you own or have explicit permission to test.\nExit: 0 clean, 1 findings, 2 error.");
        exit(if args.is_empty() { 2 } else { 0 });
    }
    let target = args[0].clone();
    let mut ids = vec!["1".to_string(), "2".to_string()];
    let mut timeout = 5u64; let mut delay = 100u64; let mut json = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--ids" => { i += 1; ids = args.get(i).map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default(); }
            "--timeout" => { i += 1; timeout = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(5); }
            "--delay-ms" => { i += 1; delay = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(100); }
            other => { eprintln!("unknown argument: {other}"); exit(2); }
        }
        i += 1;
    }
    if ids.len() < 2 { eprintln!("--ids needs at least two ids"); exit(2); }
    let mut scanner = match Scanner::new(&target, ids, Duration::from_secs(timeout.max(1)), Duration::from_millis(delay)) {
        Ok(s) => s, Err(e) => { eprintln!("error: {e}"); exit(2); }
    };
    match scanner.scan() {
        Ok(findings) => {
            if json { println!("{}", to_json(&target, &findings, scanner.requests)); }
            else {
                println!("api-bola-scan — target: {target}\nRequests: {}\nFindings: {}", scanner.requests, findings.len());
                for x in &findings {
                    println!("\n[{}] {} — {}\n  Evidence: {}\n  Fix: {}", x.severity, x.check, x.route, x.evidence, x.fix);
                }
                if findings.is_empty() { println!("No findings on probed routes. Confirm manually before reporting."); }
            }
            exit(if findings.is_empty() { 0 } else { 1 });
        }
        Err(e) => { eprintln!("error: {e}"); exit(2); }
    }
}
