//! Test builds only: drives the real app without its window.
//!   FusionScanner.exe --selftest <steps.json> <out.jsonl>
//! Each step is {"cmd": "...", "args": {...}, "wait": "done", "what": "clamav", "timeout": 120}.
//! Every reply and every event the page would get is written as one JSON line.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::core::{Core, Notify, Paths};
use crate::native::NativeHost;

pub fn run(script: &str, out: &str) {
    let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| d.into());
    let exe = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| ".".into());
    let data = std::env::var_os("FSCAN_TEST_DATA").map(PathBuf::from).unwrap_or_else(|| env("LOCALAPPDATA", ".").join("FusionScanner"));
    let file = Arc::new(Mutex::new(std::fs::File::create(out).expect("out file")));
    let line = {
        let file = file.clone();
        move |v: Value| {
            let mut f = file.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(f, "{v}");
            let _ = f.flush();
        }
    };
    let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let (ev2, line2) = (events.clone(), line.clone());
    let notify: Notify = Arc::new(move |v: Value| {
        // Progress is too chatty to keep whole; the last one of a scan still shows in "done".
        if v["t"] != "progress" && v["t"] != "title" {
            line2(json!({"ev": v}));
        }
        ev2.lock().unwrap_or_else(|e| e.into_inner()).push(v);
    });
    let paths = Paths {
        engines: exe.join("engines"),
        data,
        program_data: env("ProgramData", "C:\\ProgramData"),
        program_files: env("ProgramFiles", "C:\\Program Files"),
        system32: env("SystemRoot", "C:\\Windows").join("System32"),
    };
    let steps: Vec<Value> = std::fs::read(script).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut core = Core::new(Box::new(NativeHost { hwnd: 0 }), paths, notify, true);
    for (i, s) in steps.iter().enumerate() {
        if let Some(ms) = s["sleep"].as_u64() {
            std::thread::sleep(Duration::from_millis(ms));
            continue;
        }
        // Changes a file between steps, as another program might.
        if let Some(f) = s["append"].as_str() {
            use std::io::Write as _;
            let ok = std::fs::OpenOptions::new().append(true).open(f).and_then(|mut h| h.write_all(b"!")).is_ok();
            line(json!({"step": i, "append": f, "ok": ok}));
            continue;
        }
        let cmd = s["cmd"].as_str().unwrap_or("");
        let mark = events.lock().unwrap_or_else(|e| e.into_inner()).len();
        let t = Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.handle(cmd, &s["args"])));
        match r {
            Ok(Ok(v)) => line(json!({"step": i, "cmd": cmd, "ok": true, "value": v, "ms": t.elapsed().as_millis() as u64})),
            Ok(Err(e)) => line(json!({"step": i, "cmd": cmd, "ok": false, "error": e})),
            Err(_) => line(json!({"step": i, "cmd": cmd, "ok": false, "error": "PANIC"})),
        }
        if let Some(want) = s["wait"].as_str() {
            let limit = Duration::from_secs(s["timeout"].as_u64().unwrap_or(300));
            let found = loop {
                let hit = events.lock().unwrap_or_else(|e| e.into_inner())[mark..].iter().any(|e| e["t"] == want && (s["what"].is_null() || e["what"] == s["what"] || e["engine"] == s["what"]));
                if hit {
                    break true;
                }
                if t.elapsed() > limit {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            line(json!({"step": i, "waited": want, "arrived": found, "ms": t.elapsed().as_millis() as u64}));
        }
    }
    core.shared.shutdown();
    line(json!({"end": true}));
}

/// Test builds only: the real app behind a small local web server instead of
/// its own window, so a browser on the test PC can drive the real page.
///   FusionScanner.exe --serve <port>
/// The page's bridge (window.ipc, fsReply, fsEvent) is carried over HTTP.
pub fn serve(port: u16) {
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    let env = |k: &str, d: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_else(|| d.into());
    let exe = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| ".".into());
    let data = std::env::var_os("FSCAN_TEST_DATA").map(PathBuf::from).unwrap_or_else(|| env("LOCALAPPDATA", ".").join("FusionScanner"));
    let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ev2 = events.clone();
    let notify: Notify = Arc::new(move |v: Value| ev2.lock().unwrap_or_else(|e| e.into_inner()).push(v));
    let paths = Paths {
        engines: exe.join("engines"),
        data: data.clone(),
        program_data: env("ProgramData", "C:\\ProgramData"),
        program_files: env("ProgramFiles", "C:\\Program Files"),
        system32: env("SystemRoot", "C:\\Windows").join("System32"),
    };
    let core = Arc::new(Mutex::new(Core::new(Box::new(NativeHost { hwnd: 0 }), paths, notify, true)));
    let shim = format!(
        "{}\n;window.ipc={{postMessage(m){{fetch('/ipc',{{method:'POST',body:m}}).then(r=>r.json()).then(j=>window.fsReply(j.id,j.ok,j.value));}}}};\n(async()=>{{let n=0;for(;;){{try{{const r=await fetch('/events?after='+n);const a=await r.json();for(const e of a){{n++;if(e.t==='title')document.title=e.text;else if(window.fsEvent)window.fsEvent(e);}}}}catch(e){{await new Promise(r=>setTimeout(r,400));}}}}}})();\n",
        crate::look::init_script(&data, "fusionscanner")
    );
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("port");
    let quit = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for conn in listener.incoming() {
        if quit.load(std::sync::atomic::Ordering::SeqCst) {
            break;
        }
        let Ok(mut c) = conn else { continue };
        let (core, events, shim, quit) = (core.clone(), events.clone(), shim.clone(), quit.clone());
        std::thread::spawn(move || {
            let mut r = BufReader::new(c.try_clone().expect("clone"));
            let mut first = String::new();
            if r.read_line(&mut first).is_err() {
                return;
            }
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = r.read_exact(&mut body);
            let mut parts = first.split_whitespace();
            let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let send = |c: &mut std::net::TcpStream, code: &str, kind: &str, bytes: &[u8]| {
                let _ = c.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nContent-Security-Policy: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", bytes.len(), crate::shell::CSP).as_bytes());
                let _ = c.write_all(bytes);
            };
            match (method, path) {
                ("POST", "/ipc") => {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let cmd = v["cmd"].as_str().unwrap_or("").to_string();
                    let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.lock().unwrap_or_else(|e| e.into_inner()).handle(&cmd, &v["args"]))) {
                        Ok(Ok(val)) => json!({"id": v["id"], "ok": true, "value": val}),
                        Ok(Err(e)) => json!({"id": v["id"], "ok": false, "value": e}),
                        Err(_) => json!({"id": v["id"], "ok": false, "value": "PANIC"}),
                    };
                    send(&mut c, "200 OK", "application/json", out.to_string().as_bytes());
                }
                ("GET", "/events") => {
                    let after: usize = query.strip_prefix("after=").and_then(|x| x.parse().ok()).unwrap_or(0);
                    let t = Instant::now();
                    loop {
                        let got: Vec<Value> = events.lock().unwrap_or_else(|e| e.into_inner()).iter().skip(after).cloned().collect();
                        if !got.is_empty() || t.elapsed() > Duration::from_secs(8) {
                            send(&mut c, "200 OK", "application/json", Value::Array(got).to_string().as_bytes());
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                    }
                }
                ("POST", "/quit") => {
                    core.lock().unwrap_or_else(|e| e.into_inner()).shared.shutdown();
                    quit.store(true, std::sync::atomic::Ordering::SeqCst);
                    send(&mut c, "200 OK", "text/plain", b"bye");
                    std::process::exit(0);
                }
                ("GET", "/shim.js") => send(&mut c, "200 OK", "text/javascript", shim.as_bytes()),
                ("GET", p) => {
                    let name = if p == "/" { "index.html" } else { p.trim_start_matches('/') };
                    match crate::web_file(name) {
                        // The bridge goes in ahead of the page's own scripts.
                        Some((b, kind)) if name == "index.html" => {
                            let html = String::from_utf8_lossy(b).replacen("<script", "<script src=\"shim.js\"></script>\n<script", 1);
                            send(&mut c, "200 OK", kind, html.as_bytes())
                        }
                        Some((b, kind)) => send(&mut c, "200 OK", kind, b),
                        None => send(&mut c, "404 Not Found", "text/plain", b"no"),
                    }
                }
                _ => send(&mut c, "405 Method Not Allowed", "text/plain", b"no"),
            }
        });
    }
}
