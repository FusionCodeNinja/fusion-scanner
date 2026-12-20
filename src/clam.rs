//! ClamAV. The scanner runs as clamd.exe, a child of this app that listens on
//! 127.0.0.1 only: its database is loaded once (about half a minute) and every
//! file after that is checked at once. freshclam.exe updates the database.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// What clamd said about one file.
#[derive(Debug, PartialEq, Clone)]
pub enum Reply {
    Clean,
    Found(String),
    Error(String),
}

/// "C:\x\a.exe: Win.Test.EICAR_HDB-1 FOUND" / "...: OK" / "...: Can't open file ERROR"
pub fn parse_reply(line: &str) -> Reply {
    let l = line.trim_end_matches(['\0', '\n', '\r']).trim();
    let tail = l.rfind(": ").map(|i| &l[i + 2..]).unwrap_or(l);
    if tail == "OK" {
        Reply::Clean
    } else if let Some(n) = tail.strip_suffix(" FOUND") {
        Reply::Found(n.trim().to_string())
    } else if let Some(e) = tail.strip_suffix(" ERROR") {
        Reply::Error(e.trim().to_string())
    } else {
        Reply::Error(if l.is_empty() { "ClamAV gave no answer".into() } else { l.to_string() })
    }
}

/// The header at the start of a .cvd or .cld file:
/// ClamAV-VDB:18 Dec 2026 06-28 +0000:28215:355844:90:md5:sig:builder:stime
pub fn db_header(p: &Path) -> Option<(String, u64, u64)> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut b = [0u8; 512];
    let n = f.read(&mut b).ok()?;
    let s = String::from_utf8_lossy(&b[..n]);
    let mut it = s.split(':');
    if it.next()? != "ClamAV-VDB" {
        return None;
    }
    let when = it.next()?.to_string();
    let ver = it.next()?.trim().parse().ok()?;
    let sigs = it.next()?.trim().parse().unwrap_or(0);
    Some((when, ver, sigs))
}

/// What the database folder holds, for the Engines page.
pub fn db_info(dir: &Path) -> Value {
    let mut parts = Vec::new();
    let mut sigs = 0u64;
    let mut newest = String::new();
    for name in ["main", "daily", "bytecode"] {
        let h = ["cld", "cvd"].iter().filter_map(|e| db_header(&dir.join(format!("{name}.{e}")))).max_by_key(|h| h.1);
        if let Some((when, ver, n)) = h {
            sigs += n;
            if name == "daily" {
                newest = when.clone();
            }
            parts.push(json!({"name": name, "version": ver, "built": when, "signatures": n}));
        }
    }
    let ready = parts.iter().any(|p| p["name"] == "main") && parts.iter().any(|p| p["name"] == "daily");
    json!({"ready": ready, "parts": parts, "signatures": sigs, "built": newest})
}

/// A path as clamd.conf wants it.
fn conf_path(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

pub fn clamd_conf(port: u16, db: &Path, tmp: &Path, log: &Path, max_mb: u64, pua: bool) -> String {
    let mut s = String::new();
    s.push_str(&format!("TCPSocket {port}\r\nTCPAddr 127.0.0.1\r\n"));
    s.push_str(&format!("DatabaseDirectory {}\r\nTemporaryDirectory {}\r\nLogFile {}\r\n", conf_path(db), conf_path(tmp), conf_path(log)));
    s.push_str("LogFileMaxSize 2M\r\nLogTime yes\r\nForeground yes\r\nMaxThreads 8\r\nMaxConnectionQueueLength 30\r\n");
    s.push_str("ReadTimeout 600\r\nCommandReadTimeout 60\r\nConcurrentDatabaseReload no\r\nSelfCheck 0\r\n");
    s.push_str(&format!("MaxFileSize {max_mb}M\r\nMaxScanSize {}M\r\nStreamMaxLength {max_mb}M\r\n", (max_mb * 2).min(4000)));
    // A file ClamAV gives up on (too big, too deep) is named, not passed off as clean.
    s.push_str("AlertExceedsMax yes\r\n");
    s.push_str(&format!("DetectPUA {}\r\n", if pua { "yes" } else { "no" }));
    s
}

pub fn freshclam_conf(db: &Path, log: &Path) -> String {
    format!("DatabaseMirror database.clamav.net\r\nDatabaseDirectory {}\r\nUpdateLogFile {}\r\nForeground yes\r\nConnectTimeout 20\r\nReceiveTimeout 120\r\nTestDatabases yes\r\n", conf_path(db), conf_path(log))
}

fn free_port() -> Option<u16> {
    TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok().map(|a| a.port())
}

pub struct Clamd {
    child: Child,
    pub port: u16,
}

impl Drop for Clamd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Setup<'a> {
    pub exe: &'a Path,
    pub db: &'a Path,
    pub work: &'a Path,
    pub max_mb: u64,
    pub pua: bool,
}

impl Clamd {
    /// Starts clamd. It answers once the database is loaded; see `wait_ready`.
    pub fn start(s: &Setup, hide: impl Fn(&mut Command), adopt: impl Fn(u32)) -> Result<Clamd, String> {
        if !s.exe.is_file() {
            return Err("ClamAV isn't in the app's engines folder.".into());
        }
        if db_info(s.db)["ready"] != true {
            return Err("ClamAV has no virus database yet. Open Engines and press Update.".into());
        }
        let tmp = s.work.join("tmp");
        // A clamd that was ended mid-file can leave unpacked archive members here.
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| format!("Couldn't make {}: {e}", tmp.display()))?;
        let port = free_port().ok_or("Couldn't find a free port on this PC for ClamAV.")?;
        let conf = s.work.join("clamd.conf");
        let _ = std::fs::remove_file(&conf);
        std::fs::write(&conf, clamd_conf(port, s.db, &tmp, &s.work.join("clamd.log"), s.max_mb, s.pua)).map_err(|e| format!("Couldn't write {}: {e}", conf.display()))?;
        let mut c = Command::new(s.exe);
        c.arg(format!("--config-file={}", conf.display())).current_dir(s.exe.parent().unwrap_or(Path::new("."))).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        hide(&mut c);
        let child = c.spawn().map_err(|e| format!("Couldn't start ClamAV: {e}"))?;
        adopt(child.id());
        Ok(Clamd { child, port })
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Waits until clamd answers PING. `stop` ends the wait early.
    pub fn wait_ready(&mut self, limit: Duration, stop: impl Fn() -> bool) -> Result<(), String> {
        let t = Instant::now();
        loop {
            if !self.alive() {
                return Err("ClamAV stopped while loading its database. The clamd.log file in the app's data folder says why.".into());
            }
            if command(self.port, "PING", Duration::from_secs(3)).map(|r| r == "PONG").unwrap_or(false) {
                return Ok(());
            }
            if stop() {
                return Err("Stopped.".into());
            }
            if t.elapsed() > limit {
                return Err("ClamAV took too long to load its database.".into());
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    }
}

fn connect(port: u16, wait: Duration) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(3))?;
    s.set_read_timeout(Some(wait))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?;
    Ok(s)
}

fn read_reply(s: &mut TcpStream) -> std::io::Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 2048];
    loop {
        let n = s.read(&mut b)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&b[..n]);
        if out.contains(&0) || out.len() > 65536 {
            break;
        }
    }
    let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    Ok(String::from_utf8_lossy(&out[..end]).trim().to_string())
}

/// One clamd command (PING, VERSION, RELOAD) and its answer.
pub fn command(port: u16, cmd: &str, wait: Duration) -> std::io::Result<String> {
    let mut s = connect(port, wait)?;
    s.write_all(format!("z{cmd}\0").as_bytes())?;
    read_reply(&mut s)
}

/// Has clamd check one file. A plain path is read by clamd itself; a path
/// with other letters is sent through the connection, because clamd on
/// Windows can't be trusted with their spelling.
pub fn scan_file(port: u16, p: &Path, open_as: &Path, size: u64, max_bytes: u64) -> Reply {
    let text = p.to_string_lossy();
    // clamd opens the path the Win32 way: long paths fail, and a name Windows
    // would rewrite (a trailing dot, a device name) would be the wrong file.
    let plain = text.is_ascii() && !text.contains(['\n', '\r']) && text.len() < 240 && !odd_name(p);
    let wait = Duration::from_secs(900);
    let r = (|| -> std::io::Result<String> {
        let mut s = connect(port, wait)?;
        if plain {
            s.write_all(format!("zSCAN {text}\0").as_bytes())?;
            return read_reply(&mut s);
        }
        if size > max_bytes {
            return Ok("stream: too large to send ERROR".into());
        }
        let mut f = std::fs::File::open(open_as)?;
        s.write_all(b"zINSTREAM\0")?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            s.write_all(&(n as u32).to_be_bytes())?;
            s.write_all(&buf[..n])?;
        }
        s.write_all(&0u32.to_be_bytes())?;
        read_reply(&mut s)
    })();
    match r {
        Ok(l) => parse_reply(&l),
        Err(e) => Reply::Error(format!("ClamAV couldn't check it: {e}")),
    }
}

pub fn engine_dir(engines: &Path) -> PathBuf {
    engines.join("clamav")
}

/// True for a file name Windows quietly turns into another one when it is
/// opened the usual way: a trailing dot or space, or a device name such as NUL.
pub fn odd_name(p: &Path) -> bool {
    let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else { return true };
    if name.ends_with('.') || name.ends_with(' ') {
        return true;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit())
}
