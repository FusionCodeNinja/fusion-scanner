//! Everything the page can ask for: scans, the engines and their updates,
//! quarantine, history and settings. Windows dialogs and Explorer come
//! through `Host`, so the logic runs in the Linux tests too. The page never
//! names a path to act on: it names a finding of the current scan, and this
//! side knows which file that is.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::checks;
use crate::clam::{self, Clamd, Reply};
use crate::others;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Up to this many files, every file is listed, clean ones too.
const LIST_ALL: usize = 300;
const HISTORY_MAX: usize = 100;
const FINDINGS_MAX: usize = 2000;
/// The most results sent to the page for one scan (threats come first).
const SEND_MAX: usize = 2000;
/// After this many, findings are no longer sent one by one while the scan runs.
const LIVE_MAX: usize = 200;

pub trait Host: Send + Sync {
    fn pick_files(&self, _title: &str, _spec: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    fn pick_folder(&self) -> Option<PathBuf> {
        None
    }
    fn show_file(&self, _p: &Path) {}
    fn open_folder(&self, _p: &Path) {}
    fn known_dir(&self, _which: &str) -> Option<PathBuf> {
        None
    }
    fn look_window(&self, _resolved: &Value) {}
    fn attention(&self) {}
    /// A folder only administrators can change, when the app runs with raised
    /// rights; the engines' settings files go there so nothing unraised can swap them.
    fn safe_work_dir(&self) -> Option<PathBuf> {
        None
    }
    /// 0 valid, 1 none, 2 tampered or distrusted, 3 couldn't be verified, 255 not checked here.
    fn signature(&self, _p: &Path) -> u8 {
        255
    }
    fn zone(&self, _p: &Path) -> Option<u32> {
        None
    }
}

pub type Notify = Arc<dyn Fn(Value) + Send + Sync>;

pub struct Paths {
    /// The folder beside the exe that holds clamav\ and yara\.
    pub engines: PathBuf,
    /// %LOCALAPPDATA%\FusionScanner
    pub data: PathBuf,
    pub program_data: PathBuf,
    pub program_files: PathBuf,
    pub system32: PathBuf,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hide(c: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let _ = c;
}

fn adopt(pid: u32) {
    #[cfg(windows)]
    crate::native::assign_to_job(pid);
    let _ = pid;
}

pub fn write_atomic(p: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("Couldn't make the folder {}: {e}", d.display()))?;
    }
    let tmp = p.with_extension("fs-tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("Couldn't save {}: {e}", p.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Couldn't save {}: {e}", p.display())
    })
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

/// The exact path, with Windows told not to tidy it: without this a name
/// ending in a dot, or a device name like NUL, opens some other file.
pub fn verbatim(p: &Path) -> PathBuf {
    if !cfg!(windows) {
        return p.to_path_buf();
    }
    let s = p.to_string_lossy();
    if s.starts_with("\\\\?\\") || s.starts_with("\\\\.\\") || s.contains('/') {
        return p.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("\\\\") {
        return PathBuf::from(format!("\\\\?\\UNC\\{rest}"));
    }
    let b = s.as_bytes();
    if b.len() >= 3 && b[1] == b':' && b[2] == b'\\' && !s.split('\\').any(|part| part == "." || part == "..") {
        let mut o = std::ffi::OsString::from("\\\\?\\");
        o.push(p.as_os_str());
        return PathBuf::from(o);
    }
    p.to_path_buf()
}

pub fn default_settings() -> Value {
    json!({"clamav": true, "defender": true, "yara": true, "checks": true, "keepLoaded": true, "pua": false, "maxMb": 1000})
}

fn clean_settings(v: &Value) -> Value {
    let mut s = default_settings();
    for k in ["clamav", "defender", "yara", "checks", "keepLoaded", "pua"] {
        if let Some(b) = v.get(k).and_then(|x| x.as_bool()) {
            s[k] = json!(b);
        }
    }
    if let Some(n) = v.get("maxMb").and_then(|x| x.as_u64()) {
        s["maxMb"] = json!(n.clamp(50, 2000));
    }
    s
}

// ---------------------------------------------------------------- one file

#[derive(Clone, Default)]
pub struct FileResult {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub kind: String,
    /// (engine, name)
    pub hits: Vec<(String, String)>,
    pub notes: Vec<(String, bool)>,
    pub errors: Vec<String>,
    /// Engines that did not look at this file (too big for them).
    pub skipped: Vec<String>,
    /// "", "quarantined", "deleted"
    pub state: String,
}

/// True when a match from this engine names known malware, false when it only says "look closer".
pub fn strong(engine: &str, name: &str) -> bool {
    match engine {
        "clamav" => !(name.starts_with("PUA.") || name.starts_with("Heuristics.")),
        "yara" => others::yara_is_malware(name),
        _ => true,
    }
}

impl FileResult {
    /// "threat", "suspicious", "error" or "clean".
    pub fn verdict(&self) -> &'static str {
        let named = self.hits.iter().any(|(e, n)| strong(e, n));
        if named {
            "threat"
        } else if !self.hits.is_empty() || self.notes.iter().any(|n| n.1) {
            "suspicious"
        } else if !self.errors.is_empty() {
            "error"
        } else {
            "clean"
        }
    }

    pub fn json(&self, id: usize) -> Value {
        json!({
            "id": id,
            "path": self.path.display().to_string(),
            "name": self.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
            "size": self.size,
            "sha256": self.sha256,
            "kind": self.kind,
            "verdict": self.verdict(),
            "hits": self.hits.iter().map(|(e, n)| json!({"engine": e, "name": n, "strong": strong(e, n)})).collect::<Vec<_>>(),
            "skipped": self.skipped,
            "notes": self.notes.iter().map(|(t, s)| json!({"text": t, "suspicious": s})).collect::<Vec<_>>(),
            "errors": self.errors,
            "state": self.state,
        })
    }
}

/// Reads the file once: its SHA-256 and its first bytes.
pub fn digest(p: &Path, stop: &AtomicBool) -> std::io::Result<(String, Vec<u8>, u64)> {
    let mut f = std::fs::File::open(verbatim(p))?;
    let mut h = Sha256::new();
    let mut head = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "stopped"));
        }
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if head.len() < 8192 {
            let take = (8192 - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((h.finalize().iter().map(|b| format!("{b:02x}")).collect(), head, total))
}

/// What the walk left out.
#[derive(Default)]
pub struct Walk {
    /// Folders Windows wouldn't let the app read.
    pub closed: usize,
    /// Files that are only in the cloud (OneDrive): reading them would download them.
    pub cloud: usize,
}

#[cfg(windows)]
fn cloud_only(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS
    m.file_attributes() & (0x1000 | 0x40000 | 0x400000) != 0
}

#[cfg(not(windows))]
fn cloud_only(_m: &std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
pub fn enumerate(roots: &[PathBuf], stop: &AtomicBool, seen: impl FnMut(usize)) -> Vec<(PathBuf, u64)> {
    enumerate_with(roots, stop, seen, &mut Walk::default())
}

/// Every file under the roots. A root that is a link is followed; links and
/// junctions found inside aren't, so a folder that points back at itself can't loop.
pub fn enumerate_with(roots: &[PathBuf], stop: &AtomicBool, mut seen: impl FnMut(usize), walk: &mut Walk) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = Vec::new();
    for r in roots {
        match std::fs::metadata(r) {
            Ok(m) if m.is_file() => {
                if cloud_only(&m) {
                    walk.cloud += 1;
                } else {
                    out.push((r.clone(), m.len()))
                }
            }
            Ok(m) if m.is_dir() => stack.push(r.clone()),
            _ => {}
        }
    }
    while let Some(d) = stack.pop() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            walk.closed += 1;
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                let m = e.metadata().ok();
                if m.as_ref().map(cloud_only).unwrap_or(false) {
                    walk.cloud += 1;
                    continue;
                }
                out.push((e.path(), m.map(|m| m.len()).unwrap_or(0)));
                if out.len() % 500 == 0 {
                    seen(out.len());
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- quarantine

const KEY: u8 = 0x5A;

/// Copies `src` to a new file `dst` with every byte flipped by the key, so the
/// held copy can't run or be opened by mistake. Returns the size and the
/// SHA-256 of the real (unflipped) content: of `src` when `hiding`, of `dst` when not.
fn recode(src: &Path, dst: &Path, hiding: bool) -> std::io::Result<(u64, String)> {
    let mut i = std::fs::File::open(verbatim(src))?;
    let mut o = std::fs::OpenOptions::new().write(true).create_new(true).open(verbatim(dst))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = i.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if hiding {
            h.update(&buf[..n]);
        }
        for b in &mut buf[..n] {
            *b ^= KEY;
        }
        if !hiding {
            h.update(&buf[..n]);
        }
        o.write_all(&buf[..n])?;
        total += n as u64;
    }
    o.sync_all()?;
    Ok((total, h.finalize().iter().map(|b| format!("{b:02x}")).collect()))
}

#[cfg(windows)]
fn write_zone(p: &Path, zone: u64) {
    let mut ads = verbatim(p).into_os_string();
    ads.push(":Zone.Identifier");
    let _ = std::fs::write(PathBuf::from(ads), format!("[ZoneTransfer]\r\nZoneId={zone}\r\n"));
}

#[cfg(not(windows))]
fn write_zone(_p: &Path, _zone: u64) {}

static QSEQ: AtomicU64 = AtomicU64::new(0);

pub struct Quarantine {
    pub dir: PathBuf,
}

/// Deletes a file, clearing a read-only mark first if that is what stopped it.
fn remove_hard(p: &Path) -> std::io::Result<()> {
    let v = verbatim(p);
    match std::fs::remove_file(&v) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let Ok(meta) = std::fs::metadata(&v) else { return Err(e) };
            let mut perm = meta.permissions();
            if !perm.readonly() {
                return Err(e);
            }
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            if std::fs::set_permissions(&v, perm).is_err() {
                return Err(e);
            }
            std::fs::remove_file(&v)
        }
        other => other,
    }
}

/// Says in plain words why a file could not be removed and what to do next.
fn remove_hint(e: &std::io::Error) -> String {
    match (e.kind(), e.raw_os_error()) {
        (std::io::ErrorKind::NotFound, _) => "It is no longer there. Microsoft Defender may have dealt with it already.".into(),
        (_, Some(32)) | (_, Some(33)) => "Another program has it open. Close that program and try again.".into(),
        (std::io::ErrorKind::PermissionDenied, _) => "Windows says this account is not allowed to change that file. Close Fusion Scanner, right-click it, choose Run as administrator, then scan the file again.".into(),
        _ => format!("Windows said: {e}"),
    }
}

impl Quarantine {
    fn index(&self) -> PathBuf {
        self.dir.join("index.json")
    }
    /// The list, or an error when the list file is there but can't be read:
    /// carrying on with an empty list would forget every held file.
    fn load(&self) -> Result<Vec<Value>, String> {
        let p = self.index();
        match std::fs::read(&p) {
            Ok(b) => serde_json::from_slice::<Value>(&b).ok().and_then(|v| v.as_array().cloned()).ok_or_else(|| format!("The quarantine list ({}) is damaged, so nothing was changed. The held files are still in that folder.", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(format!("Couldn't read the quarantine list: {e}")),
        }
    }
    pub fn list(&self) -> Vec<Value> {
        self.load().unwrap_or_default()
    }
    fn save(&self, items: &[Value]) -> Result<(), String> {
        write_atomic(&self.index(), &serde_json::to_vec_pretty(items).unwrap())
    }

    /// Locks the file away and removes it from where it was. The file must
    /// still be the one that was scanned.
    pub fn put(&self, r: &FileResult, zone: Option<u32>) -> Result<Value, String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("Couldn't make the quarantine folder: {e}"))?;
        let mut items = self.load()?;
        let name = r.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        // A new id every time: two files must never share a held copy.
        let (id, held, size, sha) = {
            let mut tries = 0;
            loop {
                let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                let id = format!("{}-{}-{}", nanos / 1_000_000, std::process::id(), QSEQ.fetch_add(1, Ordering::SeqCst));
                let held = self.dir.join(format!("{id}.fsq"));
                if items.iter().any(|x| x["id"] == id.as_str()) {
                    tries += 1;
                    if tries > 20 {
                        return Err("Couldn't name the quarantined copy. Try again.".into());
                    }
                    continue;
                }
                match recode(&r.path, &held, true) {
                    Ok((size, sha)) => break (id, held, size, sha),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 20 => tries += 1,
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::AlreadyExists {
                            let _ = std::fs::remove_file(&held);
                        }
                        return Err(format!("Couldn't read {name}: {e}. If Windows blocked it, Microsoft Defender has probably dealt with it already."));
                    }
                }
            }
        };
        if !r.sha256.is_empty() && sha != r.sha256 {
            let _ = std::fs::remove_file(&held);
            return Err(format!("{name} has changed since it was scanned, so it was left alone. Scan it again."));
        }
        let rec = json!({
            "id": id, "name": name, "from": r.path.display().to_string(), "size": size, "sha256": sha, "when": now(), "zone": zone,
            "why": r.hits.iter().map(|(e, n)| format!("{}: {n}", engine_name(e))).chain(r.notes.iter().filter(|n| n.1).map(|n| n.0.clone())).collect::<Vec<_>>(),
        });
        // The list is written first: a held copy must never be without its entry.
        items.push(rec.clone());
        if let Err(e) = self.save(&items) {
            let _ = std::fs::remove_file(&held);
            return Err(format!("{e} The file was left where it is."));
        }
        if let Err(e) = remove_hard(&r.path) {
            items.pop();
            let _ = self.save(&items);
            let _ = std::fs::remove_file(&held);
            return Err(format!("Couldn't remove {name} from its folder, so it was left where it is. {}", remove_hint(&e)));
        }
        Ok(rec)
    }

    fn held(&self, id: &str) -> Result<(PathBuf, usize, Vec<Value>), String> {
        if id.is_empty() || id.len() > 80 || !id.chars().all(|c| c.is_ascii_digit() || c == '-') {
            return Err("That file isn't in quarantine any more.".into());
        }
        let items = self.load()?;
        let i = items.iter().position(|x| x["id"] == id).ok_or("That file isn't in quarantine any more.")?;
        Ok((self.dir.join(format!("{id}.fsq")), i, items))
    }

    /// Puts the file back where it was. If something is there now, the name gets "(restored)".
    pub fn restore(&self, id: &str) -> Result<PathBuf, String> {
        let (held, i, mut items) = self.held(id)?;
        let from = PathBuf::from(items[i]["from"].as_str().unwrap_or(""));
        if from.as_os_str().is_empty() {
            return Err("The quarantine list doesn't say where this file came from.".into());
        }
        if let Some(d) = from.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("Couldn't make the folder {}: {e}", d.display()))?;
        }
        let stem = from.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        let ext = from.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
        let mut to = from.clone();
        let mut n = 0;
        // Never over a file that is there now, even one that appears this instant.
        let sha = loop {
            match recode(&held, &to, false) {
                Ok((_, sha)) => break sha,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 200 => {
                    n += 1;
                    to = from.with_file_name(if n == 1 { format!("{stem} (restored){ext}") } else { format!("{stem} (restored {n}){ext}") });
                }
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::AlreadyExists {
                        let _ = std::fs::remove_file(verbatim(&to));
                    }
                    return Err(format!("Couldn't put the file back: {e}"));
                }
            }
        };
        let want = items[i]["sha256"].as_str().unwrap_or("");
        if !want.is_empty() && want != sha {
            let _ = std::fs::remove_file(verbatim(&to));
            return Err("The held copy is damaged, so it wasn't put back. It is still in quarantine.".into());
        }
        if let Some(z) = items[i]["zone"].as_u64() {
            write_zone(&to, z);
        }
        items.remove(i);
        self.save(&items).map_err(|e| format!("The file is back at {}, but the quarantine list couldn't be updated: {e}", to.display()))?;
        let _ = std::fs::remove_file(&held);
        Ok(to)
    }

    pub fn destroy(&self, id: &str) -> Result<(), String> {
        let (held, i, mut items) = self.held(id)?;
        if held.exists() {
            std::fs::remove_file(&held).map_err(|e| format!("Couldn't delete it: {e}"))?;
        }
        items.remove(i);
        self.save(&items)
    }
}

pub fn engine_name(e: &str) -> &'static str {
    match e {
        "clamav" => "ClamAV",
        "defender" => "Microsoft Defender",
        "yara" => "YARA rules",
        _ => "Fusion checks",
    }
}

// ---------------------------------------------------------------- shared state

struct SideOut {
    hits: Vec<(String, String)>,
    unread: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Scan {
    pub id: u64,
    pub roots: Vec<PathBuf>,
    pub started: u64,
    pub files: Vec<FileResult>,
    pub total: usize,
    pub done: bool,
    pub summary: Value,
}

pub struct Shared {
    host: Box<dyn Host>,
    pub paths: Paths,
    notify: Notify,
    settings: Mutex<Value>,
    clamd: Mutex<Option<Clamd>>,
    pub scan: Mutex<Scan>,
    stop: AtomicBool,
    scanning: AtomicBool,
    updating: AtomicBool,
    defender_status: Mutex<Value>,
    next_id: AtomicU64,
    pub test_mode: bool,
    /// Where the ClamAV database is, once worked out.
    db: Mutex<Option<PathBuf>>,
    /// Files ClamAV failed on in the current scan (not counting ones too big for it).
    clam_fails: AtomicUsize,
    /// Where the engines' settings files and compiled rules go.
    work: PathBuf,
    /// A work folder made for this run only, removed at the end.
    work_is_temp: bool,
}

impl Shared {
    fn emit(&self, v: Value) {
        (self.notify)(v);
    }

    fn setting(&self, k: &str) -> bool {
        lock(&self.settings)[k].as_bool().unwrap_or(true)
    }

    fn max_mb(&self) -> u64 {
        lock(&self.settings)["maxMb"].as_u64().unwrap_or(1000)
    }

    /// The ClamAV database: beside the engine when that folder can be written,
    /// else a copy in the app's data. Worked out once; a copy is made whole or not at all.
    pub fn db_dir(&self) -> PathBuf {
        let mut g = lock(&self.db);
        if let Some(d) = g.as_ref() {
            return d.clone();
        }
        let d = self.find_db_dir();
        *g = Some(d.clone());
        d
    }

    fn find_db_dir(&self) -> PathBuf {
        let beside = clam::engine_dir(&self.paths.engines).join("database");
        let own = self.paths.data.join("clamav-db");
        let version = |d: &Path| clam::db_info(d)["parts"].as_array().and_then(|p| p.iter().find(|x| x["name"] == "daily").and_then(|x| x["version"].as_u64())).unwrap_or(0);
        let own_ready = clam::db_info(&own)["ready"] == true;
        // A copy made earlier is used, unless a newer app brought a newer database.
        if own_ready && version(&own) >= version(&beside) {
            return own;
        }
        let probe = beside.join(".fs-write-test");
        if beside.is_dir() && std::fs::write(&probe, b"x").is_ok() {
            let _ = std::fs::remove_file(&probe);
            if !own_ready {
                return beside;
            }
        }
        // Read-only install folder (or a newer bundled database): work from a copy.
        if beside.is_dir() && std::fs::create_dir_all(&own).is_ok() {
            if let Ok(rd) = std::fs::read_dir(&beside) {
                for e in rd.flatten() {
                    let name = e.file_name();
                    let low = name.to_string_lossy().to_ascii_lowercase();
                    if !(low.ends_with(".cvd") || low.ends_with(".cld") || low.ends_with(".sign")) {
                        continue;
                    }
                    let tmp = own.join(format!("{low}.fs-tmp"));
                    let whole = std::fs::copy(e.path(), &tmp).ok() == e.metadata().ok().map(|m| m.len());
                    if whole {
                        if let Some((stem, ext)) = low.rsplit_once('.') {
                            if ext != "sign" {
                                let _ = std::fs::remove_file(own.join(format!("{stem}.{}", if ext == "cvd" { "cld" } else { "cvd" })));
                            }
                        }
                        if std::fs::rename(&tmp, own.join(&name)).is_ok() {
                            continue;
                        }
                    }
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
        own
    }

    /// The compiled rules in use and the small note beside them: the user's own
    /// (updated or imported) set, else the set that came with the app.
    /// Rules are only ever kept compiled. Their readable text looks like malware
    /// to an antivirus, which then deletes it.
    fn yara_set(&self) -> (PathBuf, PathBuf) {
        let own = self.paths.data.join("yara");
        if own.join("rules.yarc").is_file() {
            (own.join("rules.yarc"), own.join("rules.json"))
        } else {
            let b = others::yara_dir(&self.paths.engines).join("rules");
            (b.join("core.yarc"), b.join("core.json"))
        }
    }

    fn yara_state(&self) -> Value {
        let (rules, note) = self.yara_set();
        let mut v = std::fs::read(&note).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(|v| v.is_object()).unwrap_or_else(|| json!({}));
        v["ready"] = json!(rules.is_file());
        for k in ["name", "built"] {
            if !v[k].is_string() {
                v[k] = json!("");
            }
        }
        if !v["rules"].is_u64() {
            v["rules"] = json!(0);
        }
        v
    }

    fn defender_exe(&self) -> Option<PathBuf> {
        others::defender_exe(&self.paths.program_data, &self.paths.program_files)
    }

    pub fn engines(&self) -> Value {
        let cdir = clam::engine_dir(&self.paths.engines);
        let ydir = others::yara_dir(&self.paths.engines);
        let s = lock(&self.settings).clone();
        let loaded = lock(&self.clamd).as_mut().map(|c| c.alive()).unwrap_or(false);
        let mut clamav = clam::db_info(&self.db_dir());
        clamav["installed"] = json!(cdir.join("clamd.exe").is_file() || self.test_mode && cdir.join("clamd").is_file());
        clamav["loaded"] = json!(loaded);
        clamav["on"] = s["clamav"].clone();
        let mut yara = self.yara_state();
        yara["installed"] = json!(ydir.join("yara64.exe").is_file());
        yara["on"] = s["yara"].clone();
        let mut defender = lock(&self.defender_status).clone();
        defender["installed"] = json!(self.defender_exe().is_some());
        defender["on"] = s["defender"].clone();
        json!({"clamav": clamav, "yara": yara, "defender": defender, "checks": {"on": s["checks"], "installed": true, "ready": true}})
    }

    /// Asks Windows about Defender once, in the background (it takes a second or two).
    fn learn_defender(self: &Arc<Self>) {
        let sh = self.clone();
        std::thread::spawn(move || {
            let ps = sh.paths.system32.join("WindowsPowerShell").join("v1.0").join("powershell.exe");
            if !ps.is_file() {
                return;
            }
            let script = "$s = Get-MpComputerStatus -ErrorAction Stop; [pscustomobject]@{ service = [bool]$s.AMServiceEnabled; antivirus = [bool]$s.AntivirusEnabled; realtime = [bool]$s.RealTimeProtectionEnabled; version = [string]$s.AntivirusSignatureVersion; built = $s.AntivirusSignatureLastUpdated.ToString('d MMM yyyy'); engine = [string]$s.AMEngineVersion } | ConvertTo-Json -Compress";
            let mut c = Command::new(ps);
            c.args(["-NoProfile", "-NonInteractive", "-Command", script]).stdin(Stdio::null()).stderr(Stdio::null());
            hide(&mut c);
            let v = c.output().ok().and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok()).filter(|v| v.is_object());
            let st = match v {
                Some(mut v) => {
                    v["ready"] = json!(v["service"] == true && v["antivirus"] == true);
                    v
                }
                None => json!({"ready": false, "unknown": true}),
            };
            *lock(&sh.defender_status) = st;
            sh.emit(json!({"t": "engines", "engines": sh.engines()}));
        });
    }

    // ------------------------------------------------------------ ClamAV

    /// Makes sure clamd is running and its database loaded. Returns its port.
    fn clamd_port(&self) -> Result<u16, String> {
        {
            let mut g = lock(&self.clamd);
            if let Some(c) = g.as_mut() {
                if c.alive() {
                    return Ok(c.port);
                }
                *g = None;
            }
        }
        let dir = clam::engine_dir(&self.paths.engines);
        let exe = if dir.join("clamd.exe").is_file() { dir.join("clamd.exe") } else { dir.join("clamd") };
        let work = self.work.join("clamav");
        let (max_mb, pua) = (self.max_mb(), lock(&self.settings)["pua"].as_bool().unwrap_or(false));
        self.emit(json!({"t": "engine", "engine": "clamav", "state": "loading"}));
        let t = Instant::now();
        let mut c = Clamd::start(&clam::Setup { exe: &exe, db: &self.db_dir(), work: &work, max_mb, pua }, hide, adopt)?;
        c.wait_ready(Duration::from_secs(600), || self.stop.load(Ordering::Relaxed))?;
        let port = c.port;
        *lock(&self.clamd) = Some(c);
        self.emit(json!({"t": "engine", "engine": "clamav", "state": "ready", "seconds": t.elapsed().as_secs_f64()}));
        Ok(port)
    }

    pub fn unload_clamd(&self) {
        *lock(&self.clamd) = None;
    }

    // ------------------------------------------------------------ scanning

    fn examine(&self, p: &Path, size: u64, clam_port: Option<u16>, yara_on: bool) -> FileResult {
        let mut r = FileResult { path: p.to_path_buf(), size, ..Default::default() };
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let head = match digest(p, &self.stop) {
            Ok((sha, head, n)) => {
                r.sha256 = sha;
                r.size = n;
                head
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                r.errors.push("It was gone before it could be read. If it was a threat, Microsoft Defender may have removed it during the scan.".into());
                return r;
            }
            // Windows refuses to hand over a file its own protection has just caught (errors 225 and 226).
            Err(e) if matches!(e.raw_os_error(), Some(225) | Some(226)) && cfg!(windows) => {
                r.hits.push(("defender".into(), "Blocked by Windows real-time protection as a virus".into()));
                return r;
            }
            Err(e) => {
                r.errors.push(format!("Couldn't read it: {e}"));
                Vec::new()
            }
        };
        r.kind = checks::kind(&head).to_string();
        if self.setting("checks") && !head.is_empty() {
            let mut notes = checks::look(&name, &head);
            if checks::can_be_signed(&name, &head) {
                let s = self.host.signature(p);
                if s != 255 {
                    notes.extend(checks::signature_note(s));
                }
            }
            notes.extend(checks::web_note(self.host.zone(p)));
            r.notes = notes.into_iter().map(|n| (n.text, n.suspicious)).collect();
        }
        let max = self.max_mb() * 1024 * 1024;
        if r.size > max && (clam_port.is_some() || yara_on) {
            // Neither engine opens a file this big: say so instead of calling it clean.
            let who: Vec<&str> = [("clamav", clam_port.is_some()), ("yara", yara_on)].iter().filter(|x| x.1).map(|x| x.0).collect();
            r.notes.push((format!("Too big for {} (over {} MB), so {} skipped it. Settings has the size limit.", who.iter().map(|w| engine_name(w).trim_end_matches(" rules")).collect::<Vec<_>>().join(" and "), self.max_mb(), if who.len() == 1 { "it" } else { "they" }), false));
            r.skipped = who.iter().map(|w| w.to_string()).collect();
        } else if let Some(port) = clam_port {
            if r.sha256.is_empty() {
                return r;
            }
            match clam::scan_file(port, p, &verbatim(p), r.size, max) {
                Reply::Clean => {}
                Reply::Found(n) if n.starts_with("Heuristics.Limits.Exceeded") => {
                    r.notes.push(("ClamAV couldn't look through all of it: it is too big, or packs too many files inside one another.".into(), false));
                    r.skipped.push("clamav".into());
                }
                Reply::Found(n) => r.hits.push(("clamav".into(), n)),
                Reply::Error(e) => {
                    let low = e.to_ascii_lowercase();
                    if low.contains("size limit") || low.contains("too large") {
                        r.notes.push((format!("Too big for ClamAV (over {} MB), so it skipped it.", self.max_mb()), false));
                        r.skipped.push("clamav".into());
                    } else {
                        self.clam_fails.fetch_add(1, Ordering::Relaxed);
                        r.errors.push(format!("ClamAV: {e}"));
                    }
                }
            }
        }
        r
    }

    /// Runs one of the whole-folder engines on a target and returns what it
    /// named: (file, name) pairs, and for YARA the files it couldn't read.
    /// `list` means the target is a text file of paths (YARA only).
    fn side_engine(&self, engine: &str, target: &Path, compiled: Option<&Path>, list: bool) -> Result<SideOut, String> {
        let (exe, args) = if engine == "defender" {
            (self.defender_exe().ok_or("Microsoft Defender isn't on this PC.")?, others::defender_args(target))
        } else {
            (others::yara_dir(&self.paths.engines).join("yara64.exe"), others::yara_args(compiled.ok_or("no rules")?, target, self.max_mb(), list))
        };
        let mut c = Command::new(&exe);
        c.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        hide(&mut c);
        let mut child = c.spawn().map_err(|e| format!("Couldn't start {}: {e}", engine_name(engine)))?;
        adopt(child.id());
        let mut out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = out.read_to_end(&mut b);
            b
        });
        let ereader = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            b
        });
        let code = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s.code().unwrap_or(-1),
                Ok(None) => {}
                Err(_) => break -1,
            }
            if self.stop.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Stopped.".into());
            }
            std::thread::sleep(Duration::from_millis(120));
        };
        let text = others::console_text(&reader.join().unwrap_or_default());
        let etext = others::console_text(&ereader.join().unwrap_or_default());
        if engine == "defender" {
            if let Some(p) = others::defender_problem(code, &text) {
                return Err(p);
            }
            Ok(SideOut { hits: others::defender_parse(&text), unread: Vec::new() })
        } else {
            let hits = others::yara_parse(&text);
            let unread = others::yara_errors(&etext);
            if code != 0 && hits.is_empty() && unread.is_empty() {
                let last = etext.lines().map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or("").to_string();
                return Err(format!("YARA couldn't scan this (code {code}). {last}"));
            }
            Ok(SideOut { hits, unread })
        }
    }

    /// The compiled rules, ready for the scanner.
    fn yara_compiled(&self) -> Result<PathBuf, String> {
        let (rules, _) = self.yara_set();
        if rules.is_file() {
            Ok(rules)
        } else {
            Err("The YARA rules are missing. An antivirus may have removed them: open Engines and press Update.".into())
        }
    }

    pub fn start_scan(self: &Arc<Self>, roots: Vec<PathBuf>) -> Result<Value, String> {
        let roots: Vec<PathBuf> = roots.into_iter().filter(|p| p.exists()).collect();
        if roots.is_empty() {
            return Err("There was nothing there to scan.".into());
        }
        if self.updating.load(Ordering::SeqCst) {
            return Err("An update is running. Scan when it has finished.".into());
        }
        if self.scanning.swap(true, Ordering::SeqCst) {
            return Err("A scan is already running. Stop it first, or wait for it to finish.".into());
        }
        self.stop.store(false, Ordering::SeqCst);
        self.clam_fails.store(0, Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        *lock(&self.scan) = Scan { id, roots: roots.clone(), started: now(), ..Default::default() };
        let sh = self.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sh.run_scan(id, roots)));
            if r.is_err() {
                sh.emit(json!({"t": "failed", "id": id, "msg": "The scan stopped because of a fault. Try again."}));
            }
            // Unload first: a scan started the instant this one ends must not find clamd half gone.
            let unload = !sh.setting("keepLoaded");
            if unload {
                sh.unload_clamd();
            }
            sh.scanning.store(false, Ordering::SeqCst);
            if unload {
                sh.emit(json!({"t": "engines", "engines": sh.engines()}));
            }
        });
        Ok(json!({"id": id}))
    }

    fn run_scan(self: &Arc<Self>, id: u64, roots: Vec<PathBuf>) {
        let t0 = Instant::now();
        self.emit(json!({"t": "start", "id": id, "roots": roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()}));
        let mut engines: HashMap<&'static str, Value> = HashMap::new();
        for e in ["clamav", "defender", "yara", "checks"] {
            engines.insert(e, json!({"state": if self.setting(e) { "ok" } else { "off" }}));
        }
        let info = self.engines();
        for e in ["clamav", "defender", "yara"] {
            if self.setting(e) && info[e]["installed"] != true {
                engines.insert(e, json!({"state": "missing", "msg": format!("{} isn't on this PC.", engine_name(e))}));
            }
        }

        // ClamAV loads its database while the files are being counted.
        let clam_thread = if engines["clamav"]["state"] == "ok" {
            let sh = self.clone();
            Some(std::thread::spawn(move || sh.clamd_port()))
        } else {
            None
        };
        // Defender and YARA each go through every root on their own.
        let side: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let side_unread: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let side_err: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let side_cut: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        // Many single files (a big selection dropped in) would mean one engine start per file.
        let many_files = roots.len() > 20 && roots.iter().all(|r| r.is_file());
        let mut side_threads = Vec::new();
        for engine in ["defender", "yara"] {
            if engines[engine]["state"] != "ok" {
                continue;
            }
            let (sh, roots, side, side_err, side_cut, side_unread) = (self.clone(), roots.clone(), side.clone(), side_err.clone(), side_cut.clone(), side_unread.clone());
            side_threads.push(std::thread::spawn(move || {
                let compiled = if engine == "yara" {
                    match sh.yara_compiled() {
                        Ok(p) => Some(p),
                        Err(e) => {
                            lock(&side_err).insert(engine.into(), e);
                            return;
                        }
                    }
                } else {
                    None
                };
                sh.emit(json!({"t": "engine", "engine": engine, "state": "scanning"}));
                // (target, is a list file, only report these files)
                let mut targets: Vec<(PathBuf, bool)> = roots.iter().map(|r| (r.clone(), false)).collect();
                let mut only: Option<std::collections::HashSet<String>> = None;
                let list_file = sh.work.join(format!("yara-list-{id}.txt"));
                if many_files {
                    if engine == "yara" {
                        let text: String = roots.iter().map(|r| format!("{}\n", r.display())).collect();
                        if std::fs::create_dir_all(&sh.work).is_ok() && std::fs::write(&list_file, text).is_ok() {
                            targets = vec![(list_file.clone(), true)];
                        }
                    } else {
                        // Defender takes a folder at a time; what it says about other files there is dropped.
                        let mut dirs: Vec<PathBuf> = roots.iter().filter_map(|r| r.parent().map(|d| d.to_path_buf())).collect();
                        dirs.sort();
                        dirs.dedup();
                        if dirs.len() * 4 <= roots.len() {
                            targets = dirs.into_iter().map(|d| (d, false)).collect();
                            only = Some(roots.iter().map(|r| others::norm_path(&r.display().to_string())).collect());
                        }
                    }
                }
                for (target, list) in &targets {
                    if sh.stop.load(Ordering::Relaxed) {
                        lock(&side_cut).push(engine);
                        break;
                    }
                    match sh.side_engine(engine, target, compiled.as_deref(), *list) {
                        Ok(out) => {
                            let mut g = lock(&side);
                            for (file, name) in out.hits {
                                if only.as_ref().map(|o| !o.contains(&others::norm_path(&file))).unwrap_or(false) {
                                    continue;
                                }
                                sh.emit(json!({"t": "hit", "engine": engine, "file": file, "name": name}));
                                g.push((engine.to_string(), file, name));
                            }
                            lock(&side_unread).extend(out.unread);
                        }
                        Err(e) if e == "Stopped." => {
                            lock(&side_cut).push(engine);
                            break;
                        }
                        Err(e) => {
                            lock(&side_err).insert(engine.into(), e);
                        }
                    }
                }
                let _ = std::fs::remove_file(&list_file);
                sh.emit(json!({"t": "engine", "engine": engine, "state": "finished"}));
            }));
        }

        let mut walk = Walk::default();
        let files = enumerate_with(&roots, &self.stop, |n| self.emit(json!({"t": "count", "id": id, "total": n})), &mut walk);
        let total = files.len();
        lock(&self.scan).total = total;
        self.emit(json!({"t": "count", "id": id, "total": total, "final": true}));

        let clam_port = match clam_thread.map(|t| t.join()) {
            Some(Ok(Ok(p))) => Some(p),
            Some(Ok(Err(e))) => {
                if e != "Stopped." {
                    engines.insert("clamav", json!({"state": "error", "msg": e}));
                    self.emit(json!({"t": "engine", "engine": "clamav", "state": "error", "msg": engines["clamav"]["msg"]}));
                }
                None
            }
            Some(Err(_)) => {
                engines.insert("clamav", json!({"state": "error", "msg": "ClamAV couldn't be started."}));
                None
            }
            None => None,
        };

        let next = AtomicUsize::new(0);
        let done = AtomicUsize::new(0);
        let last_tick = AtomicU64::new(0);
        let kept: Mutex<Vec<FileResult>> = Mutex::new(Vec::new());
        let counts = [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)]; // threat, suspicious, error
        let bytes = AtomicU64::new(0);
        let skipped = AtomicUsize::new(0);
        let live_sent = AtomicUsize::new(0);
        let yara_on = engines["yara"]["state"] == "ok";
        let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 4);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= total || self.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let (p, size) = &files[i];
                    let r = self.examine(p, *size, clam_port, yara_on);
                    if self.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    bytes.fetch_add(r.size, Ordering::Relaxed);
                    if !r.skipped.is_empty() {
                        skipped.fetch_add(1, Ordering::Relaxed);
                    }
                    let v = r.verdict();
                    match v {
                        "threat" => counts[0].fetch_add(1, Ordering::Relaxed),
                        "suspicious" => counts[1].fetch_add(1, Ordering::Relaxed),
                        "error" => counts[2].fetch_add(1, Ordering::Relaxed),
                        _ => 0,
                    };
                    let d = done.fetch_add(1, Ordering::SeqCst) + 1;
                    if v != "clean" || total <= LIST_ALL || !r.notes.is_empty() && total <= LIST_ALL * 10 {
                        let mut k = lock(&kept);
                        if v != "clean" {
                            // The page lists the first ones as they come; the rest wait for the end.
                            if live_sent.fetch_add(1, Ordering::Relaxed) < LIVE_MAX {
                                self.emit(json!({"t": "found", "id": id, "file": r.json(k.len())}));
                            } else {
                                self.emit(json!({"t": "found", "id": id, "more": true}));
                            }
                        }
                        k.push(r);
                    }
                    let ms = t0.elapsed().as_millis() as u64;
                    let prev = last_tick.load(Ordering::Relaxed);
                    if d == total || ms.saturating_sub(prev) >= 120 && last_tick.compare_exchange(prev, ms, Ordering::SeqCst, Ordering::Relaxed).is_ok() {
                        self.emit(json!({
                            "t": "progress", "id": id, "done": d, "total": total, "file": p.display().to_string(),
                            "threats": counts[0].load(Ordering::Relaxed), "suspicious": counts[1].load(Ordering::Relaxed),
                        }));
                        self.emit(json!({"t": "title", "text": format!("{}% scanned - Fusion Scanner", d * 100 / total.max(1))}));
                    }
                });
            }
        });
        if !self.stop.load(Ordering::Relaxed) && !side_threads.is_empty() {
            self.emit(json!({"t": "waiting", "id": id}));
        }
        for t in side_threads {
            let _ = t.join();
        }
        // Read only now: Stop pressed while Defender or YARA were still going counts too.
        let stopped = self.stop.load(Ordering::SeqCst);
        for (e, msg) in lock(&side_err).drain() {
            let key = if e == "defender" { "defender" } else { "yara" };
            engines.insert(key, json!({"state": "error", "msg": msg}));
        }
        for e in lock(&side_cut).drain(..) {
            if engines[e]["state"] == "ok" {
                engines.insert(e, json!({"state": "stopped", "msg": "Stopped before it finished."}));
            }
        }
        // ClamAV that died partway did not check every file.
        if clam_port.is_some() && !stopped {
            let alive = lock(&self.clamd).as_mut().map(|c| c.alive()).unwrap_or(false);
            let fails = self.clam_fails.load(Ordering::Relaxed);
            if !alive {
                engines.insert("clamav", json!({"state": "error", "msg": "ClamAV stopped partway through the scan. Scan again."}));
                *lock(&self.clamd) = None;
            } else if fails > 0 && fails * 2 >= total.max(1) {
                engines.insert("clamav", json!({"state": "error", "msg": "ClamAV couldn't check most of the files."}));
            }
        }

        // What Defender and YARA found is added to the files' own results.
        let mut kept = kept.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut at: HashMap<String, usize> = kept.iter().enumerate().map(|(i, r)| (others::norm_path(&r.path.display().to_string()), i)).collect();
        let place = |kept: &mut Vec<FileResult>, at: &mut HashMap<String, usize>, file: &str, by: &str| -> usize {
            let key = others::norm_path(file);
            if let Some(&i) = at.get(&key) {
                return i;
            }
            // Not in the list (a big scan lists only what stood out), or spelled another way.
            let p = PathBuf::from(file);
            let mut r = FileResult { path: p.clone(), ..Default::default() };
            match digest(&p, &AtomicBool::new(false)) {
                Ok((sha, head, n)) => {
                    r.sha256 = sha;
                    r.size = n;
                    r.kind = checks::kind(&head).to_string();
                }
                Err(_) => r.errors.push(format!("{by} named this file, but it can't be opened at this path now. It may have been removed, or its name has letters {by} couldn't spell.")),
            }
            kept.push(r);
            at.insert(key, kept.len() - 1);
            kept.len() - 1
        };
        for (engine, file, name) in lock(&side).drain(..) {
            let i = place(&mut kept, &mut at, &file, engine_name(&engine));
            if !kept[i].hits.iter().any(|h| h.0 == engine && h.1 == name) {
                kept[i].hits.push((engine, name));
            }
        }
        // Files YARA couldn't open. Ones the app couldn't read either already say so.
        for (file, why) in lock(&side_unread).drain(..) {
            let key = others::norm_path(&file);
            match at.get(&key) {
                Some(&i) => {
                    let text = format!("YARA: {why}");
                    if !kept[i].sha256.is_empty() && !kept[i].errors.contains(&text) {
                        kept[i].errors.push(text);
                    }
                }
                // Not listed: in a scan that ran to the end, it is a file nothing could read.
                None if !stopped => {
                    kept.push(FileResult { path: PathBuf::from(&file), errors: vec![format!("Couldn't read it ({why}). Windows may have it locked or closed to this app.")], ..Default::default() });
                    at.insert(key, kept.len() - 1);
                }
                None => {}
            }
        }
        let rank = |r: &FileResult| match r.verdict() {
            "threat" => 0,
            "suspicious" => 1,
            "error" => 2,
            _ => 3,
        };
        kept.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.path.cmp(&b.path)));
        let count = |v: &str| kept.iter().filter(|r| r.verdict() == v).count();
        let (threats, suspicious, errors) = (count("threat"), count("suspicious"), count("error"));
        let scanned = done.load(Ordering::SeqCst);
        let summary = json!({
            "id": id, "when": lock(&self.scan).started, "seconds": t0.elapsed().as_secs_f64(), "stopped": stopped,
            "roots": roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "files": scanned, "total": total, "bytes": bytes.load(Ordering::Relaxed),
            "threats": threats, "suspicious": suspicious, "errors": errors,
            "skipped": skipped.load(Ordering::Relaxed), "closed": walk.closed, "cloud": walk.cloud,
            "kept": kept.len(), "listed": kept.len().min(SEND_MAX),
            "engines": engines.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<serde_json::Map<String, Value>>(),
            "listedAll": total <= LIST_ALL,
        });
        // Sorted with the threats first, so a cut list still shows what matters.
        let list: Vec<Value> = kept.iter().enumerate().take(SEND_MAX).map(|(i, r)| r.json(i)).collect();
        {
            let mut g = lock(&self.scan);
            g.files = kept;
            g.done = true;
            g.summary = summary.clone();
        }
        self.save_history(&summary, &list);
        if threats + suspicious > 0 {
            self.host.attention();
        }
        self.emit(json!({"t": "title", "text": "Fusion Scanner"}));
        self.emit(json!({"t": "done", "id": id, "summary": summary, "files": list, "engines": self.engines()}));
    }

    // ------------------------------------------------------------ history

    fn history_file(&self) -> PathBuf {
        self.paths.data.join("history.json")
    }

    pub fn history(&self) -> Vec<Value> {
        read_json(&self.history_file()).and_then(|v| v.as_array().cloned()).unwrap_or_default()
    }

    fn save_history(&self, summary: &Value, list: &[Value]) {
        let mut h = self.history();
        let mut rec = summary.clone();
        rec["findings"] = json!(list.iter().filter(|f| f["verdict"] != "clean").take(FINDINGS_MAX).cloned().collect::<Vec<_>>());
        h.insert(0, rec);
        h.truncate(HISTORY_MAX);
        let _ = write_atomic(&self.history_file(), &serde_json::to_vec(&h).unwrap());
    }

    // ------------------------------------------------------------ updates

    /// Runs a tool and sends each line it prints to the Engines page. A tool
    /// that hangs is ended after `limit`, so it can't block scans for good.
    fn run_logged(&self, what: &str, exe: &Path, args: &[String], dir: Option<&Path>, limit: Duration) -> Result<i32, String> {
        let mut c = Command::new(exe);
        c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(d) = dir {
            c.current_dir(d);
        }
        hide(&mut c);
        let tool = exe.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let mut child = c.spawn().map_err(|e| format!("Couldn't start {tool}: {e}"))?;
        adopt(child.id());
        let mut readers = Vec::new();
        let pipes: [Box<dyn Read + Send>; 2] = [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for pipe in pipes {
            let (what, notify) = (what.to_string(), self.notify.clone());
            readers.push(std::thread::spawn(move || {
                for l in BufReader::new(pipe).split(b'\n').flatten() {
                    let line = others::console_text(&l).trim().to_string();
                    if !line.is_empty() {
                        notify(json!({"t": "update", "what": what, "line": line}));
                    }
                }
            }));
        }
        let t = Instant::now();
        let code = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code().unwrap_or(-1),
                Ok(None) => {}
                Err(e) => return Err(e.to_string()),
            }
            if t.elapsed() > limit {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{tool} took too long and was stopped."));
            }
            std::thread::sleep(Duration::from_millis(150));
        };
        for r in readers {
            let _ = r.join();
        }
        Ok(code)
    }

    fn update_clamav(&self) -> Result<String, String> {
        let dir = clam::engine_dir(&self.paths.engines);
        let exe = dir.join("freshclam.exe");
        if !exe.is_file() {
            return Err("ClamAV's updater isn't in the app's engines folder.".into());
        }
        let db = self.db_dir();
        std::fs::create_dir_all(&db).map_err(|e| e.to_string())?;
        let work = self.work.join("clamav");
        std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
        let conf = work.join("freshclam.conf");
        let _ = std::fs::remove_file(&conf);
        std::fs::write(&conf, clam::freshclam_conf(&db, &work.join("freshclam.log"))).map_err(|e| e.to_string())?;
        let before = clam::db_info(&db);
        let code = self.run_logged("clamav", &exe, &[format!("--config-file={}", conf.display()), "--stdout".into()], Some(&dir), Duration::from_secs(45 * 60))?;
        if code != 0 {
            return Err(format!("ClamAV's updater couldn't finish (code {code}). This PC may have no internet: on another PC, download the database and use Import here."));
        }
        let after = clam::db_info(&db);
        // A running clamd has to load the new database.
        if let Some(c) = lock(&self.clamd).as_mut() {
            if c.alive() && before != after {
                let _ = clam::command(c.port, "RELOAD", Duration::from_secs(10));
            }
        }
        Ok(if before == after { "ClamAV was already up to date.".into() } else { format!("ClamAV updated: {} signatures.", after["signatures"]) })
    }

    fn update_yara(&self) -> Result<String, String> {
        let curl = self.paths.system32.join("curl.exe");
        if !curl.is_file() {
            return Err("This Windows has no curl, which the rule download needs. Use Import with a .yar file.".into());
        }
        self.emit(json!({"t": "update", "what": "yara", "line": "Downloading the YARA Forge core rules from github.com"}));
        // The download stays in memory: the rules' text is never written to disk.
        let mut c = Command::new(&curl);
        c.args(["-L", "--fail", "--silent", "--show-error", "--proto", "=https", "--proto-redir", "=https", "--max-time", "180", "--max-filesize", "60000000", "-o", "-", YARA_URL]);
        let (code, zip, err) = run_piped(c, None, Duration::from_secs(240), 64 << 20)?;
        if code != 0 {
            let why = err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
            return Err(format!("The rule download didn't finish (code {code}). {why} This PC may have no internet: use Import with a .yar file."));
        }
        self.emit(json!({"t": "update", "what": "yara", "line": format!("Downloaded {} KB", zip.len() / 1024)}));
        let text = others::unzip_one(&zip, "yara-rules-core.yar")?;
        // The real set has thousands of rules; a download with a fraction of what is here now is not it.
        let had = self.yara_state()["rules"].as_u64().unwrap_or(0);
        let got = others::yara_head(&text)["rules"].as_u64().unwrap_or(0);
        if got < 1000 || got < had / 2 {
            return Err(format!("The downloaded rules look wrong ({got} rules, where {had} are in use now), so they weren't used."));
        }
        self.install_rules(&text)
    }

    /// Compiles the rules' text straight from memory; the old rules stay if the new ones are bad.
    fn install_rules(&self, text: &[u8]) -> Result<String, String> {
        let dir = self.paths.data.join("yara");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        // Left over from the first version, which kept the rules as text.
        let _ = std::fs::remove_file(dir.join("rules.yar"));
        let _ = std::fs::remove_dir_all(dir.join("download"));
        let shown = String::from_utf8_lossy(text);
        // A file with no rules in it compiles too, and would call everything clean.
        let count = shown.lines().filter(|l| { let l = l.trim_start(); l.starts_with("rule ") || l.starts_with("private rule ") || l.starts_with("global rule ") }).count() as u64;
        if count == 0 {
            return Err("The new rules weren't used: the file has no rules in it.".into());
        }
        self.emit(json!({"t": "update", "what": "yara", "line": "Checking the rules"}));
        let trial = dir.join("trial.yarc");
        let _ = std::fs::remove_file(&trial);
        if let Err(e) = compile_rules(&others::yara_dir(&self.paths.engines).join("yarac64.exe"), text, &trial) {
            let _ = std::fs::remove_file(&trial);
            return Err(format!("The new rules weren't used: {e}"));
        }
        let mut info = others::yara_head(text);
        if info["rules"].as_u64().unwrap_or(0) == 0 {
            info["rules"] = json!(count);
        }
        if info["name"].as_str().unwrap_or("").is_empty() {
            info["name"] = json!("imported");
        }
        let final_file = dir.join("rules.yarc");
        // A scan may be reading the old file; it is swapped in one step.
        if let Err(e) = std::fs::rename(&trial, &final_file) {
            let _ = std::fs::remove_file(&final_file);
            if std::fs::rename(&trial, &final_file).is_err() {
                let _ = std::fs::remove_file(&trial);
                return Err(format!("The new rules couldn't be put in place ({e}). If a scan is running, wait for it to end and try again."));
            }
        }
        write_atomic(&dir.join("rules.json"), info.to_string().as_bytes())?;
        Ok(format!("YARA rules updated: {} rules{}.", info["rules"], info["built"].as_str().filter(|s| !s.is_empty()).map(|s| format!(", made {s}")).unwrap_or_default()))
    }

    fn update_defender(&self) -> Result<String, String> {
        let exe = self.defender_exe().ok_or("Microsoft Defender isn't on this PC.")?;
        let code = self.run_logged("defender", &exe, &["-SignatureUpdate".into()], None, Duration::from_secs(20 * 60))?;
        if code != 0 {
            return Err(format!("Microsoft Defender couldn't update (code {code}). Windows Update does the same job."));
        }
        Ok("Microsoft Defender is up to date.".into())
    }

    pub fn start_update(self: &Arc<Self>, what: &str) -> Result<Value, String> {
        let list: Vec<&'static str> = match what {
            "clamav" => vec!["clamav"],
            "yara" => vec!["yara"],
            "defender" => vec!["defender"],
            _ => vec!["clamav", "yara", "defender"],
        };
        if self.scanning.load(Ordering::SeqCst) {
            return Err("A scan is running. Update when it has finished.".into());
        }
        if self.updating.swap(true, Ordering::SeqCst) {
            return Err("An update is already running.".into());
        }
        let sh = self.clone();
        std::thread::spawn(move || {
            let info = sh.engines();
            for what in list {
                if info[what]["installed"] != true {
                    continue;
                }
                sh.emit(json!({"t": "update_start", "what": what}));
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match what {
                    "clamav" => sh.update_clamav(),
                    "yara" => sh.update_yara(),
                    _ => sh.update_defender(),
                }))
                .unwrap_or_else(|_| Err("The update stopped because of a fault.".into()));
                let (ok, msg) = match r {
                    Ok(m) => (true, m),
                    Err(m) => (false, m),
                };
                sh.emit(json!({"t": "update_done", "what": what, "ok": ok, "msg": msg}));
            }
            sh.updating.store(false, Ordering::SeqCst);
            sh.learn_defender();
            sh.emit(json!({"t": "engines", "engines": sh.engines(), "updated": true}));
        });
        Ok(json!(true))
    }

    /// Database files brought over from another PC: .cvd and .cld for ClamAV, .yar for YARA.
    fn import(&self, files: &[PathBuf]) -> Result<Value, String> {
        if self.scanning.load(Ordering::SeqCst) || self.updating.load(Ordering::SeqCst) {
            return Err("Wait for the scan or update to finish first.".into());
        }
        let mut done = Vec::new();
        let mut clam_changed = false;
        for f in files {
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let ext = name.rsplit_once('.').map(|x| x.1.to_ascii_lowercase()).unwrap_or_default();
            match ext.as_str() {
                "cvd" | "cld" => {
                    let (_, ver, sigs) = clam::db_header(f).ok_or(format!("{name} isn't a ClamAV database file."))?;
                    let stem = name.rsplit_once('.').unwrap().0.to_ascii_lowercase();
                    if !["main", "daily", "bytecode"].contains(&stem.as_str()) {
                        return Err(format!("{name}: ClamAV's database files are named main, daily and bytecode."));
                    }
                    let db = self.db_dir();
                    std::fs::create_dir_all(&db).map_err(|e| e.to_string())?;
                    let ver_n: u64 = ver;
                    let have = clam::db_info(&db)["parts"].as_array().and_then(|p| p.iter().find(|x| x["name"] == stem.as_str()).and_then(|x| x["version"].as_u64())).unwrap_or(0);
                    if ver_n < have {
                        return Err(format!("{name} is version {ver}, older than the one in use (version {have}), so it wasn't used."));
                    }
                    // Loaded by ClamAV itself first: a cut-off download has a good header and a bad body.
                    self.emit(json!({"t": "update", "what": "clamav", "line": format!("Checking {name}")}));
                    self.test_clam_db(f).map_err(|e| format!("{name} wasn't used: {e}"))?;
                    let bytes = std::fs::read(f).map_err(|e| format!("Couldn't read {name}: {e}"))?;
                    // The other form of the same part would win or clash, so it goes.
                    let other = db.join(format!("{stem}.{}", if ext == "cvd" { "cld" } else { "cvd" }));
                    write_atomic(&db.join(format!("{stem}.{ext}")), &bytes)?;
                    let _ = std::fs::remove_file(other);
                    clam_changed = true;
                    done.push(format!("{name}: version {ver}, {sigs} signatures"));
                }
                "sign" => {
                    let db = self.db_dir();
                    std::fs::create_dir_all(&db).map_err(|e| e.to_string())?;
                    std::fs::copy(f, db.join(&name)).map_err(|e| format!("Couldn't copy {name}: {e}"))?;
                    done.push(format!("{name}: signature file"));
                }
                "yar" | "yara" => {
                    let text = std::fs::read(f).map_err(|e| format!("Couldn't read {name} ({e}). An antivirus may have blocked or removed it: rule files look like malware to them."))?;
                    if text.len() > 200 << 20 {
                        return Err(format!("{name} is too big to be a rules file."));
                    }
                    done.push(format!("{name}: {}", self.install_rules(&text)?));
                }
                _ => return Err(format!("{name} isn't a database file. ClamAV uses .cvd and .cld files, YARA uses .yar files.")),
            }
        }
        if clam_changed {
            if let Some(c) = lock(&self.clamd).as_mut() {
                if c.alive() {
                    let _ = clam::command(c.port, "RELOAD", Duration::from_secs(10));
                }
            }
        }
        Ok(json!({"done": done, "engines": self.engines()}))
    }

    /// Has ClamAV's own tool load one database file, to prove it is whole.
    fn test_clam_db(&self, file: &Path) -> Result<(), String> {
        let dir = clam::engine_dir(&self.paths.engines);
        let exe = dir.join("clamscan.exe");
        if !exe.is_file() {
            return Ok(());
        }
        let probe = self.work.join("clamav").join("probe.txt");
        std::fs::create_dir_all(self.work.join("clamav")).map_err(|e| e.to_string())?;
        std::fs::write(&probe, b"Fusion Scanner database check").map_err(|e| e.to_string())?;
        let mut c = Command::new(&exe);
        c.arg(format!("--database={}", file.display())).arg("--no-summary").arg(&probe).current_dir(&dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        hide(&mut c);
        let r = run_limited(c, Duration::from_secs(600));
        let _ = std::fs::remove_file(&probe);
        match r {
            Ok((0, _)) => Ok(()),
            Ok((_, err)) => Err(format!("ClamAV couldn't load it, so the file is damaged or incomplete. {}", err.lines().map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or(""))),
            Err(e) => Err(e),
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.unload_clamd();
        if self.work_is_temp {
            let _ = std::fs::remove_dir_all(&self.work);
        }
    }
}

pub const YARA_URL: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";

/// Runs a quiet tool to its end, or ends it after `limit`. Returns its exit code and what it wrote to stderr.
fn run_limited(mut c: Command, limit: Duration) -> Result<(i32, String), String> {
    let mut child = c.spawn().map_err(|e| format!("Couldn't start a tool the app needs: {e}"))?;
    adopt(child.id());
    let err = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(mut e) = err {
            let _ = e.read_to_end(&mut b);
        }
        b
    });
    let t = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if t.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err("It took too long and was stopped.".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Ok((code, others::console_text(&reader.join().unwrap_or_default())))
}

fn compile_rules(yarac: &Path, text: &[u8], out: &Path) -> Result<(), String> {
    if !yarac.is_file() {
        return Err("YARA isn't in the app's engines folder.".into());
    }
    let mut c = Command::new(yarac);
    // "-" has the compiler read the rules from its input, so their text never becomes a file.
    c.arg("-w").arg("-").arg(out);
    let (code, _, err) = run_piped(c, Some(text.to_vec()), Duration::from_secs(300), 1 << 20).map_err(|e| format!("The YARA compiler: {e}"))?;
    if code != 0 || !out.is_file() {
        let _ = std::fs::remove_file(out);
        let msg = err.lines().map(str::trim).filter(|l| !l.is_empty()).take(2).collect::<Vec<_>>().join(" ");
        return Err(format!("The YARA rules have a mistake in them. {msg}"));
    }
    Ok(())
}

/// Runs a tool with bytes fed to its input and its output kept in memory (up to `max_out`).
fn run_piped(mut c: Command, input: Option<Vec<u8>>, limit: Duration, max_out: usize) -> Result<(i32, Vec<u8>, String), String> {
    c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    hide(&mut c);
    let mut child = c.spawn().map_err(|e| format!("Couldn't start a tool the app needs: {e}"))?;
    adopt(child.id());
    let feeder = child.stdin.take().zip(input).map(|(mut i, bytes)| std::thread::spawn(move || { let _ = i.write_all(&bytes); }));
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let out_reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(o) = out {
            let _ = o.take(max_out as u64 + 1).read_to_end(&mut b);
        }
        b
    });
    let err_reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(e) = err {
            let _ = e.take(1 << 20).read_to_end(&mut b);
        }
        b
    });
    let t = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if t.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err("It took too long and was stopped.".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(f) = feeder {
        let _ = f.join();
    }
    let bytes = out_reader.join().unwrap_or_default();
    if bytes.len() > max_out {
        return Err("It sent back far more than expected, so it was not used.".into());
    }
    Ok((code, bytes, others::console_text(&err_reader.join().unwrap_or_default())))
}

// ---------------------------------------------------------------- commands

pub struct Core {
    pub shared: Arc<Shared>,
}

impl Core {
    pub fn new(host: Box<dyn Host>, paths: Paths, notify: Notify, test_mode: bool) -> Core {
        let _ = std::fs::create_dir_all(&paths.data);
        let settings = clean_settings(&read_json(&paths.data.join("settings.json")).unwrap_or(json!({})));
        let (work, work_is_temp) = match host.safe_work_dir() {
            Some(d) => (d, true),
            None => (paths.data.clone(), false),
        };
        let shared = Arc::new(Shared {
            db: Mutex::new(None),
            clam_fails: AtomicUsize::new(0),
            work,
            work_is_temp,
            host,
            paths,
            notify,
            settings: Mutex::new(settings),
            clamd: Mutex::new(None),
            scan: Mutex::new(Scan::default()),
            stop: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            updating: AtomicBool::new(false),
            defender_status: Mutex::new(json!({"ready": false, "unknown": true, "checking": true})),
            next_id: AtomicU64::new(1),
            test_mode,
        });
        shared.learn_defender();
        Core { shared }
    }

    fn quarantine(&self) -> Quarantine {
        Quarantine { dir: self.shared.paths.data.join("quarantine") }
    }

    /// The finding the page named, if the scan is finished and the file hasn't been dealt with.
    fn finding(&self, a: &Value) -> Result<(usize, FileResult), String> {
        let g = lock(&self.shared.scan);
        if !g.done || a["scan"].as_u64() != Some(g.id) {
            return Err("That scan isn't on screen any more. Scan again.".into());
        }
        let i = a["id"].as_u64().ok_or("Which file?")? as usize;
        let r = g.files.get(i).ok_or("That file isn't in this scan.")?.clone();
        // The page says which file it means as well; if the two disagree, nothing is touched.
        if let Some(p) = a["path"].as_str() {
            if p != r.path.display().to_string() {
                return Err("That isn't the file this scan has at that place. Nothing was changed.".into());
            }
        }
        Ok((i, r))
    }

    fn mark(&self, i: usize, state: &str) -> Value {
        let mut g = lock(&self.shared.scan);
        g.files[i].state = state.to_string();
        g.files[i].json(i)
    }

    pub fn handle(&mut self, cmd: &str, a: &Value) -> Result<Value, String> {
        let sh = &self.shared;
        match cmd {
            "init" => {
                let places: Vec<&str> = ["downloads", "desktop", "documents"].into_iter().filter(|w| sh.host.known_dir(w).is_some()).collect();
                Ok(json!({
                    "version": VERSION, "settings": lock(&sh.settings).clone(), "engines": sh.engines(), "places": places,
                    "scanning": sh.scanning.load(Ordering::SeqCst), "test": sh.test_mode,
                }))
            }
            "engines" => Ok(sh.engines()),
            "settings_set" => {
                let mut merged = lock(&sh.settings).clone();
                if let Some(o) = a.as_object() {
                    for (k, v) in o {
                        merged[k.as_str()] = v.clone();
                    }
                }
                let s = clean_settings(&merged);
                // These two are read by clamd when it starts.
                let restart = { let old = lock(&sh.settings); old["maxMb"] != s["maxMb"] || old["pua"] != s["pua"] };
                write_atomic(&sh.paths.data.join("settings.json"), &serde_json::to_vec_pretty(&s).unwrap())?;
                *lock(&sh.settings) = s.clone();
                if (restart || s["clamav"] == false || s["keepLoaded"] == false) && !sh.scanning.load(Ordering::SeqCst) {
                    sh.unload_clamd();
                }
                Ok(json!({"settings": s, "engines": sh.engines()}))
            }
            "scan_files" => {
                let files = sh.host.pick_files("Choose files to scan", "*.*");
                if files.is_empty() { Ok(Value::Null) } else { sh.start_scan(files) }
            }
            "scan_folder" => match sh.host.pick_folder() {
                Some(d) => sh.start_scan(vec![d]),
                None => Ok(Value::Null),
            },
            "scan_place" => {
                let d = sh.host.known_dir(a["place"].as_str().unwrap_or("")).ok_or("That folder isn't on this PC.")?;
                sh.start_scan(vec![d])
            }
            // Dropped files; the shell only lets this through from the drop handler.
            "import_paths" => {
                let paths: Vec<PathBuf> = a["paths"].as_array().map(|v| v.iter().filter_map(|x| x.as_str()).map(PathBuf::from).collect()).unwrap_or_default();
                sh.start_scan(paths)
            }
            "rescan" => {
                let roots = lock(&sh.scan).roots.clone();
                sh.start_scan(roots)
            }
            "stop" => {
                sh.stop.store(true, Ordering::SeqCst);
                Ok(json!(true))
            }
            "show" => {
                let (_, r) = self.finding(a)?;
                sh.host.show_file(&r.path);
                Ok(json!(true))
            }
            "quarantine" => {
                let (i, r) = self.finding(a)?;
                if !r.state.is_empty() {
                    return Err("That file has been dealt with already.".into());
                }
                self.quarantine().put(&r, sh.host.zone(&r.path))?;
                Ok(self.mark(i, "quarantined"))
            }
            "delete" => {
                let (i, r) = self.finding(a)?;
                if !r.state.is_empty() {
                    return Err("That file has been dealt with already.".into());
                }
                if r.verdict() == "clean" {
                    return Err("Nothing was found in that file, so the app won't delete it for good. Quarantine it instead: that can be undone.".into());
                }
                // Only the file that was scanned: one that changed since is left alone.
                if !r.sha256.is_empty() {
                    match digest(&r.path, &AtomicBool::new(false)) {
                        Ok((sha, _, _)) if sha == r.sha256 => {}
                        Ok(_) => return Err("That file has changed since it was scanned, so it was left alone. Scan it again.".into()),
                        Err(e) => return Err(format!("Couldn't read it to make sure it is the same file: {e}. If Windows blocked it, Microsoft Defender has probably dealt with it already.")),
                    }
                }
                remove_hard(&r.path).map_err(|e| format!("Couldn't delete it. {}", remove_hint(&e)))?;
                Ok(self.mark(i, "deleted"))
            }
            "quarantine_list" => Ok(json!(self.quarantine().list())),
            "quarantine_restore" => {
                let to = self.quarantine().restore(a["id"].as_str().unwrap_or(""))?;
                Ok(json!({"to": to.display().to_string(), "list": self.quarantine().list()}))
            }
            "quarantine_delete" => {
                self.quarantine().destroy(a["id"].as_str().unwrap_or(""))?;
                Ok(json!(self.quarantine().list()))
            }
            "quarantine_folder" => {
                let d = self.quarantine().dir;
                let _ = std::fs::create_dir_all(&d);
                sh.host.open_folder(&d);
                Ok(json!(true))
            }
            "history" => Ok(json!(sh.history())),
            "history_clear" => {
                write_atomic(&sh.history_file(), b"[]")?;
                Ok(json!([]))
            }
            "update" => sh.start_update(a["what"].as_str().unwrap_or("all")),
            "import_db" => {
                let files = sh.host.pick_files("Choose database files (.cvd, .cld, .yar)", "*.cvd;*.cld;*.sign;*.yar;*.yara");
                if files.is_empty() { Ok(Value::Null) } else { sh.import(&files) }
            }
            "unload" => {
                if sh.scanning.load(Ordering::SeqCst) {
                    return Err("A scan is running.".into());
                }
                sh.unload_clamd();
                Ok(sh.engines())
            }
            "data_folder" => {
                sh.host.open_folder(&sh.paths.data);
                Ok(json!(true))
            }
            "look_set" => crate::look::save(&sh.paths.data, "fusionscanner", a).map(|_| json!(true)),
            "look_window" => {
                sh.host.look_window(a);
                Ok(json!(true))
            }
            _ => Err(format!("Unknown command: {cmd}")),
        }
    }
}
