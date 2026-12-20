//! Tests that run on Linux: the parsers, the checks, quarantine and a whole
//! scan with the engines switched off (they are Windows programs).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::clam::{self, Reply};
use crate::core::*;
use crate::{checks, others};

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct NoHost;
impl Host for NoHost {}

fn core(dir: &Path) -> (Core, Arc<Mutex<Vec<Value>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let e2 = events.clone();
    let notify: Notify = Arc::new(move |v| e2.lock().unwrap().push(v));
    let paths = Paths { engines: dir.join("engines"), data: dir.join("data"), program_data: dir.join("pd"), program_files: dir.join("pf"), system32: dir.join("s32") };
    (Core::new(Box::new(NoHost), paths, notify, true), events)
}

fn wait_done(ev: &Arc<Mutex<Vec<Value>>>) -> Value {
    for _ in 0..400 {
        if let Some(v) = ev.lock().unwrap().iter().find(|v| v["t"] == "done") {
            return v.clone();
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("the scan never finished");
}

#[test]
fn clamd_replies() {
    assert_eq!(clam::parse_reply("C:\\a b\\x.exe: OK\0"), Reply::Clean);
    assert_eq!(clam::parse_reply("C:\\a: b\\eicar.com: Win.Test.EICAR_HDB-1 FOUND"), Reply::Found("Win.Test.EICAR_HDB-1".into()));
    assert_eq!(clam::parse_reply("stream: Eicar-Signature FOUND\n"), Reply::Found("Eicar-Signature".into()));
    assert_eq!(clam::parse_reply("C:\\x: Can't open file or directory ERROR"), Reply::Error("Can't open file or directory".into()));
    assert!(matches!(clam::parse_reply(""), Reply::Error(_)));
    // A file whose own name ends in the word must not read as clean.
    assert!(matches!(clam::parse_reply("C:\\x\\OK"), Reply::Error(_)));
}

#[test]
fn clam_database_header_and_conf() {
    let d = tmp("cvd");
    std::fs::write(d.join("daily.cvd"), b"ClamAV-VDB:18 Dec 2026 06-28 +0000:28215:355844:90:abc:sig:builder:1\0\0\0\0").unwrap();
    assert_eq!(clam::db_header(&d.join("daily.cvd")), Some(("18 Dec 2026 06-28 +0000".into(), 28215, 355844)));
    assert_eq!(clam::db_info(&d)["ready"], false); // no main yet
    std::fs::write(d.join("main.cld"), b"ClamAV-VDB:01 Jan 2026 00-00 +0000:63:6000000:90:abc:sig:builder:1").unwrap();
    let i = clam::db_info(&d);
    assert_eq!(i["ready"], true);
    assert_eq!(i["signatures"], 6355844);
    std::fs::write(d.join("junk.cvd"), b"not a database").unwrap();
    assert_eq!(clam::db_header(&d.join("junk.cvd")), None);
    let c = clam::clamd_conf(3999, Path::new("C:\\Users\\A B\\db"), Path::new("C:\\t"), Path::new("C:\\l.log"), 1000, false);
    assert!(c.contains("TCPAddr 127.0.0.1") && c.contains("TCPSocket 3999"));
    assert!(c.contains("DatabaseDirectory \"C:\\Users\\A B\\db\""));
    assert!(c.contains("MaxFileSize 1000M") && c.contains("MaxScanSize 2000M") && c.contains("DetectPUA no"));
}

#[test]
fn defender_report() {
    let out = "Scan starting...\r\nScan finished.\r\nScanning C:\\t found 2 threats.\r\n\r\n<===========================LIST OF DETECTED THREATS==========================>\r\n----------------------------- Threat information ------------------------------\r\nThreat                  : Virus:DOS/EICAR_Test_File\r\nResources               : 2 total\r\n    file                : C:\\t\\eicar.com\r\n    containerfile       : C:\\t\\a.zip\r\n    file                : C:\\t\\a.zip->eicar.com\r\n-------------------------------------------------------------------------------\r\n----------------------------- Threat information ------------------------------\r\nThreat                  : Trojan:Win32/Test\r\nResources               : 1 total\r\n    file                : C:\\t\\b c.exe\r\n";
    let h = others::defender_parse(out);
    assert_eq!(h, vec![
        ("C:\\t\\eicar.com".to_string(), "Virus:DOS/EICAR_Test_File".to_string()),
        ("C:\\t\\a.zip".to_string(), "Virus:DOS/EICAR_Test_File".to_string()),
        ("C:\\t\\b c.exe".to_string(), "Trojan:Win32/Test".to_string()),
    ]);
    assert!(others::defender_parse("Scan starting...\nScan finished.\nScanning C:\\t found no threats.\n").is_empty());
    assert_eq!(others::defender_problem(0, "found no threats"), None);
    assert_eq!(others::defender_problem(2, out), None);
    assert!(others::defender_problem(2, "CmdTool: Failed with hr = 0x800106ba.").unwrap().contains("switched off"));
    assert!(others::defender_problem(2, "something odd").unwrap().contains("code 2"));
}

#[test]
fn yara_lines() {
    let h = others::yara_parse("SUSP_Test_Rule C:\\a b\\c.exe\r\nMAL_Thing C:\\x\nerror: could not open file\n\n");
    assert_eq!(h, vec![("C:\\a b\\c.exe".to_string(), "SUSP_Test_Rule".to_string()), ("C:\\x".to_string(), "MAL_Thing".to_string())]);
    assert!(others::yara_is_malware("MAL_Emotet_Jan24") && others::yara_is_malware("Windows_Trojan_X"));
    assert!(others::yara_is_malware("SIGNATURE_BASE_APT_Thing") && !others::yara_is_malware("SUSP_Packed"));
    // The bundled collections name malware unless the rule says it is only a hint.
    assert!(others::yara_is_malware("MALPEDIA_Win_Emotet_Auto") && others::yara_is_malware("SEKOIA_Infostealer_Win_Lumma") && others::yara_is_malware("GCTI_Cobaltstrike_Resources_X"));
    for soft in ["SIGNATURE_BASE_HKTL_Mimikatz", "SIGNATURE_BASE_SUSP_Thing", "SIGNATURE_BASE_VULN_Driver_X", "SIGNATURE_BASE_EXPL_CVE_2024_1", "DITEKSHEN_INDICATOR_EXE_Packed", "SEKOIA_Tool_Nmap", "FUSION_TEST_NOTES", "MyOwnRule"] {
        assert!(!others::yara_is_malware(soft), "{soft} must not be called malware");
    }
    assert_eq!(others::yara_errors("error scanning C:\\a b\\x.bin: could not open file\r\nwarning: something\n"), vec![("C:\\a b\\x.bin".to_string(), "could not open file".to_string())]);
    assert_eq!(others::norm_path("\\\\?\\C:\\Temp\\\\A/b.EXE"), "c:\\temp\\a\\b.exe");
    assert_eq!(others::norm_path("D:\\\\x.exe"), others::norm_path("d:\\X.exe"));
    assert_eq!(others::norm_path("\\\\?\\UNC\\srv\\share\\f"), "\\\\srv\\share\\f");
    assert!(clam::odd_name(std::path::Path::new("setup.exe.")) && clam::odd_name(std::path::Path::new("nul.txt")) && clam::odd_name(std::path::Path::new("COM1")) && !clam::odd_name(std::path::Path::new("normal.exe")) && !clam::odd_name(std::path::Path::new("common.txt")));
    let i = others::yara_head(b"/*\n * Name: core \n * Creation Date: 2026-12-13\n * Number of Rules: 5089\n */\n");
    assert_eq!((i["name"].as_str(), i["built"].as_str(), i["rules"].as_u64()), (Some("core"), Some("2026-12-13"), Some(5089)));
    assert_eq!(others::yara_head(b"rule a { condition: true }")["rules"], 0);
    // A real zip made by Python: one stored file, one deflated file.
    let z = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/two.zip")).unwrap();
    assert_eq!(others::unzip_one(&z, "yara-rules-core.yar").unwrap(), b"rule x { condition: true }\n".repeat(400));
    assert_eq!(others::unzip_one(&z, "plain.txt").unwrap(), b"hello");
    assert!(others::unzip_one(&z, "absent.yar").is_err());
    assert!(others::unzip_one(&z[..z.len() - 30], "plain.txt").is_err());
    assert!(others::unzip_one(b"not a zip at all, just some text here", "plain.txt").is_err());
}

#[test]
fn own_checks() {
    let sus = |n: &str, h: &[u8]| checks::look(n, h).iter().any(|x| x.suspicious);
    assert!(sus("invoice.pdf", b"MZ\x90\0"));
    assert!(sus("holiday.jpg", b"\x7fELF"));
    assert!(sus("invoice.pdf.exe", b"MZ"));
    assert!(sus("photo\u{202E}gpj.exe", b"MZ"));
    assert!(sus("report.pdf", &[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0]));
    assert!(sus("statement          .exe", b"MZ"));
    // Honest files stay quiet.
    assert!(!sus("setup.exe", b"MZ"));
    assert!(!sus("report.pdf", b"%PDF-1.7"));
    assert!(!sus("archive.tar.gz", &[0x1F, 0x8B]));
    assert!(!sus("my.file.name.txt", b"hello"));
    assert!(!sus("lib.so.dll", b"MZ"));
    // Notes that aren't alarms.
    let n = checks::look("budget.xlsm", b"PK\x03\x04");
    assert!(n.iter().any(|x| x.text.contains("macros")) && !n.iter().any(|x| x.suspicious));
    assert!(checks::look("run.ps1", b"Write-Host").iter().any(|x| x.text.contains("runs commands")));
    assert_eq!(checks::kind(b"%PDF-1.4"), "PDF");
    assert_eq!(checks::kind(b""), "");
    assert!(checks::signature_note(2).unwrap().suspicious && !checks::signature_note(1).unwrap().suspicious && !checks::signature_note(3).unwrap().suspicious);
    assert!(checks::web_note(Some(3)).is_some() && checks::web_note(Some(0)).is_none() && checks::web_note(None).is_none());
}

#[test]
fn verdicts() {
    let mut r = FileResult::default();
    assert_eq!(r.verdict(), "clean");
    r.errors.push("x".into());
    assert_eq!(r.verdict(), "error");
    r.notes.push(("odd".into(), true));
    assert_eq!(r.verdict(), "suspicious");
    r.hits.push(("clamav".into(), "PUA.Win.Tool".into()));
    assert_eq!(r.verdict(), "suspicious");
    r.hits.push(("yara".into(), "SUSP_Thing".into()));
    assert_eq!(r.verdict(), "suspicious");
    r.hits.push(("clamav".into(), "Win.Trojan.Agent".into()));
    assert_eq!(r.verdict(), "threat");
    let d = FileResult { hits: vec![("defender".into(), "Virus:X".into())], ..Default::default() };
    assert_eq!(d.verdict(), "threat");
    let y = FileResult { hits: vec![("yara".into(), "MAL_X".into())], ..Default::default() };
    assert_eq!(y.verdict(), "threat");
}

#[test]
fn digest_and_enumerate() {
    let d = tmp("enum");
    std::fs::create_dir_all(d.join("a/b")).unwrap();
    std::fs::write(d.join("a/one.txt"), b"abc").unwrap();
    std::fs::write(d.join("a/b/two.bin"), vec![7u8; 20000]).unwrap();
    std::fs::write(d.join("three"), b"").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(d.join("a"), d.join("a/b/loop")).unwrap();
    let stop = AtomicBool::new(false);
    let mut f = enumerate(&[d.join("a"), d.join("three"), d.join("missing")], &stop, |_| {});
    f.sort();
    assert_eq!(f.len(), 3, "{f:?}");
    let (sha, head, n) = digest(&d.join("a/one.txt"), &stop).unwrap();
    assert_eq!(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!((head.as_slice(), n), (&b"abc"[..], 3));
    let (_, head, n) = digest(&d.join("a/b/two.bin"), &stop).unwrap();
    assert_eq!((head.len(), n), (8192, 20000));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(digest(&d.join("a/b/two.bin"), &stop).is_err());
    assert!(enumerate(&[d.join("a")], &stop, |_| {}).is_empty());
}

#[test]
fn quarantine_round_trip() {
    let d = tmp("quar");
    let q = Quarantine { dir: d.join("q") };
    let bad = d.join("bad file.exe");
    let body: Vec<u8> = (0..70000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&bad, &body).unwrap();
    let r = FileResult { path: bad.clone(), size: body.len() as u64, hits: vec![("clamav".into(), "Win.Test".into())], ..Default::default() };
    // A file that changed since the scan is refused and stays where it is.
    let changed = FileResult { sha256: "aa".into(), ..r.clone() };
    assert!(q.put(&changed, None).unwrap_err().contains("changed since"));
    assert!(bad.exists() && q.list().is_empty() && std::fs::read_dir(d.join("q")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().ends_with(".fsq")));
    let (sha, _, _) = digest(&bad, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    let r = FileResult { sha256: sha.clone(), ..r };
    let rec = q.put(&r, Some(3)).unwrap();
    assert_eq!(rec["sha256"], sha.as_str());
    assert!(!bad.exists(), "the file must leave its folder");
    let id = rec["id"].as_str().unwrap().to_string();
    let held = std::fs::read(d.join("q").join(format!("{id}.fsq"))).unwrap();
    assert_eq!(held.len(), body.len());
    assert_ne!(held, body, "the held copy must not be the plain file");
    assert_eq!(q.list().len(), 1);
    assert_eq!(rec["why"][0], "ClamAV: Win.Test");
    // Something new took its place: the restored file must not overwrite it.
    std::fs::write(&bad, b"new").unwrap();
    let to = q.restore(&id).unwrap();
    assert_eq!(to.file_name().unwrap().to_string_lossy(), "bad file (restored).exe");
    assert_eq!(std::fs::read(&to).unwrap(), body);
    assert_eq!(std::fs::read(&bad).unwrap(), b"new");
    assert!(q.list().is_empty());
    assert!(q.restore(&id).is_err());
    // Delete for good.
    let rec = q.put(&FileResult { path: to.clone(), ..Default::default() }, None).unwrap();
    let id = rec["id"].as_str().unwrap().to_string();
    q.destroy(&id).unwrap();
    assert!(q.list().is_empty() && !d.join("q").join(format!("{id}.fsq")).exists() && !to.exists());
    // A name that isn't an id can't reach outside the folder.
    assert!(q.destroy("..\\..\\x").is_err() && q.restore("../x").is_err());
    // A file that can't be read is left alone and nothing is recorded.
    assert!(q.put(&FileResult { path: d.join("gone.exe"), ..Default::default() }, None).is_err());
    // Ids never repeat, even after the list shrinks within the same instant.
    let mut ids = std::collections::HashSet::new();
    for i in 0..6 {
        let f = d.join(format!("f{i}.bin"));
        std::fs::write(&f, format!("body {i}")).unwrap();
        let id = q.put(&FileResult { path: f, ..Default::default() }, None).unwrap()["id"].as_str().unwrap().to_string();
        assert!(ids.insert(id.clone()), "a quarantine id was used twice");
        if i % 2 == 0 {
            q.destroy(&id).unwrap();
        }
    }
    assert_eq!(q.list().len(), 3);
    // An empty id is refused, and a damaged list is never replaced by an empty one.
    assert!(q.destroy("").is_err());
    std::fs::write(d.join("q").join("index.json"), b"{ not json").unwrap();
    let f = d.join("later.bin");
    std::fs::write(&f, b"x").unwrap();
    assert!(q.put(&FileResult { path: f.clone(), ..Default::default() }, None).unwrap_err().contains("damaged"));
    assert!(f.exists() && std::fs::read(d.join("q").join("index.json")).unwrap() == b"{ not json");
    // A held copy that was tampered with is not put back.
    std::fs::remove_file(d.join("q").join("index.json")).unwrap();
    let (sha, _, _) = digest(&f, &std::sync::atomic::AtomicBool::new(false)).unwrap();
    let id = q.put(&FileResult { path: f.clone(), sha256: sha, ..Default::default() }, None).unwrap()["id"].as_str().unwrap().to_string();
    std::fs::write(d.join("q").join(format!("{id}.fsq")), b"zz").unwrap();
    assert!(q.restore(&id).unwrap_err().contains("damaged"));
    assert!(!f.exists() && q.list().len() == 1);
}

#[test]
fn a_whole_scan_without_engines() {
    let d = tmp("scan");
    let (mut c, ev) = core(&d);
    let files = d.join("files");
    std::fs::create_dir_all(files.join("sub")).unwrap();
    std::fs::write(files.join("notes.txt"), b"hello").unwrap();
    std::fs::write(files.join("sub/invoice.pdf"), b"MZ\x90\0 this is a program").unwrap();
    std::fs::write(files.join("sub/tool.exe"), b"MZ\x90\0").unwrap();
    let init = c.handle("init", &json!({})).unwrap();
    assert_eq!(init["engines"]["clamav"]["installed"], false);
    assert_eq!(init["settings"]["clamav"], true);
    c.handle("import_paths", &json!({"paths": [files.display().to_string()]})).unwrap();
    let done = wait_done(&ev);
    let s = &done["summary"];
    assert_eq!((s["files"].as_u64(), s["threats"].as_u64(), s["suspicious"].as_u64()), (Some(3), Some(0), Some(1)), "{s}");
    assert_eq!(s["engines"]["clamav"]["state"], "missing");
    assert_eq!(s["engines"]["checks"]["state"], "ok");
    let list = done["files"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    assert_eq!(list[0]["name"], "invoice.pdf");
    assert_eq!(list[0]["verdict"], "suspicious");
    assert_eq!(list[0]["sha256"].as_str().unwrap().len(), 64);
    let scan = s["id"].clone();
    // Actions name a finding of this scan; a stale scan id is refused.
    assert!(c.handle("quarantine", &json!({"scan": 999, "id": 0})).is_err());
    assert!(c.handle("quarantine", &json!({"scan": scan, "id": 77})).is_err());
    let after = c.handle("quarantine", &json!({"scan": scan, "id": 0})).unwrap();
    assert_eq!(after["state"], "quarantined");
    assert!(!files.join("sub/invoice.pdf").exists());
    assert!(c.handle("quarantine", &json!({"scan": scan, "id": 0})).is_err(), "twice");
    assert!(c.handle("delete", &json!({"scan": scan, "id": 0})).is_err(), "already gone");
    let q = c.handle("quarantine_list", &json!({})).unwrap();
    assert_eq!(q.as_array().unwrap().len(), 1);
    let back = c.handle("quarantine_restore", &json!({"id": q[0]["id"]})).unwrap();
    assert!(Path::new(back["to"].as_str().unwrap()).exists());
    let tool = list.iter().find(|f| f["name"] == "tool.exe").unwrap()["id"].clone();
    // A clean file is never deleted for good, and the page must name the same file the scan has.
    assert!(c.handle("delete", &json!({"scan": scan, "id": tool})).unwrap_err().contains("Quarantine it instead"));
    assert!(c.handle("quarantine", &json!({"scan": scan, "id": tool, "path": "C:\\other.exe"})).unwrap_err().contains("Nothing was changed"));
    assert!(files.join("sub/tool.exe").exists());
    assert_eq!(c.handle("quarantine", &json!({"scan": scan, "id": tool, "path": files.join("sub/tool.exe").display().to_string()})).unwrap()["state"], "quarantined");
    assert!(!files.join("sub/tool.exe").exists());
    // History keeps the scan and its findings, not the clean files.
    let h = c.handle("history", &json!({})).unwrap();
    assert_eq!(h.as_array().unwrap().len(), 1);
    assert_eq!(h[0]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(c.handle("history_clear", &json!({})).unwrap(), json!([]));
    // Settings are cleaned and kept.
    let s = c.handle("settings_set", &json!({"yara": false, "maxMb": 999999, "junk": 1})).unwrap();
    assert_eq!((s["settings"]["yara"].as_bool(), s["settings"]["maxMb"].as_u64()), (Some(false), Some(2000)));
    assert!(s["settings"].get("junk").is_none());
    assert!(c.handle("import_paths", &json!({"paths": ["/nowhere/at/all"]})).is_err());
    assert!(c.handle("nonsense", &json!({})).is_err());
}

#[test]
fn checks_switched_off_and_stop() {
    let d = tmp("off");
    let (mut c, ev) = core(&d);
    std::fs::write(d.join("invoice.pdf"), b"MZ").unwrap();
    c.handle("settings_set", &json!({"checks": false})).unwrap();
    c.handle("import_paths", &json!({"paths": [d.join("invoice.pdf").display().to_string()]})).unwrap();
    let done = wait_done(&ev);
    assert_eq!(done["summary"]["suspicious"], 0);
    assert_eq!(done["summary"]["engines"]["checks"]["state"], "off");
    assert_eq!(done["files"][0]["verdict"], "clean");
}
