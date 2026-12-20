//! The engines that are run once for each thing dropped in and report every
//! bad file under it: Microsoft Defender (MpCmdRun.exe, already part of
//! Windows) and YARA (yara64.exe with the YARA Forge rule set).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

// ---------------------------------------------------------------- Defender

/// The newest MpCmdRun.exe: the updated platform folder if there is one, else the one in Program Files.
pub fn defender_exe(program_data: &Path, program_files: &Path) -> Option<PathBuf> {
    let plat = program_data.join("Microsoft").join("Windows Defender").join("Platform");
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    if let Ok(rd) = std::fs::read_dir(&plat) {
        for e in rd.flatten() {
            let exe = e.path().join("MpCmdRun.exe");
            if !exe.is_file() {
                continue;
            }
            let v: Vec<u64> = e.file_name().to_string_lossy().split(['.', '-']).map(|x| x.parse().unwrap_or(0)).collect();
            if best.as_ref().map(|b| v > b.0).unwrap_or(true) {
                best = Some((v, exe));
            }
        }
    }
    best.map(|b| b.1).or_else(|| Some(program_files.join("Windows Defender").join("MpCmdRun.exe")).filter(|p| p.is_file()))
}

pub fn defender_args(target: &Path) -> Vec<String> {
    vec!["-Scan".into(), "-ScanType".into(), "3".into(), "-File".into(), target.display().to_string(), "-DisableRemediation".into()]
}

/// (file, threat) pairs from MpCmdRun's report:
///   Threat                  : Virus:DOS/EICAR_Test_File
///   Resources               : 1 total
///       file                : C:\x\eicar.com
///       containerfile       : C:\x\a.zip
///       file                : C:\x\a.zip->eicar.com
pub fn defender_parse(out: &str) -> Vec<(String, String)> {
    let mut hits: Vec<(String, String)> = Vec::new();
    let mut threat = String::new();
    for line in out.lines() {
        let Some((k, v)) = line.split_once(" : ") else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "threat" {
            threat = v.to_string();
        } else if (k == "file" || k == "containerfile") && !threat.is_empty() {
            // Something inside an archive is reported against the archive.
            let file = v.split("->").next().unwrap_or(v).trim().to_string();
            if !file.is_empty() && !hits.iter().any(|h| h.0.eq_ignore_ascii_case(&file) && h.1 == threat) {
                hits.push((file, threat.clone()));
            }
        }
    }
    hits
}

/// Why Defender gave no verdict, from its output and exit code, in plain words.
pub fn defender_problem(code: i32, out: &str) -> Option<String> {
    if code == 0 || !defender_parse(out).is_empty() {
        return None;
    }
    let low = out.to_ascii_lowercase();
    Some(if low.contains("0x800106ba") || low.contains("service") && low.contains("stopped") {
        "Microsoft Defender is switched off on this PC (another antivirus may have replaced it).".into()
    } else if low.contains("0x80508023") || low.contains("found no threats") {
        return None;
    } else {
        let last = out.lines().map(str::trim).filter(|l| !l.is_empty()).last().unwrap_or("");
        format!("Microsoft Defender couldn't scan this (code {code}). {last}")
    })
}

// ---------------------------------------------------------------- YARA

pub fn yara_dir(engines: &Path) -> PathBuf {
    engines.join("yara")
}

/// "RULE_NAME C:\path with spaces\file.exe" -> (file, rule)
pub fn yara_parse(out: &str) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    for line in out.lines() {
        let l = line.trim_end();
        let Some((rule, file)) = l.split_once(' ') else { continue };
        if rule.is_empty() || file.is_empty() || !rule.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        hits.push((file.to_string(), rule.to_string()));
    }
    hits
}

/// Rule names in the Forge set start with what they are. These kinds name
/// known malware; the rest (SUSP_, HKTL_, PUA_ and so on) only say "look closer".
/// The bundled Forge "core" set holds rules its authors rate as accurate, and
/// each starts with the collection it came from. A match from one of those
/// collections names known malware unless the rule says it is only a hint
/// (SUSP, HKTL, VULN, EXPL, INDICATOR and so on: VULN matches honest but flawed
/// drivers). A rule from anywhere else counts only when its own name says what it is.
pub fn yara_is_malware(rule: &str) -> bool {
    const SOURCES: [&str; 36] = [
        "MALPEDIA", "SIGNATURE", "SEKOIA", "DITEKSHEN", "VOLEXITY", "FIREEYE", "ARKBIRD", "CAPE", "RUSSIANPANDA", "GCTI", "ESET", "TRELLIX",
        "HARFANGLAB", "EMBEERESEARCH", "SECUINFRA", "AVASTTI", "WITHSECURELABS", "BLACKBERRY", "SBOUSSEADEN", "ELCEEF", "R3C0NST", "NCSC",
        "CLUSTER25", "CRAIU", "COD3NYM", "CADOSECURITY", "TELEKOM", "DR4K0NIA", "CHECK", "SYNACKTIV", "ELASTIC", "DELIVRTO", "MICROSOFT",
        "REVERSINGLABS", "BINARYALERT", "MALWARE",
    ];
    const SOFT: [&str; 20] = [
        "SUSP", "SUSPICIOUS", "HKTL", "HACKTOOL", "TOOL", "PUA", "VULN", "EXPL", "EXPLOIT", "INDICATOR", "LOG", "EXT", "INFO", "INFORMATIONAL",
        "METHODOLOGY", "HUNT", "HUNTING", "BUILDER", "RICHHEADERS", "PACKER",
    ];
    const KINDS: [&str; 16] = [
        "MAL", "MALWARE", "APT", "RAT", "RANSOM", "RANSOMWARE", "CRIME", "WEBSHELL", "TROJAN", "BACKDOOR", "STEALER", "INFOSTEALER", "LOADER", "WIPER",
        "ROOTKIT", "IMPLANT",
    ];
    let up = rule.to_ascii_uppercase();
    let tokens: Vec<&str> = up.split('_').filter(|t| !t.is_empty()).collect();
    if tokens.iter().any(|t| SOFT.contains(t)) {
        return false;
    }
    match tokens.first() {
        Some(first) if SOURCES.contains(first) => true,
        _ => tokens.iter().take(3).any(|t| KINDS.contains(t)),
    }
}

/// Files YARA couldn't read or gave up on, from what it prints beside its results:
///   error scanning C:\x\big.bin: could not open file
pub fn yara_errors(err: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in err.lines() {
        let Some(rest) = line.trim().strip_prefix("error scanning ") else { continue };
        let Some((file, why)) = rest.rsplit_once(": ") else { continue };
        out.push((file.to_string(), why.trim().to_string()));
    }
    out
}

/// Text from a tool that prints in the console's code page (MpCmdRun does).
pub fn console_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => oem(bytes),
    }
}

#[cfg(windows)]
fn oem(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, std::ptr::null_mut(), 0);
        if n <= 0 {
            return String::from_utf8_lossy(bytes).to_string();
        }
        let mut w = vec![0u16; n as usize];
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, w.as_mut_ptr(), n);
        String::from_utf16_lossy(&w)
    }
}

#[cfg(not(windows))]
fn oem(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

/// One spelling for a path, so the same file named by two tools compares equal.
pub fn norm_path(p: &str) -> String {
    let mut s = p.trim().replace('/', "\\");
    if let Some(rest) = s.strip_prefix("\\\\?\\UNC\\") {
        s = format!("\\\\{rest}");
    } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest.to_string();
    }
    let unc = s.starts_with("\\\\");
    let mut out = String::with_capacity(s.len());
    let mut prev = false;
    for c in s.chars() {
        if c == '\\' {
            if !prev {
                out.push(c);
            }
            prev = true;
        } else {
            out.push(c);
            prev = false;
        }
    }
    if unc {
        out.insert(0, '\\');
    }
    out.to_lowercase()
}

/// Name, date and size of a rules file, from the header YARA Forge writes.
/// Reads the facts YARA Forge writes at the top of its rules file.
pub fn yara_head(text: &[u8]) -> Value {
    let s = String::from_utf8_lossy(&text[..text.len().min(4096)]).to_string();
    let field = |k: &str| s.lines().find_map(|l| l.trim_start_matches([' ', '*']).strip_prefix(k).map(|v| v.trim_start_matches(':').trim().to_string()));
    json!({
        "name": field("Name").unwrap_or_default(),
        "built": field("Creation Date").unwrap_or_default(),
        "rules": field("Number of Rules").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0),
    })
}

/// Takes one file out of a zip held in memory (the first whose name ends with `wanted`).
pub fn unzip_one(zip: &[u8], wanted: &str) -> Result<Vec<u8>, String> {
    let bad = || "The download isn't a zip file, so it wasn't used.".to_string();
    let u16at = |i: usize| zip.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32at = |i: usize| zip.get(i..i + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if zip.len() < 22 {
        return Err(bad());
    }
    let end = (0..=zip.len() - 22).rev().take(66_000).find(|&i| zip[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]).ok_or_else(bad)?;
    let (count, mut at) = (u16at(end + 10).ok_or_else(bad)?, u32at(end + 16).ok_or_else(bad)?);
    for _ in 0..count {
        if zip.get(at..at + 4) != Some(&[0x50, 0x4b, 0x01, 0x02][..]) {
            return Err(bad());
        }
        let (method, packed, size) = (u16at(at + 10).ok_or_else(bad)?, u32at(at + 20).ok_or_else(bad)?, u32at(at + 24).ok_or_else(bad)?);
        let (nlen, xlen, clen, local) = (u16at(at + 28).ok_or_else(bad)?, u16at(at + 30).ok_or_else(bad)?, u16at(at + 32).ok_or_else(bad)?, u32at(at + 42).ok_or_else(bad)?);
        let name = String::from_utf8_lossy(zip.get(at + 46..at + 46 + nlen).ok_or_else(bad)?).to_lowercase();
        if name.ends_with(&wanted.to_lowercase()) {
            if size > 200 << 20 {
                return Err("The download is far bigger than a rules file should be, so it wasn't used.".into());
            }
            let start = local + 30 + u16at(local + 26).ok_or_else(bad)? + u16at(local + 28).ok_or_else(bad)?;
            let data = zip.get(start..start + packed).ok_or_else(bad)?;
            let out = match method {
                0 => data.to_vec(),
                8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, 200 << 20).map_err(|_| "The download is damaged, so it wasn't used.".to_string())?,
                _ => return Err("The download is packed in a way the app can't open, so it wasn't used.".into()),
            };
            if out.len() != size {
                return Err("The download is damaged, so it wasn't used.".into());
            }
            return Ok(out);
        }
        at += 46 + nlen + xlen + clen;
    }
    Err("The download held no rules file.".into())
}

pub fn yara_args(compiled: &Path, target: &Path, max_mb: u64, list: bool) -> Vec<String> {
    let mut v = yara_args_inner(compiled, target, max_mb);
    if list {
        v.insert(0, "--scan-list".into());
    }
    v
}

fn yara_args_inner(compiled: &Path, target: &Path, max_mb: u64) -> Vec<String> {
    vec![
        "-C".into(), "-r".into(), "-w".into(), "-N".into(), "-f".into(), "-p".into(), "2".into(), "-a".into(), "60".into(),
        format!("--skip-larger={}", max_mb.saturating_mul(1024 * 1024)),
        compiled.display().to_string(), target.display().to_string(),
    ]
}
