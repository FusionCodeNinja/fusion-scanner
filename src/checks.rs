//! Fusion Scanner's own checks. They don't know viruses by name; they look
//! for the tricks malware uses to get opened: a program wearing another file
//! type's name, a hidden second extension, a broken signature. Each gives a
//! note, and only the real tricks count as "suspicious".


/// What the file really is, from its first bytes.
pub fn kind(head: &[u8]) -> &'static str {
    let h = head;
    let at = |o: usize, m: &[u8]| h.len() >= o + m.len() && &h[o..o + m.len()] == m;
    if at(0, b"MZ") {
        "Windows program"
    } else if at(0, b"\x7fELF") {
        "Linux program"
    } else if at(0, &[0xCF, 0xFA, 0xED, 0xFE]) || at(0, &[0xCA, 0xFE, 0xBA, 0xBE]) && h.len() > 7 && h[7] < 20 {
        "Mac program"
    } else if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") {
        "Zip archive"
    } else if at(0, &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        "Old Office file or installer"
    } else if at(0, b"%PDF") {
        "PDF"
    } else if at(0, b"Rar!") {
        "RAR archive"
    } else if at(0, b"7z\xBC\xAF\x27\x1C") {
        "7-Zip archive"
    } else if at(0, &[0x1F, 0x8B]) {
        "Gzip archive"
    } else if at(0, &[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0]) {
        "Windows shortcut"
    } else if at(0, b"MSCF") {
        "Cabinet archive"
    } else if at(0, &[0xFF, 0xD8, 0xFF]) {
        "JPEG picture"
    } else if at(0, b"\x89PNG") {
        "PNG picture"
    } else if at(0, b"GIF8") {
        "GIF picture"
    } else if at(0, b"#!") {
        "Script"
    } else if at(0, b"{\\rtf") {
        "Rich text"
    } else {
        ""
    }
}

/// Extensions Windows will run when opened.
pub const RUNS: [&str; 26] = ["exe", "scr", "com", "pif", "cpl", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "reg", "dll", "sys", "ocx", "msc", "appx"];
/// Extensions people expect to be documents or media.
const HARMLESS: [&str; 30] = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "wav", "avi", "mov", "mkv", "zip", "htm", "html", "odt", "ods", "webp", "svg", "log", "xml"];

fn ext(name: &str) -> String {
    name.rsplit_once('.').map(|x| x.1.trim().to_ascii_lowercase()).unwrap_or_default()
}

pub struct Note {
    pub text: String,
    pub suspicious: bool,
}

impl Note {
    fn info(t: impl Into<String>) -> Note {
        Note { text: t.into(), suspicious: false }
    }
    fn bad(t: impl Into<String>) -> Note {
        Note { text: t.into(), suspicious: true }
    }
}

/// Checks that need only the name and the first bytes.
pub fn look(name: &str, head: &[u8]) -> Vec<Note> {
    let mut notes = Vec::new();
    let e = ext(name);
    let k = kind(head);
    let program = matches!(k, "Windows program" | "Linux program" | "Mac program");
    if program && HARMLESS.contains(&e.as_str()) {
        notes.push(Note::bad(format!("This is a {} named like a .{e} file. Real .{e} files are never programs.", k.to_lowercase())));
    }
    if k == "Windows shortcut" && e != "lnk" {
        notes.push(Note::bad(format!("This is a Windows shortcut named like a .{e} file. Shortcuts can run commands.")));
    }
    // "invoice.pdf.exe": the name pretends to be the first type, Windows runs the second.
    let stem = name.rsplit_once('.').map(|x| x.0).unwrap_or(name);
    let inner = ext(stem);
    if RUNS.contains(&e.as_str()) && e != "dll" && e != "sys" && HARMLESS.contains(&inner.as_str()) {
        notes.push(Note::bad(format!("Two extensions: it looks like a .{inner} file but Windows runs it as .{e}.")));
    }
    if name.contains(['\u{202E}', '\u{202D}', '\u{2066}', '\u{2067}', '\u{200F}']) {
        notes.push(Note::bad("The name has hidden characters that show its letters in a different order, a trick to hide the real file type."));
    }
    if stem.contains("      ") && RUNS.contains(&e.as_str()) {
        notes.push(Note::bad("The name has a long run of spaces before the extension, a trick to push the real file type out of sight."));
    }
    if k == "Zip archive" && matches!(e.as_str(), "docm" | "xlsm" | "pptm" | "dotm" | "xlam") || head.windows(14).any(|w| w == b"vbaProject.bin") {
        notes.push(Note::info("An Office file that carries macros (small programs). Only allow macros from someone you trust."));
    }
    if matches!(e.as_str(), "bat" | "cmd" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "hta" | "reg" | "lnk" | "scr" | "pif") && !notes.iter().any(|n| n.suspicious) {
        notes.push(Note::info(format!("A .{e} file runs commands when opened.")));
    }
    notes
}

/// The signature on a program: 0 valid, 1 none, 2 tampered or distrusted, 3 couldn't be verified.
pub fn signature_note(state: u8) -> Option<Note> {
    match state {
        0 => Some(Note::info("Signed by its publisher, and the signature is valid.")),
        2 => Some(Note::bad("Its signature is broken: the file was changed after it was signed, or Windows has withdrawn trust in the signer.")),
        3 => Some(Note::info("It is signed, but Windows couldn't confirm the signature on this PC (an expired or unknown certificate, or no internet to check it).")),
        _ => Some(Note::info("Not signed by a publisher. Many honest small programs aren't, but nearly all malware isn't either.")),
    }
}

pub fn web_note(zone: Option<u32>) -> Option<Note> {
    match zone {
        Some(3) | Some(4) => Some(Note::info("Windows marked this file as downloaded from the internet.")),
        _ => None,
    }
}

pub fn can_be_signed(name: &str, head: &[u8]) -> bool {
    kind(head) == "Windows program" || matches!(ext(name).as_str(), "msi" | "msp" | "ps1" | "cab" | "appx" | "msix")
}
