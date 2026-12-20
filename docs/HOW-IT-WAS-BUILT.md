# How Fusion Scanner was built

Fusion Scanner went from an idea to version 1.0.1 in one day, 18 December 2026. This is the honest
account of how: what was asked for, what was built, what broke, and what is still not proven.

## The starting point

The founder of LinderFusion Tech asked for one window: drop a file or a folder on it, and it says
whether the file is safe, using more than one engine, in words anyone can read.

Online multi-engine scanners exist, but they need you to upload the file. This one had to run on the
PC, work with no internet, and never send a file anywhere.

## The stack, and why

| Choice | Why |
|---|---|
| **Rust** for the program | One small exe, no runtime to install, and safe handling of hostile file names and paths. |
| **WebView2** for the window (`wry` and `tao`) | Windows already has it. The interface is plain HTML, CSS and JavaScript. No Electron, no bundled browser. |
| **No JavaScript framework** | The interface is one page and about a thousand lines. |
| **ClamAV as a helper program** | `clamd` loads its database once and stays ready, so every scan after the first starts at once. It runs on 127.0.0.1 only. |
| **Microsoft Defender through `MpCmdRun`** | Every Windows PC has it. Asking it costs nothing and gives a second opinion. |
| **YARA with the YARA Forge core rules** | Rules written by researchers catch families and tools that signatures miss. |
| **Cross-compiled from Linux** | Built on a Linux box with `mingw-w64`, tested on real Windows machines. |

The WebView2 bindings normally need a `WebView2Loader.dll` next to the exe. The copy in `vendor/` embeds
the DLL in the exe, writes it out on first run, checks it byte for byte and loads it by full path. That
is what makes the app a single file.

## 1.0.0: four engines and an honest answer

The engines were the easy part. The hard part was never saying "clean" when that was not known.

Two independent code reviews were done before release, one of the engine side and one of the page.
Between them they raised 58 points. The ones that mattered most:

- **A stopped scan looked like a clean one.** Pressing Stop while Defender or YARA were still running
  was reported as a full clean scan. The banner is now only green when a virus engine finished on
  every file.
- **Skipped files looked clean.** ClamAV and YARA skip files over a size limit without a word. Those
  files are now counted and marked.
- **Quarantine could overwrite itself.** Two files could get the same quarantine id. Ids are now
  unique and a held file is never overwritten.
- **The file could change under you.** Quarantine and delete now refuse a file whose SHA-256 is no
  longer what was scanned, and the quarantine list is written before the original is removed.
- **Look-alike names.** Windows quietly treats `setup.exe.` as `setup.exe`. The app now uses exact
  paths so one cannot stand in for the other.
- **Rule names are not all equal.** YARA rules for vulnerabilities, exploits and hacking tools are
  shown as Suspicious, not Threat.

**Measured** on a Windows Server 2022 test machine: 11 unit tests, 102 backend checks against the real
exe and the real engines, 64 page checks, and a scan of the whole of `System32` (14,578 files, 3.8 GB)
that left no engine process behind.

### The window nobody had seen

All of that testing ran without the app's own window: the backend through a windowless test mode, the
page in Chrome. The real window had never opened.

So it was driven by hand over Remote Desktop: real drag and drop from Explorer, one file and three at
once, quarantine, put back (byte for byte), themes, restart. It worked, and it showed four things no
automated test had:

1. The window was taller than the 1366 by 768 screen, with the bottom of the page under the taskbar.
2. Quarantining a file the account could not delete gave the wrong advice.
3. The title bar stayed dark after a light theme was picked.
4. A double full stop in the quarantine list.

All four were fixed before release.

## 1.0.1: the antivirus ate the rules

The first run on a second PC failed in minutes. The YARA update said:

> The downloaded rules look wrong (0 rules, where 0 are in use now)

The download was fine. Microsoft Defender, with current definitions, had read the YARA rule file,
seen thousands of malware signatures in plain text, called the file a trojan and deleted it: the copy
that shipped with the app and the fresh download as well. The scanner's own rule book looked like a
virus to another scanner.

The test machine had missed it because it has no internet and its Defender definitions were a month
old. That is the lesson of this release: **anything an antivirus might care about has to be tried on a
PC with current definitions.**

The first idea was to feed the rules to the compiler through a named pipe, so the text never touched
the disk. The compiler would not open a pipe. That was dropped.

Then two things were measured:

- On the PC with current definitions, the **compiled** rule file was read, copied and scanned by
  Defender with no detection. Only the readable text was flagged.
- The rule compiler reads from standard input and produces a byte-identical file.

So 1.0.1 ships and stores only the compiled rules. An update is downloaded to memory, unpacked in
memory by the app itself, checked, and piped into the compiler. The readable text never exists as a
file.

**Measured** on the PC with current definitions: a real online rule update in 2 seconds (5,089 rules),
a scan with all four engines, and a Defender scan of the whole app folder that found nothing.

## What real use showed next

Two large scans of installed programs followed: 16,362 files and 42,435 files. Every one of the 41
hits was a ClamAV packer or heuristic name, most of them on files with a valid signature from Adobe,
Citrix, Google, HP, NVIDIA, Microsoft or VideoLAN. None was confirmed as malware.

That is a real weakness in 1.0.1 and it is listed in the README: the app already checks the signature
and shows it, but it still labels a validly signed file Threat on a single ClamAV name. The same scans
showed a socket error on folders of thousands of tiny files, and an unhelpful "Unknown error" for
files in use.

## Still not proven

- No real malware and no EICAR file have been scanned. Detection was proven with a harmless marker
  file and a test-only signature.
- Microsoft Defender has never named a file in a test.
- ClamAV has not been seen downloading a newer database, because it was current each time.
- Windows 10 has not been tried.
