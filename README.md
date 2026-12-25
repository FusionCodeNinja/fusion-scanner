<div align="center">

<img src="assets/fusionscanner-256.png" width="112" alt="Fusion Scanner icon">

# Fusion Scanner

**Drop a file on it. Four engines tell you if it is safe.**

A file scanner for Windows that checks anything you give it with ClamAV, Microsoft Defender,
YARA rules and its own checks, and shows what each one said in plain words.

![Version 1.0.1](https://img.shields.io/badge/version-1.0.1-2ea8ff?style=flat-square)
![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-2b88d8?style=flat-square)
![Rust](https://img.shields.io/badge/built%20with-Rust%20%2B%20WebView2-f46623?style=flat-square)
![Price: free](https://img.shields.io/badge/price-free-3ddc84?style=flat-square)
![Licence: MIT](https://img.shields.io/badge/licence-MIT-8a8f98?style=flat-square)

### [Download for Windows](../../releases/latest) &nbsp;·&nbsp; [Watch the video](https://fusioncodeninja.github.io/fusion-scanner/) &nbsp;·&nbsp; [How it was built](docs/HOW-IT-WAS-BUILT.md) &nbsp;·&nbsp; [Build it yourself](docs/BUILDING.md)

<br>

<img src="docs/media/fusion-scanner-demo.gif" alt="Fusion Scanner: drop zone, a scan running, the results, one file opened, and the quarantine page" width="920">

</div>

<br>

## What it does

You download something and you are not sure about it. Drop it on the window. Every file is checked
by each engine that is switched on, and you get one clear answer per file.

| | |
|---|---|
| **Four engines, one window** | ClamAV (included), Microsoft Defender (a second opinion from the antivirus Windows already has), YARA rules from malware researchers (included), and Fusion checks. |
| **Fusion checks** | Its own checks for the tricks a signature misses: a program dressed up as a document, two extensions (`report.pdf.exe`), hidden characters that reverse a name, and broken or missing signatures. |
| **Says what each engine said** | Open any file to see every engine's verdict, the file's SHA-256, whether it is signed, and where it came from. |
| **An honest green** | The banner is only green when a virus engine ran to the end on every file. If an engine did not run, was stopped, or skipped files, it says so. |
| **Quarantine you can undo** | Quarantine scrambles the file and locks it away so it cannot run. Put back restores it byte for byte. |
| **Works offline** | The engines and their databases come in the folder. Updates are one button, or import the database files on a PC with no internet. |
| **Private** | Scanning never changes a file and nothing about your files is ever uploaded. Updating only downloads. |
| **Yours to style** | 18 themes, your own colours, corner style, text size and font. |

It checks files when you ask. It does not watch the PC in the background, so keep Microsoft
Defender or your own antivirus switched on.

## What the results mean

| Result | Meaning |
|---|---|
| **Threat** | An engine named the file as known malware. |
| **Suspicious** | Something is odd: a rule that only says "look closer", or a program dressed up as a document. |
| **Not checked** | The file could not be read (in use, no permission, cloud only). |
| **Clean** | No engine that ran found anything. |

<img src="docs/images/04-file-detail.png" alt="One file opened, showing what each engine said" width="920">

## Screenshots

<table>
<tr>
<td width="50%"><img src="docs/images/01-drop-zone.png" alt="Drop zone"><br><sub><b>Drop zone</b>, with the state of each engine underneath</sub></td>
<td width="50%"><img src="docs/images/03-results.png" alt="Results"><br><sub><b>Results</b>: what was found, and what came back clean</sub></td>
</tr>
<tr>
<td><img src="docs/images/05-quarantine.png" alt="Quarantine"><br><sub><b>Quarantine</b>, with Put back</sub></td>
<td><img src="docs/images/06-history.png" alt="History"><br><sub><b>History</b> of the last 100 scans</sub></td>
</tr>
<tr>
<td><img src="docs/images/07-engines.png" alt="Engines"><br><sub><b>Engines</b>: versions, dates and updates</sub></td>
<td><img src="docs/images/08-settings.png" alt="Settings"><br><sub><b>Settings</b></sub></td>
</tr>
<tr>
<td><img src="docs/images/09-colours.png" alt="Colours panel"><br><sub><b>Colours</b>: 18 themes and your own</sub></td>
<td><img src="docs/images/10-look-synthwave.png" alt="Synthwave theme"><br><sub><b>Synthwave</b> theme</sub></td>
</tr>
<tr>
<td><img src="docs/images/11-look-arctic.png" alt="Arctic theme"><br><sub><b>Arctic</b>, a light theme</sub></td>
<td><img src="docs/images/12-look-terminal.png" alt="Terminal theme"><br><sub><b>Terminal</b> theme</sub></td>
</tr>
</table>

The files in these pictures are harmless test files. The "threat" is a marker file that a test-only
signature names.

## Install

1. Download **FusionScanner-1.0.1.zip** from [Releases](../../releases/latest).
2. Unzip it anywhere. Keep the `engines` folder next to `FusionScanner.exe`.
3. Double-click `FusionScanner.exe`, open **Engines** and press **Update everything**.

**Needs:** Windows 10 or 11, 64-bit (or Windows Server 2019 or newer), and the Microsoft Edge WebView2
runtime, which Windows 11 and current Windows 10 already have. There is no installer and it does not
need administrator rights. Settings, history and quarantine live in `%LOCALAPPDATA%\FusionScanner`.

The first scan waits about half a minute while ClamAV loads its database, and ClamAV holds about
1 GB of memory while the app is open. Settings has a switch to free that memory between scans.

> The download is not code-signed yet, so Windows SmartScreen may ask before it runs. The SHA-256 of
> the zip and the exe are on the release page so you can check what you downloaded.

## How it works

```
 files and folders you drop
        |
        v
  +-------------------+     walks folders, skips cloud-only files,
  |  File list        |     takes the SHA-256 of every file
  +-------------------+
        |
        +--> ClamAV         clamd runs beside the app on 127.0.0.1 and keeps its database loaded
        |
        +--> Defender       MpCmdRun custom scan, read back from Windows
        |
        +--> YARA           yara64 with the compiled YARA Forge core rules
        |
        +--> Fusion checks  file type against its name, extensions, hidden characters,
        |                   Authenticode and catalog signatures, downloaded-from-internet mark
        v
  +-------------------+     the worst answer wins, and every engine's own
  |  Verdict          |     answer is kept so you can see who said what
  +-------------------+
```

- **The engines are separate programs.** Fusion Scanner starts them, talks to them, and closes them. A
  job object makes sure none is left running when the window closes.
- **The YARA rules ship compiled.** Antivirus programs mistake the readable rule text, which is full of
  malware signatures, for malware and delete it. So the rules are stored compiled, and an update is
  downloaded to memory, unpacked in memory and piped straight into the compiler. The story is in
  [How it was built](docs/HOW-IT-WAS-BUILT.md).
- **Quarantine and delete are careful.** They refuse a file that changed since the scan, and the
  quarantine list is written before the original is removed.

## What is in this repo

```
src/        Rust: window, scan engine, ClamAV client, Defender and YARA runners, Fusion checks
web/        The interface: plain JavaScript, HTML and CSS, no framework
vendor/     A patched copy of webview2-com-sys, so the app ships as a single exe
tests/      Backend tests and page tests that drive the real app on a Windows machine
assets/     Icon
licenses/   Licences of the third-party parts that ship with the app
docs/       How it was built, how to build it, and the screenshots
```

About 3,900 lines of Rust and 1,250 lines of JavaScript, HTML and CSS. No web framework, no Electron.
The exe is one file of under 2 MB. The engines and their databases are the rest of the download.

The engines themselves are not in this repo. [docs/BUILDING.md](docs/BUILDING.md) says where to get them.

## Build it yourself

Cross-compiled from Linux to Windows:

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
```

The full steps, including the `engines` folder the app needs beside it, are in [docs/BUILDING.md](docs/BUILDING.md).

## Tested, and not tested

Measured on a Windows Server 2022 test machine, against the real exe and the real engines:

- 11 Rust unit tests.
- 102 backend checks: detection, Unicode names, disguised files, quarantine and put back byte for
  byte, delete, stop, oversize files, updates that fail, imports good and bad.
- 64 page checks in Chrome against the real backend. These were run again for this release.
- The real window, with real drag and drop from Explorer, driven by hand over Remote Desktop.
- A scan of the whole of `System32`: 14,578 files, 3.8 GB, no engine process left behind.

On a Windows 11 PC with current Defender definitions: a real online rule update, and two large real
scans (16,362 files and 42,435 files).

What has **not** been tested, said plainly:

- **Real malware.** Detection was proven with a harmless marker file and a test-only signature, not
  with a live virus or the EICAR test file.
- **Microsoft Defender naming a file.** It ran and answered "clean" in every test.
- **ClamAV downloading a newer database.** It was already current when the update was tried.
- **Windows 10.** It was built for it and has not been run on it.

## Known limits in 1.0.1

Found in real use, and not fixed yet:

- **False alarms on signed programs.** ClamAV's packer and heuristic names (`PUA.Win.Packer...`,
  `Win.Packed...`) are shown as Threat or Suspicious even when the file carries a valid signature from
  its publisher. In two large scans of installed programs, every hit was of this kind. Open the file
  and read the signature line before you quarantine anything, and never use "Quarantine all threats"
  on a folder of installed programs.
- **A folder of many thousands of tiny files** can leave a few files Not checked with the message
  "Only one usage of each socket address". Scan that folder again on its own.
- **Files in use by another program** show "ClamAV: Unknown error". It means the file was locked.

## Version history

See [CHANGELOG.md](CHANGELOG.md).

## Credits and licences

Made by LinderFusion Tech. Fusion Scanner's own code is under the [MIT licence](LICENSE).

It stands on other people's work, which ships in the download under its own licences:

| Part | From | Licence |
|---|---|---|
| ClamAV 1.5.5 | Cisco Talos | [GPL 2.0](licenses/ClamAV-GPL-2.0.txt). Unmodified. Source: [clamav-1.5.5](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-1.5.5) |
| YARA 4.6.0 | VirusTotal | [BSD 3-clause](licenses/YARA-BSD-3-Clause.txt) |
| YARA Forge core rules | [YARA Forge](https://github.com/YARAHQ/yara-forge) and the rule authors it gathers | Each rule keeps its author, source and licence in its own metadata |
| Inter font | Rasmus Andersson | [SIL Open Font Licence](licenses/Inter-font-OFL.txt) |

ClamAV and YARA run as separate programs beside Fusion Scanner. Fusion Scanner is not made by,
endorsed by or affiliated with Cisco, Microsoft or VirusTotal.
