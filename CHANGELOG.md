# Changelog

Both releases were built on 18 December 2026. The story behind them is in
[docs/HOW-IT-WAS-BUILT.md](docs/HOW-IT-WAS-BUILT.md).

## 1.0.1

- **The YARA rules now ship compiled.** On a PC with current definitions, Microsoft Defender took the
  readable rule file for malware and deleted it, which left YARA with no rules and made the update fail
  with "0 rules". The app now ships and stores only the compiled file, which Defender leaves alone.
- **Rule updates never touch the disk as text.** The download goes to memory, is unpacked in memory and
  is piped straight into the rule compiler. `tar.exe` is no longer needed.
- Importing a rule file works the same way, with a clear message if an antivirus blocked the file.
- If the rules are missing, the app says an antivirus may have removed them.

## 1.0.0

- First release: drop files or folders, or choose them, and four engines check each one.
- ClamAV, Microsoft Defender, YARA rules and Fusion checks, each with its own answer per file.
- Quarantine with put back, delete for good, history of the last 100 scans.
- Online updates, and database import for a PC with no internet.
- 18 themes and a colours panel.

Fixed before release, after the real window was first driven by hand:

- The window was taller than a 1366 by 768 screen. It now sizes itself to the monitor.
- Quarantining a file the account may not delete said to close the program using it. It now says the
  account is not allowed and to use Run as administrator.
- The title bar stayed dark after a light theme was picked, until restart. It now follows at once.
