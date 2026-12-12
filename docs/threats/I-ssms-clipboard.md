---
id: I-ssms-clipboard
title: Open in SSMS puts the workday SQL login's password on the clipboard
stride: Information disclosure
likelihood: 2
impact: 2
status: mitigated
control: ASVS V14 Data Protection
---

**Threat.** SSMS takes no password on its command line, so `tir sql ssms` and the app's **Open in
SSMS** hand the lease's temporary SQL login password over through the clipboard. While it is there,
any program running as the user can read it, and so can a remote desktop session that redirects the
clipboard. That password is the login apps using the same grant get for the rest of the workday
lease (up to 10 h). If the user ticks SSMS's **Remember password**, SSMS writes it to disk. The
server, database and login name (never the password) show in SSMS's command line, which other
processes of the user can read.

**Today.** The password is copied only after SSMS has started, as `CF_UNICODETEXT` with
`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` and
`CanUploadToCloudClipboard = 0`, so clipboard history, cloud sync and well-behaved clipboard
monitors skip it. It is cleared after 45 s if the clipboard still holds it (the sequence number is
unchanged). It is also cleared at once, on the calling thread:
- on Ctrl+C in `tir`, or when its console closes or Windows logs off or shuts down;
- when the app locks, the session locks, logs off or disconnects (remote sessions included), the PC
  suspends, the lease ends, or the app quits.

The exclusion formats are written before the text, and a failed write empties the clipboard. A
cancel before launch starts nothing and copies nothing. `tir` does not see a Windows lock: there the
password stays until the hold ends. Locking or the lease's end drops the login and kills its
sessions. The default grant is
`read`. The docs say not to tick Remember password. Code: `src/Tiresias.Agent/SsmsClipboard.cs`,
`src/Tiresias.Agent/Ssms.cs`. [Open in SSMS](../databases.md#open-in-ssms)

**Closes it.** Accepted as reduced: SSMS offers no other way to receive a password. A per-session
login that SSMS's closing drops, or SSMS support for Entra or token sign-in through Tiresias, would
shrink the window further.
