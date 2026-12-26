---
id: I-automode-locked
title: Background mode keeps unlocked keys and the broker lease open while the workstation screen is locked
stride: Information disclosure
likelihood: 2
impact: 3
status: accepted
control: ASVS V7 Session Management
---

**Threat.** When the user enables **Keep working while this PC is locked** (`BackgroundOnLock` in
sealed `automode.json`, or `tir unlock --background`), pressing `Win+L` no longer zeroes `AgentKeys`
or revokes the 24-hour continuous broker lease ([design](../autonomous-mode.md)). While the user is
away from the locked workstation, malware already running under the user's Windows account keeps the
same reach over the unlocked session that it has while the user sits at the desk, rather than losing
it at `Win+L` or `20:00`.

**Today.** Off by default: Tiresias still locks and revokes the lease on `Win+L` unless the user
unlocks into background mode or enables it behind a Windows Hello sealed save. Windows sign-out
(`SessionLogoff`), manual **Lock**, and **"This wasn't me"** always zero the keys, clear session
grants and revoke the lease immediately. While `SessionLocked` is true, interactive dialogs are
never left waiting behind the lock screen, unapproved requests fail fast and raise the
`consent.while-locked` out-of-band alert ([alerts.md](../alerts.md)) so the user's phone or webhook
hears about unexpected requests while away, and running the solo broker as the Windows service
([broker-service.md](../broker-service.md)) keeps leased DEKs out of the user account's process
memory.

**Closes it.** Accepted trade-off of unattended operation: running autonomous agents while the
workstation is locked requires the credential broker lease to remain open during that lock.
