---
id: I-placeholder-get
title: A program allowed tir env get for the session hands the placeholder on, or another program shares its executable
stride: Information disclosure
likelihood: 2
impact: 2
status: mitigated
control: ASVS V8 Authorization
---

**Threat.** `tir env get` hands a placeholder to a program that keeps it, for up to 10 hours. The
program can pass it to anything else that reaches the forwarder or the solo broker, which then calls
the service with the real key under the service's grants. An allow for the session is keyed by the
program's executable, so another process from the same executable, or anything run through a shell
whose executable was allowed, gets a placeholder without a prompt.

**Today.** Only variables handed out as a placeholder qualify: the real key never leaves the broker,
and a variable handed out as its value is refused rather than printed. The app identifies the
program as the parent of a trusted `tir.exe`, never from anything `tir` says, and the dialog names
it. The session allow covers one program, one variable and the delivery shown, is checked against
the program's block history, and ends when Tiresias locks, which also revokes every placeholder it
handed out. Each request is in the activity log, and the broker records each use of the
placeholder with the process it observed. [Design](../environment-variables.md#for-a-program-that-is-already-running)

**Closes it.** Accepted in part: a program the user allows can share what it gets, as with `tir run`.
Binding the placeholder to the observed process at the broker would close the hand-on.
