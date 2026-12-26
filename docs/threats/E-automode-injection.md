---
id: E-automode-injection
title: Prompt injection in a command line or purpose steers the auto-mode LLM judge into approving an unsafe request
stride: Elevation of privilege
likelihood: 2
impact: 3
status: mitigated
control: ASVS V8 Authorization
---

**Threat.** In Guardian autonomous mode ([design](../autonomous-mode.md)), an AI coding agent or
build tool asks Tiresias for a broker placeholder or sealed environment variables, supplying a
`--purpose`, a working directory and a command line. A repository or web page holding a prompt
injection could craft those strings to tell the Guardian model to return `allow_session`, or a
program running as the user could edit `automode.json` to point Guardian at an endpoint it controls
that always answers `allow_session`.

**Today.** `automode.json` is sealed under Windows Hello and the paper recovery key
(`tiresias:automode`); an unsealed file or plain JSON keys added beside the seal are refused, and
`app.json` can only narrow (`Paused`), never widen. Hard ceilings keep `tir elevate`, vault service
policy changes, trust-chain links, recovery enrollment and blocked or frozen programs outside
auto-mode altogether. Before any model is called, `AutoModePlanner.PreScreen` deterministically
refuses prompt-injection framing markers, remote download-and-execute pipelines (`curl | sh`,
`irm | iex`), and raw-value environment dump + network transmission commands, and routes inline
interpreter scripts away from small local fallback models. Untrusted metadata is serialized inside
`<untrusted_request_json>` with zero secret values or tokens; responses are parsed under a strict
JSON schema that fails closed to `ask_human` (or `deny` while the session is locked), and Guardian
session caches pin the exact `argv` so an approved safe command cannot cover a subsequent changed
command line. Every auto-mode decision is recorded in `activity.jsonl` with the model tier and
reason, and **"This wasn't me"** pauses auto-mode, locks the agent and blocks the program at once.

**Closes it.** Mitigated. The residual is accepted when the user opts into Guardian mode: an LLM
judge can still misclassify a subtle novel exfiltration script inside an allowed developer tool when
raw secret values (`AllowRawValues`) are enabled. Users who want zero raw-value exposure switch
variables to broker placeholders (`tir env placeholder add`) or turn `AllowRawValues` off so
Guardian only auto-approves placeholders and scoped tokens.
