---
id: I-ai-telemetry
title: Opt-in OpenAI-compatible AI sends workstation metadata to a third-party or self-hosted model provider
stride: Information disclosure
likelihood: 2
impact: 2
status: mitigated
control: ASVS V14 Data Protection
---

**Threat.** When the user opts in to an OpenAI-compatible `/v1/chat/completions` endpoint
([design](../autonomous-mode.md)) — whether for the Consent Guardian, installed-software review, or
activity/findings anomaly detection — whoever operates that endpoint sees the metadata sent in the
prompt: program and package names, extensions, command arguments, service or variable names, and
activity timestamps. On a public cloud provider (rather than a private cluster or local loopback
server), unredacted paths would also reveal the user's Windows account name.

**Today.** Every AI feature (`Guardian`, `AllowSurfaceAnalysis`, `AllowAnomalyAnalysis`) is strictly
off by default: zero bytes leave the machine unless the user unlocks Tiresias with Windows Hello and
explicitly opts in to that specific capability in sealed `automode.json` (`tiresias:automode`).
Background continuous leases and process-tree session memory require no AI at all. Secret values,
placeholder tokens and key material have no field in `AutoModeRequest`, `SurfaceAnalysisInput` or
`AnomalyAnalysisInput` and can never enter a prompt. `RedactUserPaths` is on by default, scrubbing
the user's profile path (`%USERPROFILE%`) and Windows account name before serialization. Every
remote endpoint must use HTTPS (plain HTTP is restricted to loopback), follows no redirects so API
keys never leak to another host, and endpoint URLs and API keys are excluded from `ToString()`, logs
and screen capture.

**Closes it.** Mitigated. The residual is accepted when the user opts in to a remote provider: that
provider learns the redacted metadata of the capabilities the user enabled. Users who want zero
external metadata disclosure keep AI off, or point the endpoint at their own private cluster or
loopback server.
