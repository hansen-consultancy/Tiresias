# Autonomous mode & opt-in AI

**Status:** built (`Tiresias.Core/AutoMode`, `tir auto`, `tir unlock --background`, About -> **Autonomous mode & opt-in AI**, **Installed -> Analyze with AI...**, **Activity / Home -> Detect anomalies (AI)**).

By default Tiresias optimises for an attended desk and sends nothing to any external AI service:
pressing `Win+L` revokes the broker lease and forgets every session consent, the workday lease cuts
off at `20:00`, and uncached commands ask for interactive approval.

Autonomous mode separates **no-AI background operation** from **strictly opt-in OpenAI-compatible AI**
so nobody needs a local LLM (or any AI at all) to run unattended workloads, while users who do
connect an OpenAI-compatible endpoint get intelligent consent adjudication, installed-software
review, and activity/findings anomaly detection.

## 1. Works with zero AI: background leases & session-tree memory

Without configuring any model endpoint:

- **Background continuous leases (`Win+L` & overnight).** Turning on **Keep working while this PC is
  locked (`Win+L`)** (or running `tir unlock --background`) keeps Tiresias unlocked across screen
  locks and replaces the `20:00` cliff with a **24-hour continuous lease** renewed automatically
  before expiry while unlocked. Signing out of Windows, rebooting, clicking **Lock**, or clicking
  **"This wasn't me"** revokes the lease and zeroes the keys immediately.
- **App-signed broker approvals (0 extra Windows Hello prompts).** When the tray app is unlocked,
  `tir exec` and `tir grant` hand their approval request over the control pipe and the app signs the
  `SignedApproval` with its held Hello key — zero extra Windows Hello prompts, including while the
  PC is locked.
- **Process-tree session memory (`SessionGrants`).** Setting **Consent approval mode** to
  **Session memory (no AI)** anchors approvals to the verified long-lived AI agent, IDE, or terminal
  tab root process (`SessionPrincipal`: above ephemeral `pwsh.exe` tool calls, below
  `explorer.exe` / `WindowsTerminal.exe`) and workspace directory. Child processes inherit approvals
  in 0 ms without crossing separate tabs or repositories.

## 2. Strictly opt-in OpenAI-compatible AI (cloud, private cluster, or local)

All AI features are **off by default**. When you opt in under **About -> Autonomous mode & opt-in
AI** (or `tir auto set`), you can connect **any OpenAI-compatible `/v1/chat/completions` endpoint**:

- Cloud providers (OpenAI, OpenRouter, Azure OpenAI, Together, Groq, etc.)
- A self-hosted private cluster (such as GLM 5.3 on vLLM / SGLang / LiteLLM)
- A local loopback server (Ollama, LM Studio, llama.cpp on `http://127.0.0.1:...`)

You can configure **one primary endpoint** alone, or add an **optional secondary/fast endpoint** for
low-latency routine pre-screening or offline fallback.

An endpoint's timeout (20 seconds for the primary, 10 for the fast one, by default) limits a whole
approval verdict. The on-demand analyses stream their reply instead: they stop after 120 seconds of
silence (or the endpoint's timeout, if longer) or 10 minutes in total, so a slow model behind a proxy that cuts off silent
requests, such as a Cloudflare tunnel, can still finish.

### Privacy & hard security guardrails

- **Never a secret value:** Secret values, placeholder tokens and key material have no field in any
  AI request type and never leave the vault.
- **Default path redaction (`RedactUserPaths = true`):** Replaces your Windows profile folder and
  account name with `%USERPROFILE%` before sending metadata, so cloud providers never learn your
  username.
- **Independent per-capability opt-in (sealed in `automode.json` behind Windows Hello):**
  1. **AI Guardian (`--mode guardian`):** Adjudicates uncached credential requests and command lines
     (`allow_session` | `allow_once` | `ask_human` | `deny`). Cannot approve `tir elevate`, vault
     policy edits, trust links, recovery enrollment, or blocked/frozen binaries; deterministically
     pre-screens prompt injection, `curl | sh` / `irm | iex`, and raw-value env-dump + network send
     before any model call; pins exact `argv` when caching approved commands.
  2. **Installed-software & attack-surface review (`--surface-ai on`):** Runs **only on demand**
     (**Installed -> Analyze with AI...** or `tir auto analyze surface`), reviewing unsigned
     binaries, browser/IDE extensions in hosts that reached credentials, global
     `npm`/`dotnet`/`pipx`/`cargo` tools, and log-on startup entries.
  3. **Activity & findings anomaly detection (`--anomaly-ai on`):** Runs **only on demand**
     (**Activity / Home -> Detect anomalies (AI)** or `tir auto analyze activity`), combining pure
     statistical anomaly signals across up to 2,000 audit records (repeated denials, locked-screen
     probes, off-hours spikes, first-seen callers, 5-minute multi-service sweeps, decoy/incident
     records) with open `tir doctor` findings.

## CLI quick reference (`tir auto`)

```powershell
# No-AI unattended setup: stay unlocked across Win+L + process-tree session memory
tir auto set --background on --mode session

# Opt in to any OpenAI-compatible endpoint (base URL or full /chat/completions URL both work)
tir auto set --background on --mode guardian --surface-ai on --anomaly-ai on --redact-paths on `
  --primary-url https://api.example.com/v1 --primary-model glm-5.3 --primary-key

# Optional: add a second fast/local endpoint for pre-screening or fallback
tir auto set --routing fast-first `
  --fast-url http://127.0.0.1:11434 --fast-model qwen3:8b

# Verify endpoints and run on-demand security reviews
tir auto test
tir auto analyze surface
tir auto analyze activity
tir auto analyze all

# Pause or resume immediately (no Windows Hello prompt needed to pause)
tir auto pause
tir auto resume
```
