# Roadmap

Tiresias has to be easy to install, easy to understand and well documented, or nobody will trust
it with their credentials. This page lists what is built and what comes next; each item links its
design and issue. A PR that finishes, starts or adds an item edits this page in the same PR.

## Product

- [x] Desktop tray app hosting the agent, consent dialogs and the secrets editor
      ([design](desktop-app.md), [try it](testing-on-windows.md))
- [x] User-secrets agent side: pipe server, keys-only consent, sealing on first load, `tir secrets`
- [x] Local activity log and the app's activity window
- [ ] `tir activity`
- [x] Solo mode, with the broker hosted in the app ([design](desktop-app.md#solo-mode))
- [x] Solo mode: local broker as a Windows service
- [x] Policy integrity: the broker refuses a service policy the user didn't approve
      ([design](policy-integrity.md), #24). The rollback high-water mark holds within a lease, and
      across locks and restarts when the solo broker runs as the Windows service
- [x] Step-up at the broker: minting, elevation and tokens need an approval only the vault can
      produce ([design](step-up.md), #23)
- [x] Trust-chain links that add a key need a Windows Hello signature ([design](trust-links.md), #41)
- [x] Seal user environment variables and hand them back per shell session ([design](environment-variables.md))
- [x] Sealed configuration variables for .NET apps an IDE starts
      ([design](environment-variables.md#net-configuration))
- [x] Databases for applications: SQL Server logins per lease, RavenDB through the broker ([design](databases.md));
      SQL Server server mode (one broker database leasing into enrolled databases, adoption of
      per-database installs) built, in review
- [ ] RavenDB subscriptions through the broker (the TCP relay, [phase 3](databases.md#phases))
- [x] Guided setup: the strongest option first, findings with one-click fixes, and a "What do you
      need?" flow ([design](guided-setup.md), #32)
- [x] Attack surface: installed software, extensions and global tools, ranked by what uses
      credentials ([design](attack-surface.md), #34)
- [ ] Decoys: canary credentials that point home, and tripwires on decoy files
      ([design](decoys.md), #39). Canary credentials, the read tripwire, the Home card and
      decoys held by the admin tier built
- [x] Optional admin tier: a privileged service for what the user account can't protect
      ([design](admin-tier.md), #91): the service, its pipe and setup, holding the decoys from
      boot, decoy read auditing, freezing a program that used a decoy and blocking its network,
      lastrun from BAM and Prefetch
- [x] Out-of-band alerts: ntfy, LcdHub and a webhook, public by default ([design](alerts.md), #101),
      every event wired, failing sinks reported, signed webhooks, a heartbeat and an LcdHub alert frame
- [x] Secrets reachable in containers, WSL and VMs from the user's account
      ([design](containers-and-vms.md), #113): what your account can open, devcontainer files and
      forwarding, Docker engine, WSL and Hyper-V contents, and [devcontainers that ask](devcontainers.md)
      with git credentials and a published feature
- [x] `tir ai`: instructions for AI coding agents ([guide](ai-agents.md))
- [ ] GitHub without handing `gh` a token ([threat](threats/E-github-token-reach.md)): installation
      tokens narrowed per run to repositories and permissions, checked by the broker and revoked on
      exit, built, in review ([guide](ai-agents.md#github-ask-for-the-repository-and-permissions-the-task-needs)).
      Next: `gh` through the forwarder with a placeholder (`GH_HOST`), then a GraphQL-aware rule per
      grant, with elevation for mutations such as a merge
- [x] Package managers' supply-chain safeguards: install scripts, minimum release age, signatures
      and checksums, judged per version ([design](supply-chain.md))
- [x] Developer tools appear only on a developer's PC: detected signals and one override, no mode
      ([design](developer-tools.md), #141)
- [x] Velopack installer and auto-update from GitHub Releases (`app-release.yml`)
- [x] Signed with Azure Artifact Signing ([releasing.md](releasing.md))
- [ ] winget

## Identity

- [x] Logo: a closed eye whose lashes are key teeth (`assets/logo.svg`)
- [x] Small icon drawn for 16/32 px (`assets/icon-16.svg`)
- [x] Exports in `assets/export/` (regenerate with `python assets/export-icons.py`): NuGet icon, app and
      tray `.ico` files, social preview
- [ ] Upload `social-preview.png` in the repository settings
- [ ] Tray icon states: locked, unlocked, a consent waiting, an error

## Documentation

A documentation site on GitHub Pages, built with **MkDocs Material**: plain Markdown in `docs/`,
built-in search, versioning through `mike`, and no JavaScript toolchain to maintain. API reference
is not the priority; guides are.

| Section | Pages |
|---|---|
| **Getting started** | What Tiresias is (2 minutes) · Install · First unlock · Solo or with a broker |
| **Guides** | [Need no secret at all](avoid-secrets.md) · Protect `secrets.json` in an existing app · Seal environment variables · Give an AI agent API access without the key · `tir exec` with the GitHub CLI · SQL Server with per-lease logins · RavenDB through the broker · Set up a broker on a VPS · Enrol a second device · Lose a device, revoke it · Recover with the paper key · Teams and tenants · Known locations and alerts · Timestamped audit evidence |
| **Concepts** | Placeholders · Leases · Grants, ceilings and elevation · Consent · Trust chain · Control plane · Audit log and anchoring |
| **Reference** | CLI · Configuration (Keyring, broker, forwarder) · Broker endpoints · Control-plane protocol · File formats (vault, sealed `secrets.json`, trust links, audit records) |
| **Security** | Whitepaper (design, [threat model](threats/README.md), cryptography) · Honest limits · Reporting a vulnerability |

Every guide states its goal, its prerequisites, the exact steps (GUI and CLI), and how to check
that it worked. Every page of a guide is tested against a real install before the release that
ships it.

## Launch

- [x] Review the import for names that must not be public
- [x] Add the `DENYLIST` secret; set up nuget.org trusted publishing; enable private
      vulnerability reporting
- [x] Make the repository public, tag `v0.1.0-preview.1`
