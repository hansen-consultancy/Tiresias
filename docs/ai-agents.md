# AI coding agents

**Status:** built: `tir ai`, `tir ai --snippet` and `tir ai --install`.

An agent such as Claude Code, Codex or Copilot runs as you, so it can read every plain-text
secret you can. Tiresias gives it a better way: placeholders through `tir exec`, sealed variables
through `tir run`, and protected user secrets with no command at all, each after your consent. An
agent only uses that if it knows Tiresias is there.

## Tell every session once

```powershell
tir ai --install                        # Claude Code: ~/.claude/CLAUDE.md
tir ai --install ~/.codex/AGENTS.md     # Codex, or any other file
```

writes a few lines into the file your agent reads (user-wide, as here, or a repository's
`AGENTS.md`), creating it if needed. They say Tiresias is installed, to run `tir ai` before a task
needs a credential, and never to read, print or ask for a secret value. The lines sit between
`<!-- tiresias:begin -->` and `<!-- tiresias:end -->`: installing again replaces them in place,
and leaves the rest of the file alone. `tir ai --snippet` prints the same lines, markers included,
to paste by hand.

## What the agent reads

`tir ai` prints the instructions themselves, from the installed `tir`, so they follow its version
and the snippet never needs changing:

- **Rules:** no secret values in output, files or chat; don't search `.env`, `secrets.json`,
  `NuGet.Config` and the like; say what it is about to request and why, and take a no as final;
  leave setup (`tir service add`, `tir env set`, `tir unlock`...) to you, and never start
  `tir agent`.
- **Looking first:** `tir status`, `tir service list`, `tir doctor` and `tir advise` need no
  prompt; `tir env list` and `tir secrets list` cost one Windows Hello prompt. None prints a value.
- **Using credentials:** `tir exec` and the variables it sets (`<SLUG>_TOKEN`, `<SLUG>_BASE_URL`,
  `<SLUG>_SQL_URL`, `GH_TOKEN`), `tir run --only`, and what needs no command (user secrets, NuGet).
- **When something is missing:** stop and tell you, with the command that would set it up.

## GitHub: ask for the repository and permissions the task needs

A GitHub App service hands `gh` and `git` a real installation token, since they call GitHub
themselves. By default it reaches every repository the app is installed on, with every permission
the app has. Narrow it per run:

```powershell
tir exec github --purpose "review PR 12" --repo example/app --permission contents=read --permission pull_requests=write -- gh pr review 12 --comment -b "..."
```

- `--repo owner/name`, repeated or comma-separated, all of the installation's one owner.
  `--permission name=read|write|admin` with GitHub's permission names (`contents`, `issues`,
  `pull_requests`, `actions`...). Either alone works: repositories with every permission, or every
  repository with fewer permissions. A token always has `metadata` read.
- The consent prompt lists the scope, or says the token reaches everything the app can.
- The scope is part of the signed approval, so the broker asks GitHub for exactly that, and
  revokes and refuses a token that comes back wider (more repositories, a repository of the same
  name in another account, a permission not asked for or at a higher level).
- The token is revoked when the command exits, not left to expire within the hour.

`tir ai` tells agents to pass `--repo` and `--permission`. What is left (the child holds a token
within that scope) is [E-github-token-reach](threats/E-github-token-reach.md).

Every command and flag the instructions name is checked against `tir`'s own usage by a test, and
every command in the usage against what `tir` dispatches, so a renamed command fails the build
rather than sending an agent to one that doesn't exist.
