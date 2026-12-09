---
id: E-github-token-reach
title: A program run through tir exec holds a live GitHub installation token and uses it beyond its task
stride: Elevation of privilege
likelihood: 3
impact: 3
status: mitigated
control: ASVS V8 Authorization
---

**Threat.** `tir exec <github-app> -- gh …` hands the child a real installation token in `GH_TOKEN`,
not a placeholder, because `gh` and `git` call GitHub themselves. An AI agent that reads untrusted
text (an issue body, a PR comment, a log) can be steered into using that token for something else
the installation allows: merging a pull request, closing issues, pushing to another repository, or
copying the token out, where it keeps working until it expires.

**Today.** The token is minted per run after consent, comes from a GitHub App rather than the
user's account, and lasts at most an hour. `tir exec --repo owner/name --permission name=level`
narrows it to those repositories and permissions; the consent prompt shows the scope, or says the
token reaches everything the app can. The scope travels in the signed approval
(`tiresias/v2/approval`), so nothing between the prompt and the broker can widen it, and the broker
checks GitHub's answer: a token for more repositories or permissions than approved, including a
repository of the same name in another account, is revoked and refused. `tir exec` revokes the
token when the command exits. `tir ai` tells agents to ask for no more than the task needs.
[Design](../ai-agents.md#github-ask-for-the-repository-and-permissions-the-task-needs)

**Closes it.** Within its scope the child can still do anything the permissions allow, and a scope
is only as narrow as the command asked for. Routing `gh` through the broker with a placeholder,
with a GraphQL-aware rule per grant and elevation for mutations such as a merge, would keep the token
out of the child entirely ([roadmap](../roadmap.md)).
