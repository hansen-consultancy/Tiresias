---
id: E-sql-nested-call
title: A target's trigger borrows the provisioner's call to lease into another database
stride: Elevation of privilege
likelihood: 1
impact: 4
status: resolved
control: ASVS V8 Authorization
---

**Threat.** `tir.BeginLease` creates a user in the target, which fires the target's DDL triggers
inside the provisioner's call. A trigger written by the target's owner could call the broker's
signed procedures again with the provisioner's token and lease a login into another tenant's
database, or end other leases.

**Today.** Every signed procedure granted to the provisioner or `tiresias_cleanup` starts with
`IF @@NESTLEVEL <> 1 THROW 50013`. The broker calls them as RPCs and the jobs as direct steps, at
level 1; a trigger runs deeper and is refused. The SQL test leg pins it (a nested call gets 50013).
[Server mode](../databases.md#server-mode-one-broker-database)

**Residual.** None known; a procedure added later without the guard would reopen it, which the
script's review and the test leg are for.