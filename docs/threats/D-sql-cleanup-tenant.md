---
id: D-sql-cleanup-tenant
title: One tenant's database stalls or aborts the cleanup for every other
stride: Denial of service
likelihood: 2
impact: 2
status: mitigated
control: SQL Server Agent jobs per concern, lock timeouts
---

**Threat.** With one broker database for the server, a cleanup pass touches every enrolled database.
A trigger that rolls back, a `WAITFOR`, or a lock held in one tenant's database could fail or stall
the pass, and expired logins elsewhere would live on.

**Today.** The cleanup job (`tir.DropExpired`) drops server logins only and runs no DDL in any
target. Dropping users is a separate hourly job (`tir.TidyUsers`): each database in its own
`TRY`/`CATCH`, outside any transaction, under `LOCK_TIMEOUT 5000`, skipping one with an enabled DDL
trigger. A database it can't finish is marked tidy-blocked, which `tir doctor` reports, and enrolling
it again clears the mark. [Server mode](../databases.md#server-mode-one-broker-database)

**Residual.** Inert users of ended leases (no login behind them) accumulate in a hostile tenant's own
database until its triggers are fixed.