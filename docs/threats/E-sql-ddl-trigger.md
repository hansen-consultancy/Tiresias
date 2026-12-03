---
id: E-sql-ddl-trigger
title: A database's DDL trigger runs with the rights of whoever runs Tiresias DDL there
stride: Elevation of privilege
likelihood: 2
impact: 4
status: mitigated
control: ASVS V8 Authorization
---

**Threat.** A database-level DDL trigger fires on `CREATE USER`, `DROP USER` or `ALTER ROLE` and
runs as the caller. In a per-database install the cleanup job ran as `sa`, so a trigger planted by
the database's owner ran as `sa`: a tenant became sysadmin. Enrolling or adopting a database as a
sysadmin hands it the same chance.

**Today.** In server mode the cleanup jobs run as `tiresias_cleanup`, which may only execute
`tir.DropExpired` and `tir.TidyUsers`; their rights come from the signature, which a trigger does not
inherit. `tir.DropExpired` runs no DDL in any target; `tir.TidyUsers` skips a database with an
enabled DDL trigger. `tir.EnrollDatabase` and `tir.AdoptDatabase` refuse a database with enabled DDL
triggers (50016) unless the sysadmin reviews them and passes `@TrustTriggers = 1` by `sqlcmd`; the
app never offers that click. [Server mode](../databases.md#server-mode-one-broker-database)

**Residual.** A per-database install not yet adopted still runs its old cleanup as `sa`. A sysadmin
who trusts a hostile trigger runs it as themselves.