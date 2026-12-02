---
id: E-sql-lease-records
title: An application SQL login can change the records used by privileged cleanup
stride: Elevation of privilege
likelihood: 1
impact: 4
status: resolved
control: ASVS V8 Authorization
---

**Threat.** Database-wide application write permissions cover the broker's lease table. Changing
those records can affect the lifetime of an issued login and the accounts privileged cleanup
selects.

**Today.** In server mode the lease table is no longer in the target at all: it is in the broker
database, which lease logins cannot reach (their only database is their target). Cleanup proves a
login is a lease's by the broker's row and the server login's name and SID together, never by
anything in the target. Per-database installs grant application data access by schema and deny the
broker's schema, and cleanup checks each lease against the login, its mapped user and its Tiresias
role. [SQL Server setup](../databases.md#server-mode-one-broker-database)