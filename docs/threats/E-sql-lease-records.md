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

**Today.** The provisioning script grants application data access by schema and denies access to
the broker's schema. Cleanup checks each lease against the SQL Server login, its mapped user and
its Tiresias role. Existing installations receive these changes when their administrator reapplies
the setup script. [SQL Server setup](../databases.md)
