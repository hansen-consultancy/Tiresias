---
id: E-sql-enrolment-scope
title: The broker database decides which databases leases may reach
stride: Elevation of privilege
likelihood: 1
impact: 4
status: accepted
control: ASVS V8 Authorization
---

**Threat.** In server mode one provisioner secret can lease into every enrolled database, and the
service's upstream path chooses which. A `like` pattern broader than meant, or a sensitive database
enrolled by mistake, opens it to every vault holding the secret. Whoever controls the broker
database controls the allowlist and the signing key. Anyone who can edit a vault service can point
it at another enrolled database.

**Today.** Only a sysadmin changes the allowlist or enrols; a `like` pattern may not start with `%`,
`_` or `[`, compares case-sensitively, and system databases and the broker database are never
allowed. A database must be both allowed and enrolled, recorded by `database_id` and `create_date`,
so a rename or restore breaks it until enrolled again. The setup checks the broker database's trust
(owner a sysadmin, not `TRUSTWORTHY`, no DDL triggers, no one else able to change it) before every
run and refuses otherwise. A vault service change needs the vault's approval like any other.
Refusals name only the requested database. [Server mode](../databases.md#server-mode-one-broker-database)

**Residual.** Accepted: the allowlist is the administrator's statement of which databases Tiresias
may serve, and a vault that may reach one enrolled database may be pointed at another by whoever
approves its policy. Databases that must never share a provisioner belong on separate instances.