# Databases

Status: **phases 1 and 2 built, the app half of phase 4 built; the TCP relay (phase 3), `tir`
support and schema discovery not yet** (see *Phases*). This page designs how an ordinary
application (EF Core, ADO.NET, the RavenDB client) uses a database without the long-lived
credential ever being in the app, its configuration or its folder.

## Where this started

Before phase 1, the broker spoke to both databases for agents and scripts only:

- **SQL Server, statements over HTTP.** A vault service with upstream `mssql://host/database` and
  `read`/`write` grants. `POST /sql/{instance}/{grant}` runs one statement and returns rows as
  JSON. The broker connects as a **temporary login** `tir_<lease>_<grant>`, created on first use by
  `tir.BeginLease` (signed procedures, `src/Tiresias.Broker/sql/01-tiresias-setup.sql`) and
  dropped at lease end. A `read` grant only runs what `SqlReadClassifier` proves is one SELECT.
  The provisioner connection string is the vault secret. `tir exec` hands out `{SLUG}_SQL_URL`.
- **RavenDB, HTTP proxied.** `* /raven/{instance}/**`: the broker presents the instance's client
  certificate (a PFX in the vault, loaded ephemeral, disposed at lease end) and rewrites topology
  responses so the client never learns a node URL (`RavenTopology`). WebSocket requests (Changes
  API) got `501` before phase 2 (see *Changes API* below), and the TCP protocol (subscriptions) is
  not reachable at all.

Neither served an application that uses the normal drivers.

## Decisions

- **Apps first, agents second.** Phase 1 is the app path. Agent-side work (desktop UI for SQL and
  Raven services, schema discovery on `/sql`) follows.
- **SQL Server: hand out a short-lived login, not a wire proxy.** The app gets a connection string
  whose login is a `tir.BeginLease` temporary login, dropped at lease end. It works with every
  driver and every feature (MARS, bulk copy, connection pooling) because SQL
  Server sees an ordinary login. A TDS proxy that swaps credentials would keep even the temporary
  password out of the app, but means terminating TLS and rewriting LOGIN7 packets for every driver
  version; the risk is in the proxy, not the credential. Entra access tokens only fit Azure SQL.
- **RavenDB: extend the proxy, keep the certificate in the broker.** The app talks plain HTTP to
  the local forwarder; the broker holds the certificate. Minting per-lease client certificates
  would need a cluster admin certificate in the broker, a far bigger key to lose.

## SQL Server for applications

The trade-off, stated once: **the app holds a credential**, but one that

- exists only in the app's memory and the lease's broker process, never on disk;
- is scoped to one database and one fixed role (`tir_read` or `tir_write`: no DDL);
- dies with the lease (workday cap, at most 10 hours, enforced by the procedure), on lock, or on
  revocation, and its sessions are killed then (`tir.DropLogins`).

A stolen `secrets.json` or a leaked environment gives nothing; a memory dump of a running app gives
a login that expires that day.

Setup grants `tir_read` and `tir_write` data access on `dbo` and on existing application schemas
that contain user tables or views. The `tir` schema is reserved for the broker. New tables in a
granted schema inherit those permissions. For a schema added later, grant the roles the appropriate
schema permissions or run setup again after creating its first table or view.

**Upgrading an existing SQL installation.** For a database the app set up, run **Set up a SQL
Server** again for it from the same vault, as a sysadmin (the status page's **Set up again...**
fills in the server, database and service): the vault holds the signing certificate's password,
and the app applies the updated script, drops the logins it expired and recreates the cleanup job.
For a database set up by hand, do it yourself: pause the scheduled cleanup job and broker access to
the database, including lease-end calls. Apply the updated SQL setup to each target database.
Because applications could previously write the lease register, setup removes the old role
memberships, reconstructs the register from confirmed temporary SQL principals and marks those
logins expired. Run `EXEC tir.DropExpired` in the updated database, then resume the broker and
cleanup schedule and obtain fresh leases. New leases record the SQL login SID at issuance and
use that identity during cleanup.

### Setup version

The setup script stamps its version last, as the procedure `tir.SchemaVersion` (the provisioner
may run it; `EXEC tir.SchemaVersion @v OUTPUT` shows it). A database set up by 0.6.0 or earlier,
which has no such procedure, counts as version 1. The broker reads the version before each new
temporary login, and for `tir doctor` (`GET /sql-schema/{service}`, device-signed), as the
provisioner, and changes nothing: the broker never gets DDL rights, and the scripts stay
provisioning an administrator applies by hand.

| Version | Broker | `tir doctor` |
|---|---|---|
| Below *required* | refuses the login (`409`, `sql-schema-too-old`), before creating anything, and logs an error | fails, with **Set up again...** |
| Below *recommended* | issues the login and logs a warning | warns, with **Set up again...** |
| Recommended or newer | issues the login | ok, with the version |

Today the current and recommended version is 3 and the required one is 1, so a database set up by
0.6.0 keeps working. To upgrade, follow the steps above: the app's setup again, or for a database
set up by hand the header of `01-tiresias-setup.sql`. A release that raises the version says so under *Upgrade* in
`CHANGELOG.md`. CI applies the newest released script and then the current one, and checks that
leases still work. Version 3 keeps live leases across the upgrade; only the first upgrade from
version 1 expires them.

Version 3 adds the lease log, a configurable cleanup and the signature check below. A broker and a
database on different versions still work together: a newer broker passes a lease-end reason only
to a database that takes one, and an older broker's lease ends are logged as `ended`.

### The lease log

`tir.Lease` keeps a row for every temporary login after it is dropped: `LeaseId`, `GrantName`,
`LoginName` and `LoginSid`, `CreatedAt` and `ExpiresAt`, and

| Column | Meaning |
|---|---|
| `EndedAt` | when the login was dropped (UTC); `NULL` while it is live |
| `EndReason` | `ended` (the lease ran its course, hit the workday cap, lost its heartbeat, or the broker stopped), `killed` (revoked, or superseded by another device), `expired` (the cleanup job dropped it after its expiry), `missing` (the login was dropped by hand; the cleanup job closes its row) |
| `SessionsKilled` | how many open sessions were killed at the end |

A lease the broker ends while the cleanup job runs can be logged `missing` instead of `ended` or
`killed`: the job saw the login already gone before the broker closed its row. The login is dropped
either way; only the reason is less precise.

Only `sysadmin` and `db_owner` read it; `tir_read` and `tir_write` cannot. For example:
`SELECT LeaseId, GrantName, CreatedAt, EndedAt, EndReason, SessionsKilled FROM tir.Lease ORDER BY CreatedAt DESC;`

The cleanup job (`02-tiresias-cleanup-job.sql`, which the app's setup schedules where SQL Server
Agent runs) calls `tir.DropExpired` every `CleanupMinutes` minutes (15 by default) and purges rows
that ended more than `RetainDays` days ago (90 by default; `0` keeps them forever). By hand, pass
both: `sqlcmd ... -i 02-tiresias-cleanup-job.sql -v Database="AppDb" RetainDays=90 CleanupMinutes=15`;
on Express, with no Agent, schedule `EXEC tir.DropExpired @RetainDays = 90` from Task Scheduler
instead, as the script's header shows.

### Signature check

`tir.BeginLease`, `tir.EndLease`, `tir.DropLogins` and `tir.SchemaVersion` are signed with the
database's `tiresias_signing` certificate, whose copy in `master` backs the login
`tiresias_signer` and its server rights. Any `CREATE OR ALTER` drops a procedure's signature, and
with it those rights. `tir.SchemaVersion` reports whether every signature is still there
(`@Signatures OUTPUT`): `intact`; `missing` (a procedure was changed since setup); or `mismatch`
(`master`'s `tiresias_signer` is not made from this database's certificate). It runs under its own
signature, which lets it see the others; once its own is gone it sees none and says `missing`,
never `intact`. The provisioner's rights do not change.

`tir doctor` shows it as **SQL signatures for {service}**: `missing` or `mismatch` fails, with
**Set up again...**, which signs every procedure anew. A broker or database older than version 3
sends nothing, and doctor shows no line.

The check detects tampering, it does not prevent it: whoever can alter the procedures can also
rewrite `tir.SchemaVersion`. For a record of who changed what, use SQL Server Audit.

**The private key.** The certificate keeps its password-protected private key so that setting the
database up again can sign the procedures again, with the password the app keeps in the vault
(`{service}-signing`). `ALTER CERTIFICATE tiresias_signing REMOVE PRIVATE KEY` stops anyone from
signing another procedure with it, but then a re-run needs a fresh certificate (see the script's
header). It stays opt-in.

### Auditing with SQL Server Audit

The lease log lives in the database it describes; for a record that survives a sysadmin, use SQL
Server Audit. Leases create and drop a login and a user each, so a server audit specification on
`SERVER_PRINCIPAL_CHANGE_GROUP` and `DATABASE_PRINCIPAL_CHANGE_GROUP` records them. To keep the
noise out, or to keep only them, filter on the **server audit's** `WHERE` predicate, for example
`WHERE object_name NOT LIKE 'tir[_]%'` (the login or user changed; the brackets make `_` literal);
an audit specification has no filter of its own. Add `SCHEMA_OBJECT_CHANGE_GROUP` to record who altered a
`tir` procedure.

### Shape

1. The vault service is the existing one (`mssql://`), with a new grant flag **`login`**: this
   grant may be handed out as a login, not only used by the broker. Without it nothing changes;
   handing a login out bypasses the per-statement read classifier, so it is opt-in per grant.
2. New broker endpoint `POST /sql/{instance}/{grant}/login` → `{ connectionString, expiresAt }`.
   Same authorization, elevation and audit as `/sql`, audited as `Method: "LOGIN"`. The broker
   keeps the login for the lease as it does today; one lease, one login per grant.
3. The app asks for it through what it already uses:
   - **Configuration:** a `secrets.json` value `tiresias:sql/{instance}/{grant}` (for example
     `ConnectionStrings:Default`). `AddProtectedUserSecrets` resolves it through the agent, which
     asks the broker (solo or remote) after the usual consent. No code change.
   - **`tir run` / `tir exec`:** `{SLUG}_CONNECTION_STRING`, next to the existing `_SQL_URL`.
4. **Renewal.** At 80 % of the lease the provider fetches a new login and raises a configuration
   reload. The old login stays valid until its own lease ends, so the windows overlap. An app that
   reads the connection string per `DbContext` (the default `AddDbContext` lambda) picks it up;
   one that captured it at startup keeps working until the old lease ends, then fails, and the log
   says why. Pooled connections on the old login are killed at its end; SqlClient clears the pool
   and EF's retrying execution strategy reconnects.

### Open questions

- **Migrations.** `tir_write` has no DDL. Either migrations stay an admin step outside Tiresias,
  or a third role `tir_owner` (`db_ddladmin`) exists behind elevation. Leaning: admin step, said
  plainly in the guide.
- **Remote broker reachability.** The app connects to SQL Server directly; the broker only needs
  the provisioner path. Nothing new on the network, but the guide must say so.

## RavenDB for applications

### Shape

1. The app's configuration points at the forwarder:
   `http://127.0.0.1:{port}/raven/{instance}/{placeholder}` with no certificate. The `tirph_`
   placeholder rides in the **path**, because the RavenDB client sends no custom header on its
   WebSocket and TCP connections. A placeholder works only through this machine's forwarder and is
   revocable, so its showing up in a client log costs little. The broker strips it before
   forwarding, and topology rewrites keep it in every node URL.
2. **HTTP**: as today.
3. **Changes API (WebSocket)**: the forwarder accepts the upgrade and opens a WebSocket to the
   broker's same route; the broker opens one upstream with the certificate and pumps frames both
   ways. Replaces the `501`. Built in phase 2; see *Changes API: the `WEBSOCKET` method* below.
4. **Subscriptions and other TCP operations**: the client asks `GET /info/tcp` and connects where
   the answer says. The broker rewrites that answer like topology: `Url` becomes
   `tcp://127.0.0.1:{relay}` on the forwarder and `Certificate` becomes `null`, so the client
   speaks plain TCP to loopback. The forwarder tunnels each TCP connection to the broker over a
   WebSocket (`/raven/{instance}/{placeholder}/tcp`), keeping the device-signed channel; the broker
   opens TLS to the node with the client certificate and relays bytes.
5. **Policy**: HTTP keeps its method/path rules. A WebSocket or TCP tunnel is opaque after the
   handshake, so it is off by default and audited at open and close with bytes moved. The TCP
   relay is still planned as its own grant (`tcp`); the Changes API was built differently, below.

### Changes API: the `WEBSOCKET` method

As built, the Changes API is not a separate `changes` grant. A grant opens WebSockets when its
methods list `WEBSOCKET`, next to `GET`, `POST` and the rest:

- **Matching.** The upgrade request is matched as method `WEBSOCKET` against the grant's methods
  and path patterns, like any other request, so one grant can cover a database's HTTP calls and
  its Changes feed. A grant without `WEBSOCKET` refuses the upgrade before anything reaches the
  node, and the audit records `WEBSOCKET` with `not-covered`.
- **Why a method, not a grant.** The deny-by-default rule and the audit already come from method
  matching; a second kind of grant would have duplicated both. The RavenDB client also reaches
  the Changes API over the same placeholder URL as its HTTP calls, so it cannot pick a different
  grant for it.
- **Off by default.** *Set up a RavenDB* in the app leaves it out; **Allow the Changes API**
  adds it, and **Edit...** turns it on or off later without the certificate file.
- **Expiry.** Setting up or editing a RavenDB records the certificate's subject, thumbprint and
  expiry in `raven-certificates.json` (`raven-certificates-<tenant>.json` for another tenant)
  beside the vault, outside it: none of it is secret and a changed date only shows or hides a
  warning. `tir doctor` and the status page warn 30 days
  before expiry and fail once expired, with **Replace certificate...** opening **Edit...**. A
  service set up before this shows "expiry unknown" until edited and saved once.
- **Audit.** Each tunnel is logged when it opens and when it closes, with the bytes moved each
  way (`closed: 250 bytes up, 124 bytes down`). Ending the lease closes it.
- **Opaque after the handshake.** Once open, the method and path rules no longer apply: what the
  app may do over the feed is the certificate's own clearance on the server.

### Open questions

- **TCP header checks.** The TCP negotiation carries the database name, operation and version; in
  secured mode the client may also check the server id against the topology. Needs a spike
  against a real cluster before committing to step 4.
- **Failover** stays lost, as with HTTP today: one forwarder address stands for every node.
- **Latency.** Every call crosses the broker. In solo mode that is loopback; through a remote
  broker it is a network hop per request, fine for development, wrong for a production app.

## Not in scope

- Production deployments. A server app in Azure uses managed identity or the platform's secret
  store; Tiresias is for the machines people work on.
- Other databases. PostgreSQL would follow the SQL Server shape (`CREATE ROLE ... VALID UNTIL`),
  once someone needs it.

## Phases

1. **SQL login hand-out** (built): the `login` grant flag, `/login`, provider and `tir run`
   support, renewal. Guide: *SQL Server with per-lease logins*.
2. **RavenDB placeholder path and Changes** (built): path-carried placeholder, WebSocket relay
   behind the `WEBSOCKET` method.
3. **RavenDB TCP relay**, after the spike (not started). Guide: *RavenDB through the broker*.
4. **Agent side** (app built): *Set up a SQL Server* and *Set up a RavenDB* in the desktop app
   (**Add...**, *An app needs a database*), and in the Services window with **Edit...** and **How to use...**. Still to do: the same in `tir`, and
   schema discovery on `/sql`.
