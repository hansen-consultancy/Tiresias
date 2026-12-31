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
  `tir.BeginLease` (signed procedures, today `src/Tiresias.Broker/sql/01-tiresias-broker.sql`) and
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

### Server mode: one broker database

From schema version 4 an instance has **one broker database** (default `[Tiresias]`,
`src/Tiresias.Broker/sql/01-tiresias-broker.sql`), and every provisioner connection string points at
it. It holds the signed procedures, the lease log for every database, and the allowlist; the
application databases hold only what a lease needs. A service's upstream path names its database
(`mssql://sql.example.com/AppDb`); the broker passes it as `@Database` to `tir.BeginLease`, which
creates the login `tir_<lease>_<DatabaseKey>_<grant>` with `AppDb` as its default database and the
user in `AppDb` only. The connection string the app gets names `AppDb`.

- **The allowlist.** A database is leased into only when `tir.Allowed` admits it (`exact`, or a
  case-sensitive `like` pattern that may not start with `%`, `_` or `[`) and it is **enrolled**.
  `master`, `tempdb`, `model`, `msdb` and the broker database never are. Sysadmin only:
  `EXEC [Tiresias].tir.AllowDatabase @Kind = 'exact', @Name = N'AppDb'` (`tir.DisallowDatabase`
  undoes it).
- **Enrolment.** `EXEC [Tiresias].tir.EnrollDatabase @Database = N'AppDb'` creates the roles
  `tir_read`/`tir_write`, their grants, the certificate's public key and its user
  `tiresias_broker_signer` in the target, and records the database by `database_id` and
  `create_date`: a database renamed, restored over or dropped and recreated is **broken** until
  enrolled again. `tir.EnrollAllowed` enrols every allowed database; `tir.UnenrollDatabase` removes it.
  A database with enabled DDL triggers is refused (50016), because they would run as you: review
  them, then pass `@TrustTriggers = 1`. The app never offers that click; it shows the command
  (a sqlcmd line, or the bare T-SQL statement to paste into SSMS when a database or broker name
  holds `"`, `%`, `$`, a backtick or a control character, which a command line would mangle).
- **Refusals name only the requested database.** A target that is not allowed, not enrolled or
  broken gets `403` `{ reason: "sql-database-refused", database, state }` from the broker, and
  `tir doctor` fails **SQL setup for {service}** with **Set up again...**. A service with no
  database in its path is refused; the broker never falls back to the connection's own database.
- **Nested calls are refused.** Every signed procedure starts with `IF @@NESTLEVEL <> 1 THROW 50013`:
  the broker and the cleanup jobs call them directly, while a trigger in a target that borrows the
  provisioner's token (CREATE USER fires DDL triggers) runs deeper.
  A side effect: with `guest` off, a target whose `CREATE_USER` trigger writes somewhere fails the
  lease with 916 (the trigger can't run as the provisioner), or 229 when it lacks a right there.
  The fix, the target admin's call, is `CREATE USER tiresias_provisioner` in that database plus
  grants to `tiresias_provisioner` for whatever the trigger does (not to `tiresias_broker_signer`).
- **The cleanup.** `02-tiresias-cleanup-job.sql` schedules two SQL Server Agent jobs, owned by and
  run as the login `tiresias_cleanup` (never `sa`), which may run only those two procedures, in the broker database:
  *Tiresias cleanup* runs `tir.DropExpired` every `CleanupMinutes`, *Tiresias tidy* runs
  `tir.TidyUsers` hourly, which drops the users of ended leases from each target (skipping one with
  an enabled DDL trigger, which `tir doctor` reports as **SQL tidy for {service}**).

**Setting up.** In the app, **Add...**, **Set up a SQL Server**, as a sysadmin. It reads the instance
first (changing nothing), shows what it will do, asks before anything that affects other vaults,
then runs it: the broker database (every run, so its procedures are signed again), the allowlist
entry, the enrolment, the cleanup jobs, and a trial lease into the database. `tiresias_provisioner`
keeps its password: the app reuses a vault secret that signs in, or asks for the password whoever
set the server up has (pasted, tried once, sealed), or, on request, gives it a new one, which stops
every other holder. By hand: `sqlcmd -S sql.example.com -E -i 01-tiresias-broker.sql -v
BrokerDatabase="Tiresias" ProvisionerPassword="..."`, then `tir.AllowDatabase` and
`tir.EnrollDatabase` per database, then `02-tiresias-cleanup-job.sql`.

**Upgrading a per-database install (versions 1 to 3).** Upgrade every broker first: an older broker
can't call the broker database, and refuses an adopted database. Then run **Set up a SQL Server**
again for it from the vault that set it up (the status page's **Set up again...** fills it in). The
app asks to **adopt** each per-database install it finds: adoption ends that database's open leases
(they show as `killed` in its old lease log, which stays as an archive), removes its procedures,
cleanup job and certificate, and enrols it. Once no database holds a per-database install,
`tir.DropLegacyMaster` drops `master`'s old `tiresias_signer` login and `tiresias_signing`
certificate. Vault secrets that pointed at the database are pointed at the broker database after
you approve the vault change, and a service labelled with another database than its secret reached
is relabelled. By hand: `01-tiresias-broker.sql`, then `EXEC tir.AllowDatabase` and
`EXEC tir.AdoptDatabase @Database = N'AppDb'`, then `EXEC tir.DropLegacyMaster`.

A per-database install still works with a new broker as before (*legacy*), whatever its service's
path says; `tir doctor` warns when that path names another database than the one reached.

### Setup version

`tir.SchemaVersion` in the broker database reports the broker's version (`@BrokerVersion`) and,
given `@Database`, the target's state (`@Target`: `enrolled`, `not-enrolled`, `not-allowed`,
`broken`), its enrolment version, its certificate user (`@TargetSignature`) and whether the tidy
skips it. The provisioner may run it. The broker reads it before each new temporary login, and for
`tir doctor` (`GET /sql-schema/{service}`, device-signed), and changes nothing: the broker never gets
DDL rights. Against a per-database install the call falls back to the older shapes (errors 8144,
8145 and 2812 tell it which), and a database set up by 0.6.0 or earlier counts as version 1.

| Version | Broker | `tir doctor` |
|---|---|---|
| Below *required* | refuses the login (`409`, `sql-schema-too-old`), before creating anything, and logs an error | fails, with **Set up again...** |
| Below *recommended* | issues the login and logs a warning | warns, with **Set up again...** |
| Recommended or newer | issues the login | ok, with the version |

Server mode requires and recommends version 4. Per database the required version is 1 and the
recommended one 3, so a database set up by 0.6.0 keeps working until adopted. A release that raises
a version says so under *Upgrade* in `CHANGELOG.md`. CI sets up a broker database from scratch, then
applies the newest released per-database script, adopts it, and checks that leases still work.

### The lease log

`tir.Lease` in the broker database keeps a row for every temporary login: `LeaseId`, `GrantName`,
the database (`DatabaseKey`, joined to `tir.[Database]`), `LoginName` and `LoginSid`, `CreatedAt`
and `ExpiresAt`, `UserDroppedAt`, and

| Column | Meaning |
|---|---|
| `EndedAt` | when the login was dropped (UTC); `NULL` while it is live |
| `EndReason` | `ended` (the lease ran its course, hit the workday cap, lost its heartbeat, or the broker stopped), `killed` (revoked, or superseded by another device), `expired` (the cleanup job dropped it after its expiry), `missing` (the login was dropped by hand; the cleanup job closes its row) |
| `SessionsKilled` | how many open sessions were killed at the end |

Only `sysadmin` and the broker database's `db_owner` read it; lease logins have no access to the
broker database at all. For example:
`SELECT LeaseId, GrantName, CreatedAt, EndedAt, EndReason, SessionsKilled FROM tir.Lease ORDER BY CreatedAt DESC;`

The cleanup job calls `tir.DropExpired` every `CleanupMinutes` minutes (15 by default) and purges
rows that ended more than `RetainDays` days ago (90 by default; `0` keeps them forever) once the
tidy has dropped their user. By hand, pass both:
`sqlcmd ... -i 02-tiresias-cleanup-job.sql -v BrokerDatabase="Tiresias" RetainDays=90 CleanupMinutes=15`;
on Express, with no Agent, schedule both from Task Scheduler instead, each switching to
`tiresias_cleanup` first (a bare `EXEC` would run as the task's own sysadmin account, and with it any
DDL trigger a tenant planted), as the script's header shows:
`sqlcmd -S <host> -E -d Tiresias -Q "EXECUTE AS LOGIN = N'tiresias_cleanup' WITH NO REVERT; EXEC tir.DropExpired @RetainDays = 90;"`
every `CleanupMinutes`, and the same with `EXEC tir.TidyUsers;` hourly. Never disable
`tiresias_cleanup`: SQL Agent fails the steps of a disabled owner, and the cleanup stops.
`01-tiresias-broker.sql` (so every **Set up again...**) enables it again.

### Signature check

`tir.BeginLease`, `tir.EndLease`, `tir.DropExpired`, `tir.DropLogins`, `tir.TidyUsers` and
`tir.SchemaVersion` are signed with the broker database's `tiresias_broker_signing` certificate,
whose copy in `master` backs the login `tiresias_broker_signer` (`ALTER ANY LOGIN`, `ALTER ANY
CONNECTION`, `VIEW SERVER STATE`, `VIEW ANY DATABASE`) and whose copy in each enrolled database backs
the user `tiresias_broker_signer` (`ALTER ANY USER`, `ALTER` on the two roles). Nothing is granted
`CONTROL SERVER`, `AUTHENTICATE`, `TRUSTWORTHY` or `EXECUTE AS`. Any `CREATE OR ALTER` drops a
procedure's signature, and with it those rights. `tir.SchemaVersion` reports `@Signatures`: `intact`,
`missing` (a procedure was changed since setup) or `mismatch` (`master`'s login is not made from the
broker's certificate); `@TargetSignature` does the same for the target's user: `missing` when the certificate's user is gone (the
broker can't then enter the target, so a user put in its place by hand reads `missing` too), `mismatch`
when the user named `tiresias_broker_signer` has another SID while the certificate's user remains under
another name. Enrolling again converges both: it drops the impostor and restores the name.

`tir doctor` shows them as **SQL signatures for {service}** and **SQL target signature for
{service}**: `missing` or `mismatch` fails, with **Set up again...**, which signs every procedure
anew and converges each target's copy. The check detects tampering, it does not prevent it: whoever
can alter the procedures can also rewrite `tir.SchemaVersion`. For a record of who changed what, use
SQL Server Audit.

**The private key** is protected by the broker database's master key, under the service master key:
no password lives in the vault. Before it changes anything, `01-tiresias-broker.sql` checks that the
broker database is owned by a sysadmin, is not `TRUSTWORTHY`, has no DDL triggers, and that no one
but its owner can change it; it refuses (50015) otherwise. If the key no longer signs (a restore to
another instance), the app offers to replace it and enrols every database again.
### Open in SSMS

`tir sql ssms <service> [--ceiling <grant>] [--purpose <text>]`, or **Open in SSMS** on the
Services page, starts SQL Server Management Studio signed in as far as SSMS allows: server
(`-S`), database (`-d`) and login (`-U`) on its command line, the password on the clipboard.

- **The grant is `read` by default**, unlike `tir exec`, which takes the most privileged grant under
  its ceiling. `--ceiling write` gives `write` when it issues logins and needs no elevation;
  otherwise SSMS gets the next grant down that does, and says so. A grant name the service doesn't
  have is refused.
- **It is the workday login.** SSMS gets the same `tir_<lease>_<grant>` login, and password, that
  apps resolving `tiresias:sql/<service>/<grant>` get that day. Closing SSMS doesn't drop it; the
  placeholder used to fetch it is revoked at once. **Locking Tiresias or Windows, or the lease's
  end, drops the login and kills SSMS's session**: uncommitted work rolls back.
- **The password is on the clipboard for 45 s**, copied only once SSMS has started, kept out of
  clipboard history, cloud sync and clipboard monitors, and cleared then if the clipboard still
  holds it. Ctrl+C in `tir`, locking or quitting the app clears it at once. Paste it into SSMS's
  connect dialog. **Don't tick Remember password**: SSMS would keep the day's password on disk.
- **Tick what the command line can't carry.** SSMS takes no encryption options on its command line:
  when the login's connection string says `TrustServerCertificate=True` or `Encrypt=Mandatory`, tick
  Trust server certificate or set Encryption in the dialog, as `tir` and the app say.
- SSMS 21 and later are found through the Visual Studio installer, SSMS 18 to 20 through the
  registry; the newest wins. The consent dialog shows what is asked for and is approved with Windows
  Hello, as for any placeholder. The threat is [I-ssms-clipboard](threats/I-ssms-clipboard.md).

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
