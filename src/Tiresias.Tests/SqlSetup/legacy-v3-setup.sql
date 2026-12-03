-- The per-database setup at schema version 3, as main had it before #197 retired it (git show bdf1bd5:src/Tiresias.Broker/sql/01-tiresias-setup.sql).
-- No release shipped it, so upgrade.sql adopts this copy; versions 1 and 2 come from their release tags.
/*
    Tiresias per-lease SQL logins: schema, roles, signed procedures, provisioner (PRD 999, phase 2).

    Run with sqlcmd (SQLCMD mode in SSMS) as a sysadmin, once per instance and target database.
    Nothing in the broker runs this script; it is provisioning, applied by an administrator by hand. It is
    idempotent. For an upgrade, first pause the cleanup job and broker access to this database.
    Apply this script, then run the updated tir.DropExpired before resuming. The first upgrade
    expires the old temporary logins. Subsequent runs keep leases and certificates.

        sqlcmd -S <host> -E -i 01-tiresias-setup.sql ^
            -v Database="AppDb" ProvisionerPassword="<random>" SigningCertPassword="<random>"

    What it builds:
      - tir.Lease: one row per temporary login, with its expiry, kept after the login is dropped as
        the lease log: when it ended (EndedAt), why (EndReason: ended, killed, expired or missing)
        and how many open sessions were killed (SessionsKilled). tir.DropExpired purges ended rows
        after its @RetainDays (90 by default, 0 keeps them).
      - Roles tir_read and tir_write with data access on application schemas. No DDL.
      - tir.BeginLease / tir.EndLease / tir.DropLogins / tir.SchemaVersion, signed with the
        certificate tiresias_signing.
        The certificate's copy in master backs the login tiresias_signer, which alone holds
        ALTER ANY LOGIN, ALTER ANY CONNECTION and VIEW SERVER STATE. Module signing gives those
        rights to the procedures (including their dynamic SQL) and to nobody who calls anything else;
        there is no TRUSTWORTHY and no EXECUTE AS.
      - The login tiresias_provisioner, whose only permission is EXECUTE on tir.BeginLease,
        tir.EndLease and tir.SchemaVersion. That is the credential the broker's vault holds for this instance.
      - tir.SchemaVersion, stamped last. The broker reads it before each new login: below the
        recommended version it warns, below the required one it refuses (docs/databases.md). It
        also reports whether the other signed procedures still carry their signature (intact,
        missing or mismatch), for tir doctor; the certificate's user may view definitions in
        schema tir for that, through the signature only.

    Naming: temporary logins are tir_<leaseId>_<grant> (e.g. tir_3f9a0c1d2e4b5a69_read). The service
    principals deliberately start with "tiresias_", not "tir_", so the cleanup job and the logon
    trigger's tir_% pattern never touch them.

    Each cleanup target must match the issued SID and the database user and role for this lease.

    How the signature works: nothing in this script or the broker "validates" the certificate; SQL
    Server does, on every call. Running a signed procedure adds the rights of the certificate's
    principals (the login and user tiresias_signer) to the caller's for that call only. The engine
    checks the signature against the procedure's current body, and any CREATE OR ALTER drops it, so
    an edited procedure runs with the caller's own rights. Neither tiresias_signer can log in: a
    login or user made from a certificate cannot connect. EXPIRY_DATE does not apply to module
    signing. Inspect with: SELECT OBJECT_NAME(major_id), thumbprint FROM sys.crypt_properties;

    Collations: COLLATE Latin1_General_BIN2 marks a comparison that must be exact. Under the usual
    case-insensitive collations READ equals read, and a range such as [a-f] follows dictionary
    order, so it can admit upper-case or other letters. BIN2 compares code points: lease ids are
    exactly lower-case hex, grants exactly read or write, and cleanup matches only the exact
    reserved login name. COLLATE DATABASE_DEFAULT is unrelated: it only avoids a collation conflict
    when comparing server catalog names (master's collation) with this database's.

    Hardening after setup (optional): ALTER CERTIFICATE tiresias_signing REMOVE PRIVATE KEY in
    $(Database). Nobody can sign another procedure with it after that, but re-running this script
    then needs a fresh certificate (drop the signatures, both certificate copies and
    tiresias_signer, and run again).
*/
:on error exit
SET NOCOUNT ON;
-- sqlcmd starts with it OFF; procedures keep the setting they were created with, and writes to
-- tir.Lease's filtered index need it ON.
SET QUOTED_IDENTIFIER ON;
GO

------------------------------------------------------------------------------------------------
-- 1. master: the provisioner login (SQL authentication; its password goes into the vault).
------------------------------------------------------------------------------------------------
USE master;
GO
IF SUSER_ID(N'tiresias_provisioner') IS NULL
    CREATE LOGIN tiresias_provisioner
        WITH PASSWORD = N'$(ProvisionerPassword)', CHECK_EXPIRATION = OFF, CHECK_POLICY = ON,
             DEFAULT_DATABASE = [$(Database)];
GO

------------------------------------------------------------------------------------------------
-- 2. The target database: schema, lease table, roles, signing certificate, procedures.
------------------------------------------------------------------------------------------------
USE [$(Database)];
GO
SET XACT_ABORT ON;
BEGIN TRANSACTION;
GO
IF SCHEMA_ID(N'tir') IS NULL
    EXEC (N'CREATE SCHEMA tir AUTHORIZATION dbo;');
GO
IF OBJECT_ID(N'tir.Lease', N'U') IS NULL
    CREATE TABLE tir.Lease
    (
        LeaseKey       int IDENTITY  NOT NULL CONSTRAINT PK_tir_Lease PRIMARY KEY,
        LoginName      sysname       NOT NULL,
        LoginSid       varbinary(85) NOT NULL,
        LeaseId        varchar(32)   NOT NULL,
        GrantName      varchar(16)   NOT NULL,
        CreatedAt      datetime2(0)  NOT NULL,
        ExpiresAt      datetime2(0)  NOT NULL,
        EndedAt        datetime2(0)  NULL,
        EndReason      varchar(16)   NULL CONSTRAINT CK_tir_Lease_EndReason CHECK (EndReason IN ('ended', 'killed', 'expired', 'missing')),
        SessionsKilled int           NULL,
        INDEX IX_tir_Lease_LeaseId (LeaseId),
        INDEX IX_tir_Lease_ExpiresAt (ExpiresAt)
    );
GO
IF DATABASE_PRINCIPAL_ID(N'tir_read') IS NULL
    CREATE ROLE tir_read AUTHORIZATION dbo;
IF DATABASE_PRINCIPAL_ID(N'tir_write') IS NULL
    CREATE ROLE tir_write AUTHORIZATION dbo;
GO
IF IS_ROLEMEMBER(N'db_datareader', N'tir_read') = 1
    ALTER ROLE db_datareader DROP MEMBER tir_read;
IF IS_ROLEMEMBER(N'db_datareader', N'tir_write') = 1
    ALTER ROLE db_datareader DROP MEMBER tir_write;
IF IS_ROLEMEMBER(N'db_datawriter', N'tir_write') = 1
    ALTER ROLE db_datawriter DROP MEMBER tir_write;
DENY SELECT, INSERT, UPDATE, DELETE ON SCHEMA::tir TO tir_read, tir_write;

-- Include dbo for a new database and each schema already holding application tables or views.
DECLARE @Schema sysname, @Permissions nvarchar(max);
DECLARE app_schemas CURSOR LOCAL FAST_FORWARD FOR
    SELECT s.name FROM sys.schemas AS s
    WHERE s.name = N'dbo' OR (s.name NOT IN (N'tir', N'sys', N'INFORMATION_SCHEMA', N'guest')
        AND EXISTS (SELECT 1 FROM sys.objects AS o
                    WHERE o.schema_id = s.schema_id AND o.type IN ('U', 'V') AND o.is_ms_shipped = 0));
OPEN app_schemas;
FETCH NEXT FROM app_schemas INTO @Schema;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @Permissions = N'GRANT SELECT ON SCHEMA::' + QUOTENAME(@Schema) + N' TO tir_read;'
        + N'GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::' + QUOTENAME(@Schema) + N' TO tir_write;';
    EXEC (@Permissions);
    FETCH NEXT FROM app_schemas INTO @Schema;
END;
CLOSE app_schemas;
DEALLOCATE app_schemas;
GO
-- Catalog evidence independent of any lease row: a SQL login and its same-name mapped user
-- in this database, in the role that matches its exact reserved login name. The BIN2 comparisons
-- keep a case variant (TIR_..._READ) or a non-hex lease id from ever counting as a lease login.
CREATE OR ALTER VIEW tir.LeasePrincipal AS
    SELECT sp.name COLLATE DATABASE_DEFAULT AS LoginName, sp.sid AS LoginSid,
           id.LeaseId COLLATE DATABASE_DEFAULT AS LeaseId, SUBSTRING(r.name, 5, 16) AS GrantName
    FROM sys.database_role_members AS m
    JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
    JOIN sys.database_principals AS u ON u.principal_id = m.member_principal_id
    JOIN sys.server_principals AS sp ON sp.sid = u.sid AND sp.name COLLATE DATABASE_DEFAULT = u.name
    CROSS APPLY (VALUES (PARSENAME(REPLACE(sp.name, N'_', N'.'), 2))) AS id(LeaseId)
    WHERE sp.type = 'S' AND u.type = 'S' AND sp.default_database_name COLLATE DATABASE_DEFAULT = DB_NAME()
      AND r.name IN (N'tir_read', N'tir_write')
      AND LEN(id.LeaseId) BETWEEN 8 AND 32 AND id.LeaseId COLLATE Latin1_General_BIN2 NOT LIKE N'%[^0-9a-f]%'
      AND sp.name COLLATE Latin1_General_BIN2 = N'tir_' + id.LeaseId + SUBSTRING(r.name, 4, 16);
GO
IF COL_LENGTH(N'tir.Lease', N'LoginSid') IS NULL
BEGIN
    -- Legacy rows were writable by applications. Neither their identities nor their expiry times
    -- can be carried forward. Rebuild only from confirmed temporary principals, already expired
    -- (a second back: datetime2(0) rounds to the nearest second, which may be ahead of now).
    DELETE FROM tir.Lease;
    ALTER TABLE tir.Lease ADD LoginSid varbinary(85) NOT NULL;
    EXEC (N'INSERT tir.Lease (LoginName, LoginSid, LeaseId, GrantName, CreatedAt, ExpiresAt)
            SELECT LoginName, LoginSid, LeaseId, GrantName, SYSUTCDATETIME(), DATEADD(SECOND, -1, SYSUTCDATETIME()) FROM tir.LeasePrincipal;');
END;
GO
IF COL_LENGTH(N'tir.Lease', N'LeaseKey') IS NULL
BEGIN
    -- Version 2 kept one row per login, keyed on its name, and deleted it with the login. All its
    -- rows are live, so they carry over as they are.
    ALTER TABLE tir.Lease DROP CONSTRAINT PK_tir_Lease;
    ALTER TABLE tir.Lease ADD
        LeaseKey       int IDENTITY NOT NULL CONSTRAINT PK_tir_Lease PRIMARY KEY,
        EndedAt        datetime2(0) NULL,
        EndReason      varchar(16)  NULL CONSTRAINT CK_tir_Lease_EndReason CHECK (EndReason IN ('ended', 'killed', 'expired', 'missing')),
        SessionsKilled int          NULL;
END;
GO
-- A login name is live at most once; the log keeps any number of ended rows for it.
IF INDEXPROPERTY(OBJECT_ID(N'tir.Lease'), N'UX_tir_Lease_Live', 'IndexID') IS NULL
    CREATE UNIQUE INDEX UX_tir_Lease_Live ON tir.Lease (LoginName) WHERE EndedAt IS NULL;
-- tir.DropExpired's purge finds old ended rows without scanning the whole log.
IF INDEXPROPERTY(OBJECT_ID(N'tir.Lease'), N'IX_tir_Lease_Ended', 'IndexID') IS NULL
    CREATE INDEX IX_tir_Lease_Ended ON tir.Lease (EndedAt) WHERE EndedAt IS NOT NULL;
GO
-- The signing certificate. Its private key (password protected) signs the procedures below; its
-- public key, copied to master in step 3, is what the server rights are attached to.
IF CERT_ID(N'tiresias_signing') IS NULL
    CREATE CERTIFICATE tiresias_signing
        ENCRYPTION BY PASSWORD = N'$(SigningCertPassword)'
        WITH SUBJECT = N'Tiresias module signing', EXPIRY_DATE = N'2099-12-31';
GO

/*
    tir.DropLogins: kills the sessions of, and drops, temporary logins, and closes their lease rows
    with @Reason and the number of sessions killed. Only live rows are touched, so ending a lease
    twice changes nothing.
      @LeaseId set:  every login of that lease (lease end).
      @LeaseId NULL: every expired login. Login, user, membership and lease row are created in
                     one transaction, so a broker crash cannot leave a partially issued login.
    Signed, so that it holds the signer's server rights when tir.EndLease calls it (a signature's
    rights do not flow into an unsigned inner module). Not granted to anyone.
*/
CREATE OR ALTER PROCEDURE tir.DropLogins
    @LeaseId varchar(32) = NULL,
    @Reason  varchar(16)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    DECLARE @Login sysname, @LoginSid varbinary(85), @Session int, @Killed int, @Sql nvarchar(max);
    DECLARE doomed CURSOR LOCAL STATIC READ_ONLY FOR
        SELECT p.LoginName, p.LoginSid
        FROM tir.Lease AS l
        JOIN tir.LeasePrincipal AS p ON p.LoginSid = l.LoginSid AND p.LoginName = l.LoginName
                                    AND p.LeaseId = l.LeaseId AND p.GrantName = l.GrantName
        WHERE l.EndedAt IS NULL
          AND ((@LeaseId IS NOT NULL AND p.LeaseId = @LeaseId)
            OR (@LeaseId IS NULL AND l.ExpiresAt <= SYSUTCDATETIME()));
    OPEN doomed;
    FETCH NEXT FROM doomed INTO @Login, @LoginSid;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        -- A login with open sessions can't be dropped, and an open session would outlive the lease.
        SET @Killed = 0;
        DECLARE sessions CURSOR LOCAL FAST_FORWARD FOR
            SELECT session_id FROM sys.dm_exec_sessions WHERE original_security_id = @LoginSid AND session_id <> @@SPID;
        OPEN sessions;
        FETCH NEXT FROM sessions INTO @Session;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @Sql = N'KILL ' + CAST(@Session AS nvarchar(11)) + N';';
            EXEC (@Sql);
            SET @Killed += 1;
            FETCH NEXT FROM sessions INTO @Session;
        END;
        CLOSE sessions;
        DEALLOCATE sessions;

        BEGIN TRANSACTION;
        IF EXISTS (SELECT 1 FROM tir.LeasePrincipal WHERE LoginName = @Login AND LoginSid = @LoginSid)
        BEGIN
            SET @Sql = N'DROP USER ' + QUOTENAME(@Login) + N';';
            EXEC (@Sql);
            SET @Sql = N'DROP LOGIN ' + QUOTENAME(@Login) + N';';
            EXEC (@Sql);
        END;
        UPDATE tir.Lease SET EndedAt = SYSUTCDATETIME(), EndReason = @Reason, SessionsKilled = @Killed
        WHERE LoginName = @Login AND LoginSid = @LoginSid AND EndedAt IS NULL;
        COMMIT;

        FETCH NEXT FROM doomed INTO @Login, @LoginSid;
    END;
    CLOSE doomed;
    DEALLOCATE doomed;
END;
GO

/*
    tir.BeginLease: creates tir_<leaseId>_<grant> with a random password, in the grant's fixed role,
    expiring at @ExpiresAt (UTC, at most 10 hours away: the workday hard cap). The password is
    generated here, returned once, and stored nowhere in SQL Server but the login's hash.
*/
CREATE OR ALTER PROCEDURE tir.BeginLease
    @LeaseId   varchar(32),
    @Grant     varchar(16),
    @ExpiresAt datetime2(0),
    @Login     sysname       OUTPUT,
    @Password  nvarchar(128) OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    IF @LeaseId IS NULL OR LEN(@LeaseId) NOT BETWEEN 8 AND 32
       OR @LeaseId COLLATE Latin1_General_BIN2 LIKE '%[^0-9a-f]%'
        THROW 50001, N'LeaseId must be 8 to 32 lower-case hex digits.', 1;

    -- BIN2: exactly read or write. Otherwise READ would pass and name the login tir_..._READ.
    DECLARE @Role sysname = CASE @Grant COLLATE Latin1_General_BIN2
        WHEN 'read' THEN N'tir_read'
        WHEN 'write' THEN N'tir_write'
    END;
    IF @Role IS NULL
        THROW 50002, N'Grant must be read or write.', 1;

    DECLARE @Now datetime2(0) = SYSUTCDATETIME();
    IF @ExpiresAt IS NULL OR @ExpiresAt <= @Now OR @ExpiresAt > DATEADD(HOUR, 10, @Now)
        THROW 50003, N'ExpiresAt must be within the next 10 hours (UTC).', 1;

    SET @Login = N'tir_' + @LeaseId + N'_' + @Grant;
    IF SUSER_ID(@Login) IS NOT NULL OR EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = @Login AND EndedAt IS NULL)
        THROW 50004, N'A login for this lease and grant already exists.', 1;

    -- 'Cb!' + 96 hex digits + 'x': upper, symbol, digits and lower, so CHECK_POLICY accepts it.
    SET @Password = N'Cb!' + CONVERT(nvarchar(96), CRYPT_GEN_RANDOM(48), 2) + N'x';

    DECLARE @Sql nvarchar(max);
    BEGIN TRANSACTION;
        SET @Sql = N'CREATE LOGIN ' + QUOTENAME(@Login)
            + N' WITH PASSWORD = ' + QUOTENAME(@Password, N'''')
            + N', CHECK_EXPIRATION = OFF, CHECK_POLICY = ON, DEFAULT_DATABASE = ' + QUOTENAME(DB_NAME()) + N';';
        EXEC (@Sql);
        SET @Sql = N'CREATE USER ' + QUOTENAME(@Login) + N' FOR LOGIN ' + QUOTENAME(@Login) + N';';
        EXEC (@Sql);
        SET @Sql = N'ALTER ROLE ' + QUOTENAME(@Role) + N' ADD MEMBER ' + QUOTENAME(@Login) + N';';
        EXEC (@Sql);
        INSERT tir.Lease (LoginName, LoginSid, LeaseId, GrantName, CreatedAt, ExpiresAt)
        VALUES (@Login, SUSER_SID(@Login), @LeaseId, @Grant, @Now, @ExpiresAt);
    COMMIT;
END;
GO

/*
    tir.EndLease: drops every temporary login of the lease and logs why: ended (the lease ran its
    course or the broker stopped) or killed (revoked or superseded). Idempotent: an unknown or
    already ended lease drops nothing. A broker older than schema version 3 passes no @Reason.
*/
CREATE OR ALTER PROCEDURE tir.EndLease
    @LeaseId varchar(32),
    @Reason  varchar(16) = 'ended'
AS
BEGIN
    SET NOCOUNT ON;
    IF @LeaseId IS NULL OR LEN(@LeaseId) NOT BETWEEN 8 AND 32
       OR @LeaseId COLLATE Latin1_General_BIN2 LIKE '%[^0-9a-f]%'
        THROW 50001, N'LeaseId must be 8 to 32 lower-case hex digits.', 1;
    IF @Reason IS NULL OR @Reason COLLATE Latin1_General_BIN2 NOT IN ('ended', 'killed')
        THROW 50005, N'Reason must be ended or killed.', 1;
    EXEC tir.DropLogins @LeaseId = @LeaseId, @Reason = @Reason;
END;
GO

/*
    tir.DropExpired: the cleanup job's entry point. Runs as the job owner, so it needs no signature.
    Drops expired logins, closes live rows whose login is gone (dropped by hand) as missing, and
    purges rows that ended more than @RetainDays ago; 0 keeps them, and more than 36500 counts as
    36500 so DATEADD can't overflow.
*/
CREATE OR ALTER PROCEDURE tir.DropExpired
    @RetainDays int = 90
AS
BEGIN
    SET NOCOUNT ON;
    EXEC tir.DropLogins @LeaseId = NULL, @Reason = 'expired';
    UPDATE l SET EndedAt = SYSUTCDATETIME(), EndReason = 'missing'
    FROM tir.Lease AS l
    WHERE l.EndedAt IS NULL
      AND NOT EXISTS (SELECT 1 FROM tir.LeasePrincipal AS p
                      WHERE p.LoginSid = l.LoginSid AND p.LoginName = l.LoginName
                        AND p.LeaseId = l.LeaseId AND p.GrantName = l.GrantName);
    IF @RetainDays > 36500
        SET @RetainDays = 36500;
    IF @RetainDays > 0
        DELETE tir.Lease WHERE EndedAt < DATEADD(DAY, -@RetainDays, SYSUTCDATETIME());
END;
GO

-- CREATE OR ALTER drops a module's signature, so sign on every run. A procedure whose body has
-- changed since signing has no signature left, and so none of the signer's rights.
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties WHERE major_id = OBJECT_ID(N'tir.DropLogins'))
    ADD SIGNATURE TO tir.DropLogins BY CERTIFICATE tiresias_signing WITH PASSWORD = N'$(SigningCertPassword)';
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties WHERE major_id = OBJECT_ID(N'tir.BeginLease'))
    ADD SIGNATURE TO tir.BeginLease BY CERTIFICATE tiresias_signing WITH PASSWORD = N'$(SigningCertPassword)';
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties WHERE major_id = OBJECT_ID(N'tir.EndLease'))
    ADD SIGNATURE TO tir.EndLease BY CERTIFICATE tiresias_signing WITH PASSWORD = N'$(SigningCertPassword)';
GO

-- The certificate's database user: the in-database half of the signature's rights.
IF DATABASE_PRINCIPAL_ID(N'tiresias_signer') IS NULL
    CREATE USER tiresias_signer FROM CERTIFICATE tiresias_signing;
GRANT ALTER ANY USER TO tiresias_signer;
GRANT ALTER ON ROLE::tir_read TO tiresias_signer;
GRANT ALTER ON ROLE::tir_write TO tiresias_signer;
-- For tir.SchemaVersion's signature check: lets the signed procedure see the procedures' signatures.
GRANT VIEW DEFINITION ON SCHEMA::tir TO tiresias_signer;
GO

-- The provisioner may call the entry points and nothing else (tir.SchemaVersion: step 4).
IF DATABASE_PRINCIPAL_ID(N'tiresias_provisioner') IS NULL
    CREATE USER tiresias_provisioner FOR LOGIN tiresias_provisioner;
GRANT EXECUTE ON OBJECT::tir.BeginLease TO tiresias_provisioner;
GRANT EXECUTE ON OBJECT::tir.EndLease TO tiresias_provisioner;
GO

------------------------------------------------------------------------------------------------
-- 3. master: the certificate's copy (public key only) and the login its server rights hang on.
------------------------------------------------------------------------------------------------
DECLARE @Encoded varbinary(max) = CERTENCODED(CERT_ID(N'tiresias_signing'));
DECLARE @Thumbprint varbinary(32) = (SELECT thumbprint FROM sys.certificates WHERE name = N'tiresias_signing');
DECLARE @Sql nvarchar(max) = N'
USE master;
IF CERT_ID(N''tiresias_signing'') IS NULL
    CREATE CERTIFICATE tiresias_signing FROM BINARY = ' + CONVERT(nvarchar(max), @Encoded, 1) + N';
IF (SELECT thumbprint FROM sys.certificates WHERE name = N''tiresias_signing'') <> ' + CONVERT(nvarchar(max), @Thumbprint, 1) + N'
    THROW 50010, N''master holds a different tiresias_signing certificate; drop it and tiresias_signer, then rerun.'', 1;
IF SUSER_ID(N''tiresias_signer'') IS NULL
    CREATE LOGIN tiresias_signer FROM CERTIFICATE tiresias_signing;
GRANT ALTER ANY LOGIN TO tiresias_signer;
GRANT ALTER ANY CONNECTION TO tiresias_signer;
GRANT VIEW SERVER STATE TO tiresias_signer;';
EXEC (@Sql);
GO

------------------------------------------------------------------------------------------------
-- 4. The schema version, stamped last: a database reports it only once everything above is in.
--    Bump it when a change to this script needs a re-run, with SqlSchema.Current in the broker and
--    an Upgrade line in CHANGELOG.md. A database without tir.SchemaVersion counts as version 1.
--    @Signatures: intact, missing (a signed procedure lost its signature, e.g. to CREATE OR ALTER)
--    or mismatch (master's tiresias_signer is not this database's certificate). Signed itself, so
--    the check runs with the certificate user's VIEW DEFINITION; once its own signature is gone it
--    sees no signatures at all and reports missing, never intact.
------------------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE tir.SchemaVersion
    @Version    int         OUTPUT,
    @Signatures varchar(16) = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @Version = 3;
    -- A principal made from a certificate has a SID that ends in the certificate's 20-byte
    -- thumbprint, so the database user names this database's certificate and the login master's.
    DECLARE @Signer varbinary(85) = (SELECT sid FROM sys.database_principals WHERE name = N'tiresias_signer');
    DECLARE @Thumbprint varbinary(20) = SUBSTRING(@Signer, DATALENGTH(@Signer) - 19, 20);
    IF @Thumbprint IS NULL OR EXISTS (
        SELECT 1 FROM (VALUES (N'tir.BeginLease'), (N'tir.EndLease'), (N'tir.DropLogins'), (N'tir.SchemaVersion')) AS m(name)
        WHERE NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS c
                          WHERE c.class = 1 AND c.major_id = OBJECT_ID(m.name) AND c.thumbprint = @Thumbprint))
        SET @Signatures = 'missing';
    ELSE IF ISNULL(SUSER_SID(N'tiresias_signer'), 0x) <> @Signer
        SET @Signatures = 'mismatch';
    ELSE
        SET @Signatures = 'intact';
END;
GO
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties WHERE major_id = OBJECT_ID(N'tir.SchemaVersion'))
    ADD SIGNATURE TO tir.SchemaVersion BY CERTIFICATE tiresias_signing WITH PASSWORD = N'$(SigningCertPassword)';
GRANT EXECUTE ON OBJECT::tir.SchemaVersion TO tiresias_provisioner;
GO

COMMIT;
GO
PRINT N'Tiresias schema ready in $(Database). Next: 02-tiresias-cleanup-job.sql, then (carefully) 03-tiresias-logon-trigger.sql.';
GO
