/*
    Tiresias SQL Server mode: one broker database per instance, any number of enrolled target
    databases (schema version 4, #197).

    Run with sqlcmd (SQLCMD mode in SSMS) as a sysadmin, once per instance; re-run it to upgrade or
    repair. The app's SQL Server setup runs it on every setup. It is idempotent and converges: it
    creates what is missing, re-signs the six signed procedures and re-enables tiresias_cleanup.

        sqlcmd -S <host> -E -i 01-tiresias-broker.sql -v BrokerDatabase="Tiresias" ProvisionerPassword="<random>"

    ProvisionerPassword is used only when the login tiresias_provisioner does not exist yet; an
    existing login keeps its password (rotating it is the app's explicit step). Then, per target:

        EXEC [Tiresias].tir.AllowDatabase @Kind = 'exact', @Name = N'AppDb';
        EXEC [Tiresias].tir.EnrollDatabase @Database = N'AppDb';

    and 02-tiresias-cleanup-job.sql once. A database set up per database (01-tiresias-setup.sql,
    versions 1 to 3) is adopted instead: EXEC [Tiresias].tir.AdoptDatabase @Database = N'AppDb';

    What it builds (docs/databases.md has the why):
      - master: login tiresias_provisioner (EXECUTE on tir.BeginLease, tir.EndLease and
        tir.SchemaVersion in the broker database, nothing else); login tiresias_cleanup (owns the
        cleanup jobs, EXECUTE on tir.DropExpired and tir.TidyUsers; random password, discarded);
        certificate tiresias_broker_signing (public key) and login tiresias_broker_signer, which
        alone holds ALTER ANY LOGIN, ALTER ANY CONNECTION, VIEW SERVER STATE and VIEW ANY DATABASE.
      - The broker database: a database master key (random password, discarded; opened by the
        service master key) protecting the certificate's private key; tables tir.[Database]
        (enrolments), tir.Allowed (the allowlist) and tir.Lease (the lease log, for every target);
        the six signed procedures tir.BeginLease, tir.EndLease, tir.DropExpired, tir.DropLogins,
        tir.TidyUsers and tir.SchemaVersion; the unsigned sysadmin-only procedures
        tir.AllowDatabase, tir.DisallowDatabase, tir.EnrollDatabase, tir.EnrollAllowed,
        tir.UnenrollDatabase, tir.AdoptDatabase and tir.DropLegacyMaster.
      - Each enrolled target (by tir.EnrollDatabase): the certificate's public key and its user
        tiresias_broker_signer (ALTER ANY USER, ALTER on the roles, VIEW DEFINITION), and the roles
        tir_read and tir_write. Nothing else; the lease log lives in the broker database.

    No CONTROL SERVER, AUTHENTICATE, TRUSTWORTHY, EXECUTE AS or database chaining anywhere: a
    signed procedure in the broker database reaches a target through the certificate's user there.

    Temporary logins are tir_<leaseId>_<DatabaseKey>_<grant>, e.g. tir_3f9a0c1d2e4b5a69_7_read.

    The broker database must be trusted, because it holds the signing key and the allowlist: this
    script checks it before changing anything and THROWs 50015 naming what fails (an owner that is
    not a sysadmin, TRUSTWORTHY, chaining, an enabled DDL trigger, an object not owned by dbo, a
    foreign signature by the broker certificate, or a principal holding a right that could change
    the procedures, tables or certificate). A sysadmin owner other than sa is set to sa.

    Error numbers: 50001-50005 lease arguments (as version 3); 50010 master holds another broker
    certificate, 02's parameter check; 50011 target not enrolled (or not allowed); 50012 BeginLease
    without @Database; 50013 nested call; 50014 a per-database (legacy) install, adopt it first;
    50015 broker database untrusted or its key unusable; 50016 enabled DDL triggers without
    @TrustTriggers; 50017 allowlist input refused.

    Collations: COLLATE Latin1_General_BIN2 marks a comparison that must be exact (code points, case
    sensitive); DATALENGTH guards against = ignoring trailing spaces.
*/
:on error exit
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

------------------------------------------------------------------------------------------------
-- 1. The broker database, checked before anything changes.
------------------------------------------------------------------------------------------------
USE master;
GO
IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
    THROW 50015, N'Run 01-tiresias-broker.sql as a sysadmin.', 1;
IF DB_ID(N'$(BrokerDatabase)') IS NULL
BEGIN
    CREATE DATABASE [$(BrokerDatabase)];
    -- Owned by sa from the start, whoever created it (e.g. a Windows group's sysadmin).
    DECLARE @Owner nvarchar(max) = N'ALTER AUTHORIZATION ON DATABASE::[$(BrokerDatabase)] TO ' + QUOTENAME(SUSER_SNAME(0x01)) + N';';
    EXEC (@Owner);
END;
GO
USE [$(BrokerDatabase)];
GO
-- trust-check begin
-- What makes the broker database untrusted, into #TrustProblems (one row per failure). The app's
-- setup runs this same block read-only before planning; this script THROWs 50015 on any row.
IF OBJECT_ID(N'tempdb..#TrustProblems') IS NOT NULL
    DROP TABLE #TrustProblems;
CREATE TABLE #TrustProblems (Problem nvarchar(400) NOT NULL);
DECLARE @OwnerSid varbinary(85), @Trustworthy bit, @Chaining bit;
SELECT @OwnerSid = owner_sid, @Trustworthy = is_trustworthy_on, @Chaining = is_db_chaining_on
FROM sys.databases WHERE database_id = DB_ID();
-- IS_SRVROLEMEMBER with a Windows login's name answers 0 for another session's login: read the role.
IF @OwnerSid <> 0x01 AND ISNULL(IS_SRVROLEMEMBER(N'sysadmin', SUSER_SNAME(@OwnerSid)), 0) <> 1
   AND NOT EXISTS (SELECT 1 FROM sys.server_role_members AS rm JOIN sys.server_principals AS p ON p.principal_id = rm.member_principal_id
                   WHERE rm.role_principal_id = SUSER_ID(N'sysadmin') AND p.sid = @OwnerSid)
    INSERT #TrustProblems VALUES (N'its owner ' + ISNULL(QUOTENAME(SUSER_SNAME(@OwnerSid)), N'(unknown)') + N' is not a sysadmin');
IF @Trustworthy = 1
    INSERT #TrustProblems VALUES (N'TRUSTWORTHY is on');
IF @Chaining = 1
    INSERT #TrustProblems VALUES (N'cross-database ownership chaining is on');
INSERT #TrustProblems
SELECT N'the database DDL trigger ' + QUOTENAME(name) + N' is enabled' FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0;
INSERT #TrustProblems
SELECT N'schema tir is owned by ' + QUOTENAME(USER_NAME(principal_id)) + N', not dbo' FROM sys.schemas WHERE name = N'tir' AND principal_id <> 1;
INSERT #TrustProblems
SELECT N'tir.' + QUOTENAME(name) + N' is owned by ' + QUOTENAME(USER_NAME(principal_id)) + N', not dbo'
FROM sys.objects WHERE schema_id = SCHEMA_ID(N'tir') AND principal_id IS NOT NULL AND principal_id <> 1;
INSERT #TrustProblems
SELECT N'the certificate tiresias_broker_signing is owned by ' + QUOTENAME(USER_NAME(principal_id)) + N', not dbo'
FROM sys.certificates WHERE name = N'tiresias_broker_signing' AND principal_id <> 1;
INSERT #TrustProblems
SELECT N'the broker certificate signs ' + ISNULL(QUOTENAME(OBJECT_SCHEMA_NAME(p.major_id)) + N'.' + QUOTENAME(OBJECT_NAME(p.major_id)), N'another module')
    + N', which the setup does not sign'
FROM sys.crypt_properties AS p
JOIN sys.certificates AS c ON c.thumbprint = p.thumbprint AND c.name = N'tiresias_broker_signing'
WHERE p.class <> 1 OR p.major_id NOT IN (OBJECT_ID(N'tir.BeginLease'), OBJECT_ID(N'tir.EndLease'), OBJECT_ID(N'tir.DropExpired'),
                                         OBJECT_ID(N'tir.DropLogins'), OBJECT_ID(N'tir.TidyUsers'), OBJECT_ID(N'tir.SchemaVersion'));
-- A role membership is a principal's own row, so a nested role is caught where it joins the fixed role.
INSERT #TrustProblems
SELECT QUOTENAME(m.name) + N' is a member of ' + r.name
FROM sys.database_role_members AS rm
JOIN sys.database_principals AS r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals AS m ON m.principal_id = rm.member_principal_id
WHERE r.name IN (N'db_owner', N'db_ddladmin', N'db_securityadmin', N'db_accessadmin', N'db_datawriter') AND m.principal_id <> 1;
INSERT #TrustProblems
SELECT QUOTENAME(g.name) + N' holds ' + p.permission_name + N' on '
    + CASE p.class WHEN 0 THEN N'the database' WHEN 3 THEN N'schema tir' WHEN 25 THEN N'the broker certificate'
                   WHEN 4 THEN N'dbo' ELSE N'tir.' + QUOTENAME(OBJECT_NAME(p.major_id)) END
FROM sys.database_permissions AS p
JOIN sys.database_principals AS g ON g.principal_id = p.grantee_principal_id
WHERE p.state IN ('G', 'W') AND g.principal_id <> 1
  AND (p.class = 0
    OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'tir'))
    OR (p.class = 1 AND OBJECT_SCHEMA_NAME(p.major_id) = N'tir')
    OR (p.class = 25 AND p.major_id = CERT_ID(N'tiresias_broker_signing'))
    OR (p.class = 4 AND p.major_id = 1))
  AND (p.permission_name IN (N'CONTROL', N'ALTER', N'TAKE OWNERSHIP', N'IMPERSONATE', N'EXECUTE', N'INSERT', N'UPDATE', N'DELETE',
         N'ALTER ANY SCHEMA', N'ALTER ANY USER', N'ALTER ANY ROLE', N'ALTER ANY CERTIFICATE', N'ALTER ANY APPLICATION ROLE',
         N'ALTER ANY DATABASE DDL TRIGGER', N'CREATE PROCEDURE', N'CREATE FUNCTION', N'CREATE ASSEMBLY', N'CREATE CERTIFICATE', N'REFERENCES')
    OR g.name IN (N'tiresias_provisioner', N'tiresias_cleanup', N'tiresias_broker_signer'))
  -- The exact rights the setup grants, and the CONNECT every user made for a login has.
  AND NOT (g.name = N'tiresias_provisioner' AND p.class = 1 AND p.permission_name = N'EXECUTE'
           AND p.major_id IN (OBJECT_ID(N'tir.BeginLease'), OBJECT_ID(N'tir.EndLease'), OBJECT_ID(N'tir.SchemaVersion')))
  AND NOT (g.name = N'tiresias_cleanup' AND p.class = 1 AND p.permission_name = N'EXECUTE'
           AND p.major_id IN (OBJECT_ID(N'tir.DropExpired'), OBJECT_ID(N'tir.TidyUsers')))
  AND NOT (g.name = N'tiresias_broker_signer' AND p.class = 3 AND p.major_id = SCHEMA_ID(N'tir') AND p.permission_name = N'VIEW DEFINITION')
  AND NOT (g.name IN (N'tiresias_provisioner', N'tiresias_cleanup', N'tiresias_broker_signer') AND p.class = 0 AND p.permission_name = N'CONNECT');
-- trust-check end
GO
DECLARE @Problems nvarchar(2048) = (SELECT STRING_AGG(CAST(Problem AS nvarchar(max)), N'; ') FROM #TrustProblems);
IF @Problems IS NOT NULL
BEGIN
    SET @Problems = LEFT(N'The broker database $(BrokerDatabase) is not trusted: ' + @Problems + N'. Fix it, then run again.', 2048);
    THROW 50015, @Problems, 1;
END;
IF (SELECT owner_sid FROM sys.databases WHERE database_id = DB_ID()) <> 0x01
BEGIN
    DECLARE @Owner nvarchar(max) = N'ALTER AUTHORIZATION ON DATABASE::' + QUOTENAME(DB_NAME()) + N' TO ' + QUOTENAME(SUSER_SNAME(0x01)) + N';';
    EXEC (@Owner);
END;
GO

------------------------------------------------------------------------------------------------
-- 2. The signing key: a database master key opened by the service master key, and the
--    certificate whose private key it protects. A key that no longer signs (removed for
--    hardening, or the database restored to another instance) is replaced by the app's setup.
------------------------------------------------------------------------------------------------
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'##MS_DatabaseMasterKey##')
BEGIN
    DECLARE @Key nvarchar(max) = N'CREATE MASTER KEY ENCRYPTION BY PASSWORD = '
        + QUOTENAME(N'Dk!' + CONVERT(nvarchar(96), CRYPT_GEN_RANDOM(48), 2) + N'x', N'''') + N';';
    EXEC (@Key);
END;
GO
IF SCHEMA_ID(N'tir') IS NULL
    EXEC (N'CREATE SCHEMA tir AUTHORIZATION dbo;');
GO
IF CERT_ID(N'tiresias_broker_signing') IS NULL
    CREATE CERTIFICATE tiresias_broker_signing AUTHORIZATION dbo
        WITH SUBJECT = N'Tiresias broker module signing', EXPIRY_DATE = N'2099-12-31';
GO
IF SIGNBYCERT(CERT_ID(N'tiresias_broker_signing'), N'probe') IS NULL
    THROW 50015, N'The private key of tiresias_broker_signing in $(BrokerDatabase) is unusable; set the server up again in the app, which replaces it (docs/databases.md).', 1;
GO

------------------------------------------------------------------------------------------------
-- 3. Tables.
------------------------------------------------------------------------------------------------
IF OBJECT_ID(N'tir.[Database]', N'U') IS NULL
    CREATE TABLE tir.[Database]
    (
        DatabaseKey   int IDENTITY(1, 1) NOT NULL CONSTRAINT PK_tir_Database PRIMARY KEY, -- in login names; never reused
        Name          sysname COLLATE Latin1_General_BIN2 NOT NULL,
        DatabaseId    int          NOT NULL,  -- sys.databases.database_id at enrolment
        CreateDate    datetime     NOT NULL,  -- sys.databases.create_date: changes on restore-over, rename, re-create
        Version       int          NOT NULL,  -- what enrolment last applied
        EnrolledAt    datetime2(0) NOT NULL,
        UnenrolledAt  datetime2(0) NULL,      -- the row stays for the lease log's foreign key
        TidyStartedAt datetime2(0) NULL,      -- set, with TidyDoneAt NULL, as a tidy run enters the database
        TidyDoneAt    datetime2(0) NULL,      -- set as it leaves (success or caught error)
        TidySkippedAt datetime2(0) NULL       -- the last run skipped it for an enabled DDL trigger
    );
GO
-- Tidy-blocked: (TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL) OR TidySkippedAt IS NOT NULL.
IF INDEXPROPERTY(OBJECT_ID(N'tir.[Database]'), N'UX_tir_Database_Live', 'IndexID') IS NULL
    CREATE UNIQUE INDEX UX_tir_Database_Live ON tir.[Database] (Name) WHERE UnenrolledAt IS NULL;
GO
IF OBJECT_ID(N'tir.Allowed', N'U') IS NULL
    CREATE TABLE tir.Allowed
    (
        Kind    varchar(5) COLLATE Latin1_General_BIN2 NOT NULL CONSTRAINT CK_tir_Allowed_Kind CHECK (Kind IN ('exact', 'like')),
        Name    nvarchar(128) COLLATE Latin1_General_BIN2 NOT NULL,
        AddedAt datetime2(0) NOT NULL,
        AddedBy sysname      NOT NULL CONSTRAINT DF_tir_Allowed_AddedBy DEFAULT ORIGINAL_LOGIN(),
        CONSTRAINT PK_tir_Allowed PRIMARY KEY (Kind, Name)
    );
GO
IF OBJECT_ID(N'tir.Lease', N'U') IS NULL
    CREATE TABLE tir.Lease
    (
        LeaseKey       int IDENTITY  NOT NULL CONSTRAINT PK_tir_Lease PRIMARY KEY,
        DatabaseKey    int           NOT NULL CONSTRAINT FK_tir_Lease_Database REFERENCES tir.[Database] (DatabaseKey),
        LoginName      sysname       NOT NULL,
        LoginSid       varbinary(85) NOT NULL,
        LeaseId        varchar(32)   NOT NULL,
        GrantName      varchar(16)   NOT NULL,
        CreatedAt      datetime2(0)  NOT NULL,
        ExpiresAt      datetime2(0)  NOT NULL,
        EndedAt        datetime2(0)  NULL,
        EndReason      varchar(16)   NULL CONSTRAINT CK_tir_Lease_EndReason CHECK (EndReason IN ('ended', 'killed', 'expired', 'missing')),
        SessionsKilled int           NULL,
        UserDroppedAt  datetime2(0)  NULL,    -- tir.TidyUsers dropped the target's user
        INDEX IX_tir_Lease_LeaseId (LeaseId),
        INDEX IX_tir_Lease_ExpiresAt (ExpiresAt)
    );
GO
IF INDEXPROPERTY(OBJECT_ID(N'tir.Lease'), N'UX_tir_Lease_Live', 'IndexID') IS NULL
    CREATE UNIQUE INDEX UX_tir_Lease_Live ON tir.Lease (LoginName) WHERE EndedAt IS NULL;
IF INDEXPROPERTY(OBJECT_ID(N'tir.Lease'), N'IX_tir_Lease_Ended', 'IndexID') IS NULL
    CREATE INDEX IX_tir_Lease_Ended ON tir.Lease (EndedAt) WHERE EndedAt IS NOT NULL;
GO

------------------------------------------------------------------------------------------------
-- 4. Helpers (unsigned). tir.Allows is the name half of the target-state rule, shared by every
--    procedure: 1 unless the name is empty, has a leading or trailing space or a control
--    character, is reserved (system, distributor, the broker database itself; by DB_ID, in the
--    server's collation, so MASTER and 'master ' resolve) or matches no allowlist row.
------------------------------------------------------------------------------------------------
CREATE OR ALTER FUNCTION tir.Allows (@Database sysname)
RETURNS TABLE
AS
RETURN
    SELECT CASE
        WHEN @Database IS NULL OR DATALENGTH(@Database) = 0
          OR DATALENGTH(@Database) <> DATALENGTH(LTRIM(RTRIM(@Database)))
          OR @Database COLLATE Latin1_General_BIN2 LIKE N'%[' + NCHAR(1) + N'-' + NCHAR(31) + NCHAR(127) + N']%'
          OR DB_ID(@Database) <= 4 OR DB_ID(@Database) = DB_ID()
          OR EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND is_distributor = 1)
          OR NOT EXISTS (SELECT 1 FROM tir.Allowed AS a
                         WHERE (a.Kind = 'exact' AND a.Name = @Database AND DATALENGTH(a.Name) = DATALENGTH(@Database))
                            OR (a.Kind = 'like' AND @Database COLLATE Latin1_General_BIN2 LIKE a.Name ESCAPE N'\'))
        THEN CAST(0 AS bit) ELSE CAST(1 AS bit) END AS Allowed;
GO

/*
    tir.LegacyMarkers: what in @Database belongs to a per-database (version 1 to 3) install, as a
    list, or NULL when nothing does. The one definition of a legacy marker: tir.BeginLease,
    tir.EndLease, tir.DropLogins, tir.DropExpired, tir.LeasePrincipal, the user tiresias_signer, the
    certificate tiresias_signing, and the msdb job "Tiresias cleanup (<db>)". An adopted database's
    tir.SchemaVersion stub, tir.Lease archive and roles are not markers. Sysadmin only.
*/
CREATE OR ALTER PROCEDURE tir.LegacyMarkers
    @Database sysname,
    @Markers  nvarchar(max) OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50015, N'Only a sysadmin may inspect databases for the broker.', 1;
    DECLARE @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql';
    EXEC @Proc N'SELECT @Markers = STRING_AGG(m.name, N'', '')
        FROM (VALUES (N''tir.BeginLease''), (N''tir.EndLease''), (N''tir.DropLogins''), (N''tir.DropExpired''), (N''tir.LeasePrincipal'')) AS m(name)
        WHERE OBJECT_ID(m.name) IS NOT NULL;
        IF DATABASE_PRINCIPAL_ID(N''tiresias_signer'') IS NOT NULL
            SET @Markers = CONCAT(@Markers + N'', '', N''user tiresias_signer'');
        IF CERT_ID(N''tiresias_signing'') IS NOT NULL
            SET @Markers = CONCAT(@Markers + N'', '', N''certificate tiresias_signing'');',
        N'@Markers nvarchar(max) OUTPUT', @Markers = @Markers OUTPUT;
    IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'Tiresias cleanup (' + @Database + N')')
        SET @Markers = CONCAT(@Markers + N', ', N'job Tiresias cleanup (' + @Database + N')');
END;
GO

------------------------------------------------------------------------------------------------
-- 5. The six signed procedures. Every one granted to the provisioner or tiresias_cleanup starts
--    with the nested-call guard: the broker's calls and job steps run at level 1, while a target's
--    trigger borrowing the provisioner's token (CREATE USER fires it) runs deeper and gets 50013.
------------------------------------------------------------------------------------------------

/*
    tir.DropLogins: kills the sessions of, and drops, the temporary logins of live lease rows, and
    closes each row with @Reason and the number of sessions killed; a row whose login is gone (or
    is no longer the SQL login named and SID'd in the row) is closed missing. Row-driven, each row
    in its own TRY/CATCH. Server DDL only: no target code runs. Not granted to anyone.
      @LeaseId set:  every login of that lease (lease end).
      @LeaseId NULL: every expired login.
*/
CREATE OR ALTER PROCEDURE tir.DropLogins
    @LeaseId varchar(32) = NULL,
    @Reason  varchar(16)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @Row int, @Login sysname, @LoginSid varbinary(85), @Session int, @Killed int, @Sql nvarchar(max);
    DECLARE doomed CURSOR LOCAL STATIC READ_ONLY FOR
        SELECT LeaseKey, LoginName, LoginSid FROM tir.Lease
        WHERE EndedAt IS NULL
          AND ((@LeaseId IS NOT NULL AND LeaseId = @LeaseId) OR (@LeaseId IS NULL AND ExpiresAt <= SYSUTCDATETIME()));
    OPEN doomed;
    FETCH NEXT FROM doomed INTO @Row, @Login, @LoginSid;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY
            SET @Killed = 0;
            DECLARE sessions CURSOR LOCAL FAST_FORWARD FOR
                SELECT session_id FROM sys.dm_exec_sessions WHERE original_security_id = @LoginSid AND session_id <> @@SPID;
            OPEN sessions;
            FETCH NEXT FROM sessions INTO @Session;
            WHILE @@FETCH_STATUS = 0
            BEGIN
                SET @Sql = N'KILL ' + CAST(@Session AS nvarchar(11)) + N';';
                BEGIN TRY
                    EXEC (@Sql);
                    SET @Killed += 1;
                END TRY
                BEGIN CATCH
                    -- The session ended on its own in between.
                END CATCH;
                FETCH NEXT FROM sessions INTO @Session;
            END;
            CLOSE sessions;
            DEALLOCATE sessions;

            IF EXISTS (SELECT 1 FROM sys.server_principals
                       WHERE type = 'S' AND sid = @LoginSid
                         AND name COLLATE Latin1_General_BIN2 = @Login COLLATE Latin1_General_BIN2
                         AND name COLLATE Latin1_General_BIN2 LIKE N'tir[_]%')
            BEGIN
                SET @Sql = N'DROP LOGIN ' + QUOTENAME(@Login) + N';';
                EXEC (@Sql);
                UPDATE tir.Lease SET EndedAt = SYSUTCDATETIME(), EndReason = @Reason, SessionsKilled = @Killed
                WHERE LeaseKey = @Row AND EndedAt IS NULL;
            END
            ELSE
                UPDATE tir.Lease SET EndedAt = SYSUTCDATETIME(), EndReason = 'missing', SessionsKilled = @Killed
                WHERE LeaseKey = @Row AND EndedAt IS NULL;
        END TRY
        BEGIN CATCH
            IF CURSOR_STATUS('local', 'sessions') >= -1
                DEALLOCATE sessions;
            -- Left live: the next run tries again.
        END CATCH;
        FETCH NEXT FROM doomed INTO @Row, @Login, @LoginSid;
    END;
    CLOSE doomed;
    DEALLOCATE doomed;
END;
GO

/*
    tir.BeginLease: creates tir_<leaseId>_<DatabaseKey>_<grant> with a random password, its user in
    @Database in the grant's role, expiring at @ExpiresAt (UTC, at most 10 hours away). The
    password is returned once and stored nowhere but the login's hash. @Database comes last, so a
    version 3 broker's positional call still binds, and then fails with 50012.
*/
CREATE OR ALTER PROCEDURE tir.BeginLease
    @LeaseId   varchar(32),
    @Grant     varchar(16),
    @ExpiresAt datetime2(0),
    @Login     sysname       OUTPUT,
    @Password  nvarchar(128) OUTPUT,
    @Database  sysname       = NULL
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@NESTLEVEL <> 1
        THROW 50013, N'tir.BeginLease must be called directly, not from another module or trigger.', 1;

    IF @LeaseId IS NULL OR LEN(@LeaseId) NOT BETWEEN 8 AND 32
       OR @LeaseId COLLATE Latin1_General_BIN2 LIKE '%[^0-9a-f]%'
        THROW 50001, N'LeaseId must be 8 to 32 lower-case hex digits.', 1;
    DECLARE @Role sysname = CASE @Grant COLLATE Latin1_General_BIN2
        WHEN 'read' THEN N'tir_read'
        WHEN 'write' THEN N'tir_write'
    END;
    IF @Role IS NULL
        THROW 50002, N'Grant must be read or write.', 1;
    DECLARE @Now datetime2(0) = SYSUTCDATETIME();
    IF @ExpiresAt IS NULL OR @ExpiresAt <= @Now OR @ExpiresAt > DATEADD(HOUR, 10, @Now)
        THROW 50003, N'ExpiresAt must be within the next 10 hours (UTC).', 1;
    IF @Database IS NULL
        THROW 50012, N'This is a server install of Tiresias: upgrade the broker, which names the database.', 1;

    -- Target state, before any transaction (the live read may fail and is caught).
    DECLARE @Allowed bit, @Key int, @RowId int, @RowCreated datetime, @TargetSid varbinary(85),
            @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql', @Message nvarchar(2048);
    SELECT @Allowed = Allowed FROM tir.Allows(@Database);
    SELECT @Key = DatabaseKey, @RowId = DatabaseId, @RowCreated = CreateDate
    FROM tir.[Database] WHERE Name = @Database AND DATALENGTH(Name) = DATALENGTH(@Database) AND UnenrolledAt IS NULL;
    IF @Allowed = 1 AND @Key IS NOT NULL
       AND EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND database_id = @RowId AND create_date = @RowCreated AND state = 0)
    BEGIN TRY
        EXEC @Proc N'SELECT @Sid = sid FROM sys.database_principals WHERE name = N''tiresias_broker_signer'';',
            N'@Sid varbinary(85) OUTPUT', @Sid = @TargetSid OUTPUT;
    END TRY
    BEGIN CATCH
        SET @TargetSid = NULL;
    END CATCH;
    IF @TargetSid IS NULL OR NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'tiresias_broker_signer' AND sid = @TargetSid)
    BEGIN
        SET @Message = N'The database ' + @Database + N' is not enrolled with this broker ('
            + CASE WHEN @Allowed = 0 THEN N'not-allowed' WHEN @Key IS NULL THEN N'not-enrolled' ELSE N'broken' END + N').';
        THROW 50011, @Message, 1;
    END;

    SET @Login = N'tir_' + @LeaseId + N'_' + CAST(@Key AS nvarchar(11)) + N'_' + @Grant;
    IF SUSER_ID(@Login) IS NOT NULL OR EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = @Login AND EndedAt IS NULL)
        THROW 50004, N'A login for this lease, database and grant already exists.', 1;

    -- 'Cb!' + 96 hex digits + 'x': upper, symbol, digits and lower, so CHECK_POLICY accepts it.
    SET @Password = N'Cb!' + CONVERT(nvarchar(96), CRYPT_GEN_RANDOM(48), 2) + N'x';

    DECLARE @Sql nvarchar(max);
    BEGIN TRANSACTION;
        SET @Sql = N'CREATE LOGIN ' + QUOTENAME(@Login)
            + N' WITH PASSWORD = ' + QUOTENAME(@Password, N'''')
            + N', CHECK_EXPIRATION = OFF, CHECK_POLICY = ON, DEFAULT_DATABASE = ' + QUOTENAME(@Database) + N';';
        EXEC (@Sql);
        -- A target trigger's ROLLBACK here fails this lease only.
        SET @Sql = N'CREATE USER ' + QUOTENAME(@Login) + N' FOR LOGIN ' + QUOTENAME(@Login) + N'; '
            + N'ALTER ROLE ' + QUOTENAME(@Role) + N' ADD MEMBER ' + QUOTENAME(@Login) + N';';
        EXEC @Proc @Sql;
        INSERT tir.Lease (DatabaseKey, LoginName, LoginSid, LeaseId, GrantName, CreatedAt, ExpiresAt)
        VALUES (@Key, @Login, SUSER_SID(@Login), @LeaseId, @Grant, @Now, @ExpiresAt);
    COMMIT;
END;
GO

/*
    tir.EndLease: drops every temporary login of the lease, in every database, and logs why: ended
    or killed. Server-level only; the target's users are tir.TidyUsers' job, so no tenant trigger
    runs here. Idempotent.
*/
CREATE OR ALTER PROCEDURE tir.EndLease
    @LeaseId varchar(32),
    @Reason  varchar(16) = 'ended'
AS
BEGIN
    SET NOCOUNT ON;
    IF @@NESTLEVEL <> 1
        THROW 50013, N'tir.EndLease must be called directly, not from another module or trigger.', 1;
    IF @LeaseId IS NULL OR LEN(@LeaseId) NOT BETWEEN 8 AND 32
       OR @LeaseId COLLATE Latin1_General_BIN2 LIKE '%[^0-9a-f]%'
        THROW 50001, N'LeaseId must be 8 to 32 lower-case hex digits.', 1;
    IF @Reason IS NULL OR @Reason COLLATE Latin1_General_BIN2 NOT IN ('ended', 'killed')
        THROW 50005, N'Reason must be ended or killed.', 1;
    EXEC tir.DropLogins @LeaseId = @LeaseId, @Reason = @Reason;
END;
GO

/*
    tir.DropExpired: the cleanup job's pass 1, run as tiresias_cleanup. Drops expired logins in every
    database, closes as missing every live row (expired or not) whose login is gone, and purges rows
    that ended more than @RetainDays ago (0 keeps them; above 36500 counts as 36500). Never consults
    the allowlist or enrolment, and runs no target DDL: no tenant can stop it.
*/
CREATE OR ALTER PROCEDURE tir.DropExpired
    @RetainDays int = 90
AS
BEGIN
    SET NOCOUNT ON;
    IF @@NESTLEVEL <> 1
        THROW 50013, N'tir.DropExpired must be called directly, not from another module or trigger.', 1;
    EXEC tir.DropLogins @LeaseId = NULL, @Reason = 'expired';
    UPDATE l SET EndedAt = SYSUTCDATETIME(), EndReason = 'missing'
    FROM tir.Lease AS l
    WHERE l.EndedAt IS NULL
      AND NOT EXISTS (SELECT 1 FROM sys.server_principals AS sp
                      WHERE sp.type = 'S' AND sp.sid = l.LoginSid
                        AND sp.name COLLATE Latin1_General_BIN2 = l.LoginName COLLATE Latin1_General_BIN2);
    IF @RetainDays > 36500
        SET @RetainDays = 36500;
    IF @RetainDays > 0
        DELETE tir.Lease WHERE EndedAt < DATEADD(DAY, -@RetainDays, SYSUTCDATETIME()) AND UserDroppedAt IS NOT NULL;
END;
GO

/*
    tir.TidyUsers: the tidy job's pass 2, run as tiresias_cleanup (and by a sysadmin's enrolment for
    one database, @DatabaseKey). Drops the inert users of closed rows and orphans, one enrolled
    target at a time, with no open transaction: a DDL trigger's ROLLBACK (3609) would undo a
    caller's transaction, so each database's work commits on its own. Per database, in its own
    TRY/CATCH and under a 5 second lock timeout: skip it while a previous run never left it, or
    while it has an enabled DDL trigger (TidySkippedAt; the trigger never fires); otherwise mark
    it entered, drop each tir_%_<key>_read/_write user whose SID has no login and no live lease row,
    and mark it left. An error marks it left too: errors are transient, not a quarantine.
*/
CREATE OR ALTER PROCEDURE tir.TidyUsers
    @DatabaseKey int = NULL
AS
BEGIN
    SET NOCOUNT ON;
    IF @@NESTLEVEL <> 1 AND IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50013, N'tir.TidyUsers must be called directly, not from another module or trigger.', 1;
    IF @@TRANCOUNT <> 0
        THROW 50013, N'tir.TidyUsers must run outside a transaction.', 1;

    DECLARE @Key int, @Name sysname, @RowId int, @RowCreated datetime, @Started datetime2(0), @Done datetime2(0),
            @Proc nvarchar(300), @TargetSid varbinary(85), @Triggers int, @User sysname, @UserSid varbinary(85),
            @ReadPattern nvarchar(64), @WritePattern nvarchar(64),
            @BrokerSid varbinary(85) = (SELECT sid FROM sys.database_principals WHERE name = N'tiresias_broker_signer');
    DECLARE @Users TABLE (Name sysname NOT NULL, Sid varbinary(85) NOT NULL);
    DECLARE targets CURSOR LOCAL STATIC READ_ONLY FOR
        SELECT DatabaseKey, Name, DatabaseId, CreateDate, TidyStartedAt, TidyDoneAt FROM tir.[Database]
        WHERE UnenrolledAt IS NULL AND (@DatabaseKey IS NULL OR DatabaseKey = @DatabaseKey);
    OPEN targets;
    FETCH NEXT FROM targets INTO @Key, @Name, @RowId, @RowCreated, @Started, @Done;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY
            SET LOCK_TIMEOUT 5000;
            SET @TargetSid = NULL;
            SET @Proc = QUOTENAME(@Name) + N'.sys.sp_executesql';
            -- Only an enrolled target: online, the enrolled identity, the certificate's user.
            IF NOT (@Started IS NOT NULL AND @Done IS NULL)
               AND EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Name) AND database_id = @RowId AND create_date = @RowCreated AND state = 0)
            BEGIN
                EXEC @Proc N'SELECT @Sid = sid FROM sys.database_principals WHERE name = N''tiresias_broker_signer'';',
                    N'@Sid varbinary(85) OUTPUT', @Sid = @TargetSid OUTPUT;
                IF @TargetSid = @BrokerSid
                BEGIN
                    EXEC @Proc N'SELECT @Count = COUNT(*) FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0;',
                        N'@Count int OUTPUT', @Count = @Triggers OUTPUT;
                    IF @Triggers > 0
                        UPDATE tir.[Database] SET TidySkippedAt = SYSUTCDATETIME() WHERE DatabaseKey = @Key;
                    ELSE
                    BEGIN
                        UPDATE tir.[Database] SET TidyStartedAt = SYSUTCDATETIME(), TidyDoneAt = NULL WHERE DatabaseKey = @Key;
                        DELETE @Users;
                        SET @ReadPattern = N'tir[_]%[_]' + CAST(@Key AS nvarchar(11)) + N'[_]read';
                        SET @WritePattern = N'tir[_]%[_]' + CAST(@Key AS nvarchar(11)) + N'[_]write';
                        INSERT @Users (Name, Sid)
                        EXEC @Proc N'SELECT name, sid FROM sys.database_principals
                            WHERE type = ''S'' AND (name COLLATE Latin1_General_BIN2 LIKE @Read OR name COLLATE Latin1_General_BIN2 LIKE @Write);',
                            N'@Read nvarchar(64), @Write nvarchar(64)', @Read = @ReadPattern, @Write = @WritePattern;
                        DECLARE users CURSOR LOCAL STATIC READ_ONLY FOR
                            SELECT u.Name, u.Sid FROM @Users AS u
                            WHERE NOT EXISTS (SELECT 1 FROM sys.server_principals AS sp WHERE sp.sid = u.Sid)
                              AND NOT EXISTS (SELECT 1 FROM tir.Lease AS l WHERE l.EndedAt IS NULL AND l.LoginSid = u.Sid);
                        OPEN users;
                        FETCH NEXT FROM users INTO @User, @UserSid;
                        WHILE @@FETCH_STATUS = 0
                        BEGIN
                            DECLARE @Drop nvarchar(max) = N'DROP USER ' + QUOTENAME(@User) + N';';
                            EXEC @Proc @Drop;
                            UPDATE tir.Lease SET UserDroppedAt = SYSUTCDATETIME()
                            WHERE DatabaseKey = @Key AND LoginSid = @UserSid AND UserDroppedAt IS NULL;
                            FETCH NEXT FROM users INTO @User, @UserSid;
                        END;
                        CLOSE users;
                        DEALLOCATE users;
                        -- Rows whose user is already gone (dropped by hand, or never created) count as tidied.
                        UPDATE l SET UserDroppedAt = SYSUTCDATETIME()
                        FROM tir.Lease AS l
                        WHERE l.DatabaseKey = @Key AND l.EndedAt IS NOT NULL AND l.UserDroppedAt IS NULL
                          AND NOT EXISTS (SELECT 1 FROM @Users AS u WHERE u.Sid = l.LoginSid);
                        UPDATE tir.[Database] SET TidyDoneAt = SYSUTCDATETIME(), TidySkippedAt = NULL WHERE DatabaseKey = @Key;
                    END;
                END;
            END;
        END TRY
        BEGIN CATCH
            IF @@TRANCOUNT > 0
                ROLLBACK;
            IF CURSOR_STATUS('local', 'users') >= -1
                DEALLOCATE users;
            UPDATE tir.[Database] SET TidyDoneAt = SYSUTCDATETIME() WHERE DatabaseKey = @Key AND TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL;
        END CATCH;
        FETCH NEXT FROM targets INTO @Key, @Name, @RowId, @RowCreated, @Started, @Done;
    END;
    CLOSE targets;
    DEALLOCATE targets;
    SET LOCK_TIMEOUT -1;
END;
GO

------------------------------------------------------------------------------------------------
-- 6. Allowlist and enrolment: unsigned, sysadmin only. A signature has no rights in a database
--    not yet enrolled, so enrolment runs with the sysadmin's own; which is why it refuses a
--    database with enabled DDL triggers (they would run as the sysadmin) unless @TrustTriggers.
------------------------------------------------------------------------------------------------

/*
    tir.AllowDatabase / tir.DisallowDatabase: the allowlist. 'exact' matches the name exactly
    (case and all); 'like' is T-SQL LIKE, case-sensitive, ESCAPE '\'. A pattern may not start with
    %, _ or [ (too broad), and \ must escape one of % _ [ \. Disallowing stops new leases only.
*/
CREATE OR ALTER PROCEDURE tir.AllowDatabase
    @Kind varchar(5),
    @Name nvarchar(128)
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50017, N'Only a sysadmin may change the allowlist.', 1;
    IF @Kind IS NULL OR @Kind COLLATE Latin1_General_BIN2 NOT IN ('exact', 'like')
        THROW 50017, N'Kind must be exact or like.', 1;
    IF @Name IS NULL OR DATALENGTH(@Name) = 0 OR DATALENGTH(@Name) <> DATALENGTH(LTRIM(RTRIM(@Name)))
       OR @Name COLLATE Latin1_General_BIN2 LIKE N'%[' + NCHAR(1) + N'-' + NCHAR(31) + NCHAR(127) + N']%'
        THROW 50017, N'The name is empty, or has a leading or trailing space or a control character.', 1;
    IF @Kind = 'like'
    BEGIN
        IF LEFT(@Name, 1) COLLATE Latin1_General_BIN2 IN (N'%', N'_', N'[')
            THROW 50017, N'The pattern is too broad: it may not start with %, _ or [.', 1;
        DECLARE @i int = 1, @c nchar(1);
        WHILE @i <= LEN(@Name + N'x') - 1
        BEGIN
            IF SUBSTRING(@Name, @i, 1) COLLATE Latin1_General_BIN2 = N'\'
            BEGIN
                SET @c = SUBSTRING(@Name, @i + 1, 1);
                IF @i = LEN(@Name + N'x') - 1 OR @c COLLATE Latin1_General_BIN2 NOT IN (N'%', N'_', N'[', N'\')
                    THROW 50017, N'In a pattern, \ must escape one of % _ [ \.', 1;
                SET @i += 1;
            END;
            SET @i += 1;
        END;
    END;
    IF NOT EXISTS (SELECT 1 FROM tir.Allowed WHERE Kind = @Kind AND Name = @Name AND DATALENGTH(Name) = DATALENGTH(@Name))
        INSERT tir.Allowed (Kind, Name, AddedAt) VALUES (@Kind, @Name, SYSUTCDATETIME());
END;
GO
CREATE OR ALTER PROCEDURE tir.DisallowDatabase
    @Kind varchar(5),
    @Name nvarchar(128)
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50017, N'Only a sysadmin may change the allowlist.', 1;
    IF @Kind IS NULL OR @Kind COLLATE Latin1_General_BIN2 NOT IN ('exact', 'like') OR @Name IS NULL
        THROW 50017, N'Kind must be exact or like, with a name.', 1;
    DELETE tir.Allowed WHERE Kind = @Kind AND Name = @Name AND DATALENGTH(Name) = DATALENGTH(@Name);
END;
GO

/*
    tir.EnrollCore: enrolment without the legacy-marker check (tir.AdoptDatabase removes the markers
    itself). Builds the roles and their grants, converges the certificate's public key and user to
    the broker's, upserts the tir.[Database] row (a new key when the database's identity changed,
    refused while the old row has live leases), tidies it and clears tidy-blocked. Sysadmin only.
*/
CREATE OR ALTER PROCEDURE tir.EnrollCore
    @Database      sysname,
    @TrustTriggers bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may enrol a database.', 1;
    DECLARE @Message nvarchar(2048), @Allowed bit, @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql', @Triggers nvarchar(max);
    SELECT @Allowed = Allowed FROM tir.Allows(@Database);
    IF @Allowed = 0
    BEGIN
        SET @Message = N'The database ' + ISNULL(@Database, N'(null)') + N' is not allowed: add it with tir.AllowDatabase first (system and broker databases never are).';
        THROW 50011, @Message, 1;
    END;
    IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND state = 0)
    BEGIN
        SET @Message = N'The database ' + @Database + N' does not exist or is not online.';
        THROW 50011, @Message, 1;
    END;
    EXEC @Proc N'SELECT @Names = STRING_AGG(QUOTENAME(name), N'', '') FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0;',
        N'@Names nvarchar(max) OUTPUT', @Names = @Triggers OUTPUT;
    IF @Triggers IS NOT NULL AND ISNULL(@TrustTriggers, 0) = 0
    BEGIN
        SET @Message = LEFT(N'The database ' + @Database + N' has enabled DDL triggers (' + @Triggers + N'), which would run as you. '
            + N'Review them; to go ahead anyway, pass @TrustTriggers = 1.', 2048);
        THROW 50016, @Message, 1;
    END;

    DECLARE @Id int = DB_ID(@Database), @Created datetime = (SELECT create_date FROM sys.databases WHERE database_id = DB_ID(@Database)),
            @Key int, @RowId int, @RowCreated datetime;
    SELECT @Key = DatabaseKey, @RowId = DatabaseId, @RowCreated = CreateDate
    FROM tir.[Database] WHERE Name = @Database AND DATALENGTH(Name) = DATALENGTH(@Database) AND UnenrolledAt IS NULL;
    IF @Key IS NOT NULL AND (@RowId <> @Id OR @RowCreated <> @Created)
       AND EXISTS (SELECT 1 FROM tir.Lease WHERE DatabaseKey = @Key AND EndedAt IS NULL)
    BEGIN
        SET @Message = N'The database ' + @Database + N' changed since it was enrolled and its old enrolment still has live leases; wait for them to end.';
        THROW 50011, @Message, 1;
    END;

    -- Roles and grants, as the per-database setup gave them: data access on application schemas, no DDL.
    EXEC @Proc N'
        IF DATABASE_PRINCIPAL_ID(N''tir_read'') IS NULL CREATE ROLE tir_read AUTHORIZATION dbo;
        IF DATABASE_PRINCIPAL_ID(N''tir_write'') IS NULL CREATE ROLE tir_write AUTHORIZATION dbo;
        IF IS_ROLEMEMBER(N''db_datareader'', N''tir_read'') = 1 ALTER ROLE db_datareader DROP MEMBER tir_read;
        IF IS_ROLEMEMBER(N''db_datareader'', N''tir_write'') = 1 ALTER ROLE db_datareader DROP MEMBER tir_write;
        IF IS_ROLEMEMBER(N''db_datawriter'', N''tir_write'') = 1 ALTER ROLE db_datawriter DROP MEMBER tir_write;
        IF SCHEMA_ID(N''tir'') IS NOT NULL DENY SELECT, INSERT, UPDATE, DELETE ON SCHEMA::tir TO tir_read, tir_write;
        DECLARE @Schema sysname, @Grant nvarchar(max);
        DECLARE app_schemas CURSOR LOCAL FAST_FORWARD FOR
            SELECT s.name FROM sys.schemas AS s
            WHERE s.name = N''dbo'' OR (s.name NOT IN (N''tir'', N''sys'', N''INFORMATION_SCHEMA'', N''guest'')
                AND EXISTS (SELECT 1 FROM sys.objects AS o WHERE o.schema_id = s.schema_id AND o.type IN (''U'', ''V'') AND o.is_ms_shipped = 0));
        OPEN app_schemas;
        FETCH NEXT FROM app_schemas INTO @Schema;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @Grant = N''GRANT SELECT ON SCHEMA::'' + QUOTENAME(@Schema) + N'' TO tir_read;''
                + N''GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::'' + QUOTENAME(@Schema) + N'' TO tir_write;'';
            EXEC (@Grant);
            FETCH NEXT FROM app_schemas INTO @Schema;
        END;
        CLOSE app_schemas;
        DEALLOCATE app_schemas;';

    -- The certificate's public key and its user: the in-target half of the signature's rights.
    -- A principal made from a certificate has a SID ending in its thumbprint, so the broker's own
    -- user names the SID the target's must have.
    DECLARE @Encoded varbinary(max) = CERTENCODED(CERT_ID(N'tiresias_broker_signing')),
            @Thumbprint varbinary(32) = (SELECT thumbprint FROM sys.certificates WHERE name = N'tiresias_broker_signing'),
            @Signer varbinary(85) = (SELECT sid FROM sys.database_principals WHERE name = N'tiresias_broker_signer'),
            @KeyType char(2);
    IF @Signer IS NULL
        THROW 50015, N'The broker database has no tiresias_broker_signer user: run 01-tiresias-broker.sql again.', 1;
    EXEC @Proc N'
        DECLARE @Sql nvarchar(max), @User sysname;
        -- A certificate of that name with another key: its users, whatever their names, then it.
        IF EXISTS (SELECT 1 FROM sys.certificates WHERE name = N''tiresias_broker_signing'' AND thumbprint <> @Thumbprint)
        BEGIN
            SELECT @Sql = CONCAT(@Sql, N''DROP USER '' + QUOTENAME(p.name) + N'';'')
            FROM sys.database_principals AS p JOIN sys.certificates AS c ON c.name = N''tiresias_broker_signing''
            WHERE p.type = ''C'' AND SUBSTRING(p.sid, DATALENGTH(p.sid) - 19, 20) = c.thumbprint;
            IF @Sql IS NOT NULL EXEC (@Sql);
            DROP CERTIFICATE tiresias_broker_signing;
        END;
        IF CERT_ID(N''tiresias_broker_signing'') IS NULL
        BEGIN
            DECLARE @Create nvarchar(max) = N''CREATE CERTIFICATE tiresias_broker_signing AUTHORIZATION dbo FROM BINARY = '' + CONVERT(nvarchar(max), @Encoded, 1) + N'';'';
            EXEC (@Create);
        END;
        -- Any other user by that name (one made by hand, or from another certificate) goes; the
        -- certificate''s user, if renamed, takes the name back.
        IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N''tiresias_broker_signer'' AND sid <> @Signer)
            DROP USER tiresias_broker_signer;
        SELECT @User = name FROM sys.database_principals WHERE sid = @Signer;
        IF @User IS NULL
            CREATE USER tiresias_broker_signer FROM CERTIFICATE tiresias_broker_signing;
        ELSE IF @User COLLATE Latin1_General_BIN2 <> N''tiresias_broker_signer''
        BEGIN
            SET @Sql = N''ALTER USER '' + QUOTENAME(@User) + N'' WITH NAME = tiresias_broker_signer;'';
            EXEC (@Sql);
        END;
        GRANT ALTER ANY USER TO tiresias_broker_signer;
        GRANT ALTER ON ROLE::tir_read TO tiresias_broker_signer;
        GRANT ALTER ON ROLE::tir_write TO tiresias_broker_signer;
        -- Without it, a signed procedure sees no DDL trigger in sys.triggers (the trigger still fires).
        GRANT VIEW DEFINITION TO tiresias_broker_signer;
        SELECT @KeyType = pvt_key_encryption_type FROM sys.certificates WHERE name = N''tiresias_broker_signing'';',
        N'@Encoded varbinary(max), @Thumbprint varbinary(32), @Signer varbinary(85), @KeyType char(2) OUTPUT',
        @Encoded = @Encoded, @Thumbprint = @Thumbprint, @Signer = @Signer, @KeyType = @KeyType OUTPUT;
    IF @KeyType <> 'NA'
    BEGIN
        SET @Message = N'The database ' + @Database + N' holds a tiresias_broker_signing certificate with a private key; drop it and enrol again.';
        THROW 50011, @Message, 1;
    END;

    IF @Key IS NOT NULL AND (@RowId <> @Id OR @RowCreated <> @Created)
    BEGIN
        UPDATE tir.[Database] SET UnenrolledAt = SYSUTCDATETIME() WHERE DatabaseKey = @Key;
        SET @Key = NULL;
    END;
    IF @Key IS NULL
    BEGIN
        INSERT tir.[Database] (Name, DatabaseId, CreateDate, Version, EnrolledAt) VALUES (@Database, @Id, @Created, 4, SYSUTCDATETIME());
        SET @Key = SCOPE_IDENTITY();
    END
    ELSE
        UPDATE tir.[Database] SET Version = 4, TidyStartedAt = NULL, TidyDoneAt = NULL, TidySkippedAt = NULL WHERE DatabaseKey = @Key;

    IF @Triggers IS NULL
        EXEC tir.TidyUsers @DatabaseKey = @Key;
    UPDATE tir.[Database] SET TidyStartedAt = NULL, TidyDoneAt = NULL, TidySkippedAt = NULL WHERE DatabaseKey = @Key;
END;
GO

/*
    tir.EnrollDatabase: enrols an allowed database. Refuses (50014) a database holding a per-database
    install's markers (adopt it instead), and (50016) one with enabled DDL triggers unless
    @TrustTriggers = 1. Re-enrolling an enrolled database converges it and clears tidy-blocked.
*/
CREATE OR ALTER PROCEDURE tir.EnrollDatabase
    @Database      sysname,
    @TrustTriggers bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may enrol a database.', 1;
    DECLARE @Markers nvarchar(max), @Message nvarchar(2048);
    IF EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND state = 0)
        EXEC tir.LegacyMarkers @Database = @Database, @Markers = @Markers OUTPUT;
    IF @Markers IS NOT NULL
    BEGIN
        SET @Message = LEFT(N'The database ' + @Database + N' has a per-database Tiresias install (' + @Markers + N'); adopt it first: EXEC tir.AdoptDatabase.', 2048);
        THROW 50014, @Message, 1;
    END;
    EXEC tir.EnrollCore @Database = @Database, @TrustTriggers = @TrustTriggers;
END;
GO

/*
    tir.EnrollAllowed: enrols every online, allowed, not yet enrolled database; returns those it
    skipped (a per-database install, or DDL triggers without @TrustTriggers) and why.
*/
CREATE OR ALTER PROCEDURE tir.EnrollAllowed
    @TrustTriggers bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may enrol a database.', 1;
    DECLARE @Skipped TABLE (Name sysname NOT NULL, Reason nvarchar(2048) NOT NULL);
    DECLARE @Name sysname;
    DECLARE candidates CURSOR LOCAL STATIC READ_ONLY FOR
        SELECT d.name FROM sys.databases AS d
        CROSS APPLY tir.Allows(d.name) AS a
        WHERE d.state = 0 AND a.Allowed = 1
          AND NOT EXISTS (SELECT 1 FROM tir.[Database] AS e WHERE e.Name = d.name COLLATE Latin1_General_BIN2 AND DATALENGTH(e.Name) = DATALENGTH(d.name) AND e.UnenrolledAt IS NULL);
    OPEN candidates;
    FETCH NEXT FROM candidates INTO @Name;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY
            EXEC tir.EnrollDatabase @Database = @Name, @TrustTriggers = @TrustTriggers;
        END TRY
        BEGIN CATCH
            IF ERROR_NUMBER() NOT IN (50014, 50016)
                THROW;
            INSERT @Skipped VALUES (@Name, ERROR_MESSAGE());
        END CATCH;
        FETCH NEXT FROM candidates INTO @Name;
    END;
    CLOSE candidates;
    DEALLOCATE candidates;
    SELECT Name, Reason FROM @Skipped ORDER BY Name;
END;
GO

/*
    tir.UnenrollDatabase: refused while the database has live leases. When it is still the enrolled
    database (online, same identity): the DDL-trigger rule as for enrolment, tidy, then drop the
    certificate's user and public key. Otherwise (dropped, offline, replaced) touches no target.
    Either way the row is kept, closed with UnenrolledAt, for the lease log.
*/
CREATE OR ALTER PROCEDURE tir.UnenrollDatabase
    @Database      sysname,
    @TrustTriggers bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may unenrol a database.', 1;
    DECLARE @Key int, @RowId int, @RowCreated datetime, @Message nvarchar(2048), @Triggers nvarchar(max),
            @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql';
    SELECT @Key = DatabaseKey, @RowId = DatabaseId, @RowCreated = CreateDate
    FROM tir.[Database] WHERE Name = @Database AND DATALENGTH(Name) = DATALENGTH(@Database) AND UnenrolledAt IS NULL;
    IF @Key IS NULL
        RETURN;
    IF EXISTS (SELECT 1 FROM tir.Lease WHERE DatabaseKey = @Key AND EndedAt IS NULL)
    BEGIN
        SET @Message = N'The database ' + @Database + N' has live leases; wait for them to end.';
        THROW 50011, @Message, 1;
    END;
    IF EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND database_id = @RowId AND create_date = @RowCreated AND state = 0)
    BEGIN
        EXEC @Proc N'SELECT @Names = STRING_AGG(QUOTENAME(name), N'', '') FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0;',
            N'@Names nvarchar(max) OUTPUT', @Names = @Triggers OUTPUT;
        IF @Triggers IS NOT NULL AND ISNULL(@TrustTriggers, 0) = 0
        BEGIN
            SET @Message = LEFT(N'The database ' + @Database + N' has enabled DDL triggers (' + @Triggers + N'), which would run as you. '
                + N'Review them; to go ahead anyway, pass @TrustTriggers = 1.', 2048);
            THROW 50016, @Message, 1;
        END;
        IF @Triggers IS NULL
        BEGIN
            UPDATE tir.[Database] SET TidyStartedAt = NULL, TidyDoneAt = NULL WHERE DatabaseKey = @Key;
            EXEC tir.TidyUsers @DatabaseKey = @Key;
        END;
        EXEC @Proc N'
            IF DATABASE_PRINCIPAL_ID(N''tiresias_broker_signer'') IS NOT NULL DROP USER tiresias_broker_signer;
            IF CERT_ID(N''tiresias_broker_signing'') IS NOT NULL DROP CERTIFICATE tiresias_broker_signing;';
    END;
    UPDATE tir.[Database] SET UnenrolledAt = SYSUTCDATETIME() WHERE DatabaseKey = @Key;
END;
GO

/*
    tir.AdoptDatabase: moves a per-database install (versions 1 to 3) to this broker. Every step
    checks before it acts, so a re-run after any crash converges; a legacy marker survives until
    the last step, so a half-adopted database still reads as one to adopt.
      1. Guard: sysadmin, an existing, allowed, non-reserved database; the DDL-trigger rule.
      2. Freeze, in one transaction: tir.SchemaVersion becomes an unsigned stub answering 0 (granted
         to the provisioner, which version 1 never was), and tir.BeginLease goes. Old and new
         brokers then refuse the database with 409 before they would begin a lease.
      3. Delete the job Tiresias cleanup (<db>), before the drain, so it can't race it.
      4. Drain: every temporary login of the old install (a tir_<hex>_<read|write> SQL login whose
         default database is this one, with a same-name, same-SID user in tir_read/tir_write):
         kill its sessions, drop the login and the user. Version 3's live rows are closed killed.
      5. Drop tir.EndLease, tir.DropLogins, tir.DropExpired and tir.LeasePrincipal. tir.Lease stays
         as the archive, the roles stay and are reused.
      6. Enrol (tir.EnrollCore).
      7. Drop the user tiresias_signer and the certificate tiresias_signing: the last markers.
    Then tir.DropLegacyMaster, once no database holds a marker.
*/
CREATE OR ALTER PROCEDURE tir.AdoptDatabase
    @Database      sysname,
    @TrustTriggers bit = 0
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may adopt a database.', 1;
    DECLARE @Message nvarchar(2048), @Allowed bit, @Triggers nvarchar(max), @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql';
    -- 1. Guard.
    SELECT @Allowed = Allowed FROM tir.Allows(@Database);
    IF @Allowed = 0
    BEGIN
        SET @Message = N'The database ' + ISNULL(@Database, N'(null)') + N' is not allowed: add it with tir.AllowDatabase first (system and broker databases never are).';
        THROW 50011, @Message, 1;
    END;
    IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND state = 0)
    BEGIN
        SET @Message = N'The database ' + @Database + N' does not exist or is not online.';
        THROW 50011, @Message, 1;
    END;
    EXEC @Proc N'SELECT @Names = STRING_AGG(QUOTENAME(name), N'', '') FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0;',
        N'@Names nvarchar(max) OUTPUT', @Names = @Triggers OUTPUT;
    IF @Triggers IS NOT NULL AND ISNULL(@TrustTriggers, 0) = 0
    BEGIN
        SET @Message = LEFT(N'The database ' + @Database + N' has enabled DDL triggers (' + @Triggers + N'), which would run as you. '
            + N'Review them; to go ahead anyway, pass @TrustTriggers = 1.', 2048);
        THROW 50016, @Message, 1;
    END;

    -- 2. Freeze.
    DECLARE @Frozen bit;
    EXEC @Proc N'SET @Frozen = CASE WHEN OBJECT_ID(N''tir.BeginLease'') IS NULL THEN 1 ELSE 0 END;', N'@Frozen bit OUTPUT', @Frozen = @Frozen OUTPUT;
    IF @Frozen = 0
    BEGIN
        SET XACT_ABORT ON;
        BEGIN TRANSACTION;
            EXEC @Proc N'CREATE OR ALTER PROCEDURE tir.SchemaVersion
    @Version    int         OUTPUT,
    @Signatures varchar(16) = NULL OUTPUT
AS
BEGIN
    -- Adopted by a Tiresias broker database: this database is served from there. 0 makes old brokers refuse it.
    SET NOCOUNT ON;
    SET @Version = 0;
END;';
            EXEC @Proc N'IF DATABASE_PRINCIPAL_ID(N''tiresias_provisioner'') IS NOT NULL GRANT EXECUTE ON OBJECT::tir.SchemaVersion TO tiresias_provisioner;';
            EXEC @Proc N'DROP PROCEDURE tir.BeginLease;';
        COMMIT;
        SET XACT_ABORT OFF;
    END;

    -- 3. The legacy cleanup job.
    DECLARE @Job sysname = N'Tiresias cleanup (' + @Database + N')';
    IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = @Job)
        EXEC msdb.dbo.sp_delete_job @job_name = @Job, @delete_unused_schedule = 1;

    -- 4. Drain, with no open transaction.
    DECLARE @Logins TABLE (Name sysname NOT NULL, Sid varbinary(85) NOT NULL);
    INSERT @Logins (Name, Sid)
    EXEC @Proc N'SELECT sp.name COLLATE DATABASE_DEFAULT, sp.sid
        FROM sys.database_role_members AS m
        JOIN sys.database_principals AS r ON r.principal_id = m.role_principal_id
        JOIN sys.database_principals AS u ON u.principal_id = m.member_principal_id
        JOIN sys.server_principals AS sp ON sp.sid = u.sid AND sp.name COLLATE DATABASE_DEFAULT = u.name
        CROSS APPLY (VALUES (PARSENAME(REPLACE(sp.name, N''_'', N''.''), 2))) AS id(LeaseId)
        WHERE sp.type = ''S'' AND u.type = ''S'' AND sp.default_database_name COLLATE DATABASE_DEFAULT = DB_NAME()
          AND r.name IN (N''tir_read'', N''tir_write'')
          AND LEN(id.LeaseId) BETWEEN 8 AND 32 AND id.LeaseId COLLATE Latin1_General_BIN2 NOT LIKE N''%[^0-9a-f]%''
          AND sp.name COLLATE Latin1_General_BIN2 = N''tir_'' + id.LeaseId + SUBSTRING(r.name, 4, 16);';
    DECLARE @Login sysname, @Sid varbinary(85), @Session int, @Killed int, @Sql nvarchar(max), @LogKept bit;
    EXEC @Proc N'SET @Kept = CASE WHEN COL_LENGTH(N''tir.Lease'', N''EndedAt'') IS NULL THEN 0 ELSE 1 END;', N'@Kept bit OUTPUT', @Kept = @LogKept OUTPUT;
    DECLARE drained CURSOR LOCAL STATIC READ_ONLY FOR SELECT Name, Sid FROM @Logins;
    OPEN drained;
    FETCH NEXT FROM drained INTO @Login, @Sid;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @Killed = 0;
        DECLARE sessions CURSOR LOCAL FAST_FORWARD FOR
            SELECT session_id FROM sys.dm_exec_sessions WHERE original_security_id = @Sid AND session_id <> @@SPID;
        OPEN sessions;
        FETCH NEXT FROM sessions INTO @Session;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @Sql = N'KILL ' + CAST(@Session AS nvarchar(11)) + N';';
            BEGIN TRY
                EXEC (@Sql);
                SET @Killed += 1;
            END TRY
            BEGIN CATCH
            END CATCH;
            FETCH NEXT FROM sessions INTO @Session;
        END;
        CLOSE sessions;
        DEALLOCATE sessions;
        SET @Sql = N'DROP LOGIN ' + QUOTENAME(@Login) + N';';
        EXEC (@Sql);
        SET @Sql = N'DROP USER ' + QUOTENAME(@Login) + N';';
        EXEC @Proc @Sql;
        IF @LogKept = 1
            EXEC @Proc N'UPDATE tir.Lease SET EndedAt = SYSUTCDATETIME(), EndReason = ''killed'', SessionsKilled = @Killed
                WHERE LoginName = @Login AND LoginSid = @Sid AND EndedAt IS NULL;',
                N'@Login sysname, @Sid varbinary(85), @Killed int', @Login = @Login, @Sid = @Sid, @Killed = @Killed;
        FETCH NEXT FROM drained INTO @Login, @Sid;
    END;
    CLOSE drained;
    DEALLOCATE drained;
    IF @LogKept = 1
        EXEC @Proc N'UPDATE tir.Lease SET EndedAt = SYSUTCDATETIME(), EndReason = ''missing'' WHERE EndedAt IS NULL;';

    -- 5. The per-database procedures.
    EXEC @Proc N'
        DROP PROCEDURE IF EXISTS tir.EndLease;
        DROP PROCEDURE IF EXISTS tir.DropLogins;
        DROP PROCEDURE IF EXISTS tir.DropExpired;
        DROP VIEW IF EXISTS tir.LeasePrincipal;';

    -- 6. Enrol.
    EXEC tir.EnrollCore @Database = @Database, @TrustTriggers = @TrustTriggers;

    -- 7. The last markers: any signature left by the old certificate, its user, the certificate.
    EXEC @Proc N'
        DECLARE @Object nvarchar(600), @Drop nvarchar(max);
        DECLARE signed CURSOR LOCAL STATIC READ_ONLY FOR
            SELECT QUOTENAME(OBJECT_SCHEMA_NAME(p.major_id)) + N''.'' + QUOTENAME(OBJECT_NAME(p.major_id))
            FROM sys.crypt_properties AS p JOIN sys.certificates AS c ON c.thumbprint = p.thumbprint
            WHERE c.name = N''tiresias_signing'' AND p.class = 1;
        OPEN signed;
        FETCH NEXT FROM signed INTO @Object;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @Drop = N''DROP SIGNATURE FROM '' + @Object + N'' BY CERTIFICATE tiresias_signing;'';
            EXEC (@Drop);
            FETCH NEXT FROM signed INTO @Object;
        END;
        CLOSE signed;
        DEALLOCATE signed;
        IF DATABASE_PRINCIPAL_ID(N''tiresias_signer'') IS NOT NULL DROP USER tiresias_signer;
        IF CERT_ID(N''tiresias_signing'') IS NOT NULL DROP CERTIFICATE tiresias_signing;';
END;
GO

/*
    tir.DropLegacyMaster: drops master's tiresias_signer login and tiresias_signing certificate,
    left by per-database installs, once no online database holds a legacy marker and none is
    unreadable (an offline version 3 database would break when brought back). Otherwise it
    changes nothing and says why.
*/
CREATE OR ALTER PROCEDURE tir.DropLegacyMaster
AS
BEGIN
    SET NOCOUNT ON;
    IF IS_SRVROLEMEMBER(N'sysadmin') <> 1
        THROW 50011, N'Only a sysadmin may drop the legacy master objects.', 1;
    IF EXISTS (SELECT 1 FROM sys.databases WHERE database_id > 4 AND (state <> 0 OR HAS_DBACCESS(name) = 0))
    BEGIN
        PRINT N'Kept master''s tiresias_signer: a database is not readable, and might hold a per-database install.';
        RETURN;
    END;
    DECLARE @Name sysname, @Markers nvarchar(max), @Found bit = 0;
    -- The broker database's own procedures share the legacy names; it is never a per-database install.
    DECLARE dbs CURSOR LOCAL STATIC READ_ONLY FOR SELECT name FROM sys.databases WHERE database_id > 4 AND database_id <> DB_ID();
    OPEN dbs;
    FETCH NEXT FROM dbs INTO @Name;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @Markers = NULL;
        EXEC tir.LegacyMarkers @Database = @Name, @Markers = @Markers OUTPUT;
        IF @Markers IS NOT NULL
            SET @Found = 1;
        FETCH NEXT FROM dbs INTO @Name;
    END;
    CLOSE dbs;
    DEALLOCATE dbs;
    IF @Found = 1
    BEGIN
        PRINT N'Kept master''s tiresias_signer: a database still has a per-database install.';
        RETURN;
    END;
    EXEC master.sys.sp_executesql N'
        IF SUSER_ID(N''tiresias_signer'') IS NOT NULL DROP LOGIN tiresias_signer;
        IF CERT_ID(N''tiresias_signing'') IS NOT NULL DROP CERTIFICATE tiresias_signing;';
END;
GO

------------------------------------------------------------------------------------------------
-- 7. Principals. The certificate's user holds what the signed procedures need here; the
--    provisioner and the cleanup login hold EXECUTE on their entry points and nothing else.
------------------------------------------------------------------------------------------------
IF DATABASE_PRINCIPAL_ID(N'tiresias_broker_signer') IS NULL
    CREATE USER tiresias_broker_signer FROM CERTIFICATE tiresias_broker_signing;
-- For tir.SchemaVersion's signature check: lets the signed procedure see the signatures.
GRANT VIEW DEFINITION ON SCHEMA::tir TO tiresias_broker_signer;
GO
USE master;
GO
-- Created only if missing: an existing provisioner keeps its password (other vaults hold it).
IF SUSER_ID(N'tiresias_provisioner') IS NULL
    CREATE LOGIN tiresias_provisioner
        WITH PASSWORD = N'$(ProvisionerPassword)', CHECK_EXPIRATION = OFF, CHECK_POLICY = ON,
             DEFAULT_DATABASE = [$(BrokerDatabase)];
ALTER LOGIN tiresias_provisioner WITH DEFAULT_DATABASE = [$(BrokerDatabase)];
-- The jobs' owner. Never disabled (SQL Agent fails a disabled owner's steps), never expiring; its
-- password is random and discarded: nobody signs in as it.
IF SUSER_ID(N'tiresias_cleanup') IS NULL
BEGIN
    DECLARE @Cleanup nvarchar(max) = N'CREATE LOGIN tiresias_cleanup WITH PASSWORD = '
        + QUOTENAME(N'Cl!' + CONVERT(nvarchar(96), CRYPT_GEN_RANDOM(48), 2) + N'x', N'''')
        + N', CHECK_EXPIRATION = OFF, CHECK_POLICY = ON, DEFAULT_DATABASE = [$(BrokerDatabase)];';
    EXEC (@Cleanup);
END;
ALTER LOGIN tiresias_cleanup ENABLE;
ALTER LOGIN tiresias_cleanup WITH CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = [$(BrokerDatabase)];
GO
-- The certificate's public key and the login the server rights hang on.
DECLARE @Encoded varbinary(max);
DECLARE @Thumbprint varbinary(32) = (SELECT thumbprint FROM [$(BrokerDatabase)].sys.certificates WHERE name = N'tiresias_broker_signing');
EXEC [$(BrokerDatabase)].sys.sp_executesql N'SELECT @Encoded = CERTENCODED(CERT_ID(N''tiresias_broker_signing''));', N'@Encoded varbinary(max) OUTPUT', @Encoded = @Encoded OUTPUT;
IF CERT_ID(N'tiresias_broker_signing') IS NOT NULL
   AND (SELECT thumbprint FROM sys.certificates WHERE name = N'tiresias_broker_signing') <> @Thumbprint
    THROW 50010, N'master holds another tiresias_broker_signing certificate (another broker database, or an old key): drop it and the login tiresias_broker_signer, then run again.', 1;
IF CERT_ID(N'tiresias_broker_signing') IS NULL
BEGIN
    DECLARE @Create nvarchar(max) = N'CREATE CERTIFICATE tiresias_broker_signing FROM BINARY = ' + CONVERT(nvarchar(max), @Encoded, 1) + N';';
    EXEC (@Create);
END;
IF SUSER_ID(N'tiresias_broker_signer') IS NULL
    CREATE LOGIN tiresias_broker_signer FROM CERTIFICATE tiresias_broker_signing;
GRANT ALTER ANY LOGIN TO tiresias_broker_signer;
GRANT ALTER ANY CONNECTION TO tiresias_broker_signer;
GRANT VIEW SERVER STATE TO tiresias_broker_signer;
GRANT VIEW ANY DATABASE TO tiresias_broker_signer;
GO
USE [$(BrokerDatabase)];
GO
IF DATABASE_PRINCIPAL_ID(N'tiresias_provisioner') IS NULL
    CREATE USER tiresias_provisioner FOR LOGIN tiresias_provisioner;
IF DATABASE_PRINCIPAL_ID(N'tiresias_cleanup') IS NULL
    CREATE USER tiresias_cleanup FOR LOGIN tiresias_cleanup;
GRANT EXECUTE ON OBJECT::tir.BeginLease TO tiresias_provisioner;
GRANT EXECUTE ON OBJECT::tir.EndLease TO tiresias_provisioner;
GRANT EXECUTE ON OBJECT::tir.DropExpired TO tiresias_cleanup;
GRANT EXECUTE ON OBJECT::tir.TidyUsers TO tiresias_cleanup;
GO

------------------------------------------------------------------------------------------------
-- 8. The schema version, stamped last, then the signatures. CREATE OR ALTER drops a module's
--    signature, so every run signs again; an edited procedure has none, and none of the rights.
--    @Database NULL (a broker before version 4): @Version 0, which such a broker refuses (409).
--    @Database given: @Target is its state (enrolled, not-enrolled, not-allowed, broken), and
--    @Version min(4, the target's enrolment version) when enrolled, else 0. @Signatures covers
--    the six signed procedures and master's login, never the target; @TargetSignature (intact,
--    missing, mismatch) and @TidyBlocked describe the target's live enrolment row, NULL without one.
------------------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE tir.SchemaVersion
    @Version         int         OUTPUT,
    @Signatures      varchar(16) = NULL OUTPUT,
    @Database        sysname     = NULL,
    @Mode            varchar(16) = NULL OUTPUT,
    @BrokerVersion   int         = NULL OUTPUT,
    @Target          varchar(16) = NULL OUTPUT,
    @TargetVersion   int         = NULL OUTPUT,
    @TargetSignature varchar(16) = NULL OUTPUT,
    @TidyBlocked     bit         = NULL OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @BrokerVersion = 4;
    IF @@NESTLEVEL <> 1
        THROW 50013, N'tir.SchemaVersion must be called directly, not from another module or trigger.', 1;
    SET @Mode = 'server';
    SET @Version = 0;
    SET @Target = NULL;
    SET @TargetVersion = NULL;
    SET @TargetSignature = NULL;
    SET @TidyBlocked = NULL;

    -- A principal made from a certificate has a SID that ends in the certificate's thumbprint.
    DECLARE @Signer varbinary(85) = (SELECT sid FROM sys.database_principals WHERE name = N'tiresias_broker_signer');
    DECLARE @Thumbprint varbinary(20) = SUBSTRING(@Signer, DATALENGTH(@Signer) - 19, 20);
    IF @Thumbprint IS NULL OR EXISTS (
        SELECT 1 FROM (VALUES (N'tir.BeginLease'), (N'tir.EndLease'), (N'tir.DropExpired'), (N'tir.DropLogins'),
                              (N'tir.TidyUsers'), (N'tir.SchemaVersion')) AS m(name)
        WHERE NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS c
                          WHERE c.class = 1 AND c.major_id = OBJECT_ID(m.name) AND c.thumbprint = @Thumbprint))
        SET @Signatures = 'missing';
    ELSE IF ISNULL(SUSER_SID(N'tiresias_broker_signer'), 0x) <> @Signer
        SET @Signatures = 'mismatch';
    ELSE
        SET @Signatures = 'intact';

    IF @Database IS NULL
        RETURN;

    DECLARE @Allowed bit, @Key int, @RowId int, @RowCreated datetime, @RowVersion int, @Blocked bit, @Online bit = 0,
            @TargetSid varbinary(85), @Read bit = 0, @Proc nvarchar(300) = QUOTENAME(@Database) + N'.sys.sp_executesql';
    SELECT @Allowed = Allowed FROM tir.Allows(@Database);
    SELECT @Key = DatabaseKey, @RowId = DatabaseId, @RowCreated = CreateDate, @RowVersion = Version,
           @Blocked = CASE WHEN (TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL) OR TidySkippedAt IS NOT NULL THEN 1 ELSE 0 END
    FROM tir.[Database] WHERE Name = @Database AND DATALENGTH(Name) = DATALENGTH(@Database) AND UnenrolledAt IS NULL;
    IF @Key IS NOT NULL
    BEGIN
        IF EXISTS (SELECT 1 FROM sys.databases WHERE database_id = DB_ID(@Database) AND database_id = @RowId AND create_date = @RowCreated AND state = 0)
            SET @Online = 1;
        IF DB_ID(@Database) IS NOT NULL
        BEGIN TRY
            EXEC @Proc N'SELECT @Sid = sid FROM sys.database_principals WHERE name = N''tiresias_broker_signer'';',
                N'@Sid varbinary(85) OUTPUT', @Sid = @TargetSid OUTPUT;
            SET @Read = 1;
        END TRY
        BEGIN CATCH
            SET @TargetSid = NULL;
        END CATCH;
        SET @TargetSignature = CASE WHEN @TargetSid IS NULL THEN 'missing' WHEN @TargetSid = @Signer THEN 'intact' ELSE 'mismatch' END;
        SET @TidyBlocked = @Blocked;
    END;
    SET @Target = CASE WHEN @Allowed = 0 THEN 'not-allowed'
                       WHEN @Key IS NULL THEN 'not-enrolled'
                       WHEN @Online = 1 AND @TargetSid = @Signer THEN 'enrolled'
                       ELSE 'broken' END;
    IF @Target = 'enrolled'
    BEGIN
        SET @TargetVersion = @RowVersion;
        SET @Version = CASE WHEN @RowVersion < @BrokerVersion THEN @RowVersion ELSE @BrokerVersion END;
    END;
END;
GO
-- Re-sign the six. Each ADD SIGNATURE only where the current body carries none.
DECLARE @Name sysname, @Sign nvarchar(max);
DECLARE six CURSOR LOCAL FAST_FORWARD FOR
    SELECT name FROM (VALUES (N'tir.BeginLease'), (N'tir.EndLease'), (N'tir.DropExpired'), (N'tir.DropLogins'),
                             (N'tir.TidyUsers'), (N'tir.SchemaVersion')) AS m(name)
    WHERE NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS c JOIN sys.certificates AS k ON k.thumbprint = c.thumbprint
                      WHERE c.class = 1 AND c.major_id = OBJECT_ID(m.name) AND k.name = N'tiresias_broker_signing');
OPEN six;
FETCH NEXT FROM six INTO @Name;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @Sign = N'ADD SIGNATURE TO ' + @Name + N' BY CERTIFICATE tiresias_broker_signing;';
    EXEC (@Sign);
    FETCH NEXT FROM six INTO @Name;
END;
CLOSE six;
DEALLOCATE six;
GRANT EXECUTE ON OBJECT::tir.SchemaVersion TO tiresias_provisioner;
GO
PRINT N'Tiresias broker ready in $(BrokerDatabase). Next: tir.AllowDatabase and tir.EnrollDatabase per target, then 02-tiresias-cleanup-job.sql.';
GO
