-- Server mode across several targets, in a LocalDB instance of its own: target states and
-- refusals, leases into several databases under one lease id, broken enrolments, each signed
-- procedure's signature, a hostile tenant, the cleanup and tidy passes, re-enrolment, and what an
-- older broker's calls get. Run by Test-SqlPermissions.ps1, which then pins the probe chain's
-- error numbers against OldV1, OldV2 and OldV3 through SqlClient, as the broker calls them.
:on error exit
CREATE DATABASE [$(BrokerDatabase)] ON (NAME = 'broker', FILENAME = '$(TiresiasSqlTestDirectory)\broker.mdf')
    LOG ON (NAME = 'broker_log', FILENAME = '$(TiresiasSqlTestDirectory)\broker.ldf');
CREATE DATABASE [Ten'ant]]A] ON (NAME = 'tenanta', FILENAME = '$(TiresiasSqlTestDirectory)\tenanta.mdf')
    LOG ON (NAME = 'tenanta_log', FILENAME = '$(TiresiasSqlTestDirectory)\tenanta.ldf');
CREATE DATABASE TenantB ON (NAME = 'tenantb', FILENAME = '$(TiresiasSqlTestDirectory)\tenantb.mdf')
    LOG ON (NAME = 'tenantb_log', FILENAME = '$(TiresiasSqlTestDirectory)\tenantb.ldf');
CREATE DATABASE Gone ON (NAME = 'gone', FILENAME = '$(TiresiasSqlTestDirectory)\gone.mdf')
    LOG ON (NAME = 'gone_log', FILENAME = '$(TiresiasSqlTestDirectory)\gone.ldf');
CREATE DATABASE Renamed ON (NAME = 'renamed', FILENAME = '$(TiresiasSqlTestDirectory)\renamed.mdf')
    LOG ON (NAME = 'renamed_log', FILENAME = '$(TiresiasSqlTestDirectory)\renamed.ldf');
CREATE DATABASE CertGone ON (NAME = 'certgone', FILENAME = '$(TiresiasSqlTestDirectory)\certgone.mdf')
    LOG ON (NAME = 'certgone_log', FILENAME = '$(TiresiasSqlTestDirectory)\certgone.ldf');
CREATE DATABASE Hostile ON (NAME = 'hostile', FILENAME = '$(TiresiasSqlTestDirectory)\hostile.mdf')
    LOG ON (NAME = 'hostile_log', FILENAME = '$(TiresiasSqlTestDirectory)\hostile.ldf');
CREATE DATABASE OldV1 ON (NAME = 'oldv1', FILENAME = '$(TiresiasSqlTestDirectory)\oldv1.mdf')
    LOG ON (NAME = 'oldv1_log', FILENAME = '$(TiresiasSqlTestDirectory)\oldv1.ldf');
CREATE DATABASE OldV2 ON (NAME = 'oldv2', FILENAME = '$(TiresiasSqlTestDirectory)\oldv2.mdf')
    LOG ON (NAME = 'oldv2_log', FILENAME = '$(TiresiasSqlTestDirectory)\oldv2.ldf');
CREATE DATABASE OldV3 ON (NAME = 'oldv3', FILENAME = '$(TiresiasSqlTestDirectory)\oldv3.mdf')
    LOG ON (NAME = 'oldv3_log', FILENAME = '$(TiresiasSqlTestDirectory)\oldv3.ldf');
GO
USE [Ten'ant]]A];
GO
CREATE TABLE dbo.Items (Id int PRIMARY KEY);
CREATE TABLE dbo.Fired (Id int IDENTITY PRIMARY KEY, EventType sysname NULL);
GO
USE TenantB;
GO
CREATE TABLE dbo.Items (Id int PRIMARY KEY);
GO
-- The shapes of tir.SchemaVersion the broker's probe chain meets in per-database installs.
USE OldV2;
GO
CREATE SCHEMA tir;
GO
CREATE PROCEDURE tir.SchemaVersion @Version int OUTPUT AS BEGIN SET @Version = 2; END;
GO
USE OldV3;
GO
CREATE SCHEMA tir;
GO
CREATE PROCEDURE tir.SchemaVersion @Version int OUTPUT, @Signatures varchar(16) = NULL OUTPUT AS BEGIN SET @Version = 3; SET @Signatures = 'intact'; END;
GO
USE OldV1;
GO
CREATE SCHEMA tir;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
GO

------------------------------------------------------------------------------------------------
-- Allowlist and target states before enrolment.
------------------------------------------------------------------------------------------------
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'TenantB ';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50017
    THROW 50300, 'AllowDatabase must refuse a name with a trailing space.', 1;
SET @Error = 0;
BEGIN TRY
    EXEC tir.AllowDatabase @Kind = 'like', @Name = N'Ten\ant';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50017
    THROW 50301, 'AllowDatabase must refuse a \ that escapes nothing.', 1;
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Ten''ant]A';
EXEC tir.AllowDatabase @Kind = 'like', @Name = N'Tenant[B]';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Gone';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Renamed';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'CertGone';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Hostile';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Nope';
-- Would admit MASTER and the broker database, were they not reserved.
EXEC tir.AllowDatabase @Kind = 'like', @Name = N'M%';
EXEC tir.AllowDatabase @Kind = 'like', @Name = N'm%';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'$(BrokerDatabase)';
GO
CREATE TABLE #Expect (Name sysname COLLATE Latin1_General_BIN2 NOT NULL, Target varchar(16) NOT NULL);
INSERT #Expect VALUES (N'MASTER', 'not-allowed'), (N'master', 'not-allowed'), (N'master ', 'not-allowed'), (N'msdb', 'not-allowed'),
    (N'$(BrokerDatabase)', 'not-allowed'), (N'TenantB ', 'not-allowed'), (N'tenantb', 'not-allowed'), (N'Nope', 'not-enrolled'),
    (N'TenantB', 'not-enrolled'), (N'Ten''ant]A', 'not-enrolled');
DECLARE @Name sysname, @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit, @Expected varchar(16), @Message nvarchar(400);
DECLARE expect CURSOR LOCAL FAST_FORWARD FOR SELECT Name, Target FROM #Expect;
OPEN expect;
FETCH NEXT FROM expect INTO @Name, @Expected;
WHILE @@FETCH_STATUS = 0
BEGIN
    EXECUTE AS LOGIN = 'tiresias_provisioner';
    EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, @Name, @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
    REVERT;
    IF @T <> @Expected OR @V <> 0 OR @S <> 'intact' OR @TS IS NOT NULL OR @TB IS NOT NULL OR @M <> 'server' OR @B <> $(CurrentVersion)
    BEGIN
        SET @Message = CONCAT(N'[', @Name, N'] reported ', @T, N' version ', @V, N', not ', @Expected, N' version 0.');
        THROW 50302, @Message, 1;
    END;
    FETCH NEXT FROM expect INTO @Name, @Expected;
END;
CLOSE expect;
DEALLOCATE expect;
DROP TABLE #Expect;
GO
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.EnrollDatabase @Database = N'MASTER';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50011
    THROW 50303, 'EnrollDatabase must refuse a system database, however it is spelled.', 1;
SET @Error = 0;
BEGIN TRY
    EXEC tir.EnrollDatabase @Database = N'$(BrokerDatabase)';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
-- 50014 (the broker's own tir procedures read as legacy markers) or 50011: refused either way.
IF @Error NOT IN (50011, 50014)
BEGIN
    DECLARE @Message nvarchar(200) = CONCAT(N'EnrollDatabase must refuse the broker database, not ', @Error, N'.');
    THROW 50304, @Message, 1;
END;
IF EXISTS (SELECT 1 FROM tir.[Database] WHERE Name = N'$(BrokerDatabase)')
    THROW 50304, 'The broker database must never be enrolled.', 1;
GO

------------------------------------------------------------------------------------------------
-- One lease id, two targets: a login per database, each reaching only its own.
------------------------------------------------------------------------------------------------
EXEC tir.EnrollDatabase @Database = N'Ten''ant]A';
EXEC tir.EnrollDatabase @Database = N'TenantB';
EXEC tir.EnrollDatabase @Database = N'Gone';
EXEC tir.EnrollDatabase @Database = N'Renamed';
EXEC tir.EnrollDatabase @Database = N'CertGone';
EXEC tir.EnrollDatabase @Database = N'Hostile';
GO
DECLARE @LoginA sysname, @LoginB sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.BeginLease '55667788', 'read', @End, @LoginA OUTPUT, @Password OUTPUT, N'Ten''ant]A';
EXEC tir.BeginLease '55667788', 'read', @End, @LoginB OUTPUT, @Password OUTPUT, N'TenantB';
REVERT;
IF @LoginA = @LoginB OR SUSER_ID(@LoginA) IS NULL OR SUSER_ID(@LoginB) IS NULL
    OR (SELECT COUNT(*) FROM tir.Lease WHERE LeaseId = '55667788' AND EndedAt IS NULL) <> 2
    THROW 50305, 'One lease id must get one login per target database.', 1;
-- From master (guest), since a lease login can't be in the broker database.
USE master;
EXECUTE AS LOGIN = @LoginA;
IF HAS_DBACCESS(N'Ten''ant]A') <> 1 OR HAS_DBACCESS(N'TenantB') = 1 OR HAS_DBACCESS(N'$(BrokerDatabase)') = 1
    THROW 50306, 'A lease login must reach its own target only.', 1;
REVERT;
EXECUTE AS LOGIN = @LoginB;
IF HAS_DBACCESS(N'TenantB') <> 1 OR HAS_DBACCESS(N'Ten''ant]A') = 1 OR HAS_DBACCESS(N'$(BrokerDatabase)') = 1
    THROW 50306, 'A lease login must reach its own target only.', 1;
REVERT;
USE TenantB;
EXECUTE AS USER = @LoginB;
IF ISNULL(HAS_PERMS_BY_NAME('dbo.Items', 'OBJECT', 'SELECT'), 0) <> 1 OR HAS_PERMS_BY_NAME('dbo.Items', 'OBJECT', 'INSERT') = 1
    THROW 50307, 'A read lease must read its target and nothing more.', 1;
REVERT;
USE [$(BrokerDatabase)];
-- Ending a lease twice is a no-op the second time.
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '55667788';
EXEC tir.EndLease '55667788';
REVERT;
IF SUSER_ID(@LoginA) IS NOT NULL OR SUSER_ID(@LoginB) IS NOT NULL
    OR EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = '55667788' AND (EndedAt IS NULL OR EndReason <> 'ended'))
    THROW 50308, 'Ending a lease must drop its logins in every database, once.', 1;
GO

------------------------------------------------------------------------------------------------
-- Broken enrolments: a dropped database (with a live lease), a renamed one, a lost or replaced
-- certificate user, a database restored over. The broker's own signatures stay intact.
------------------------------------------------------------------------------------------------
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.BeginLease '66778899', 'write', @End, @Login OUTPUT, @Password OUTPUT, N'Gone';
REVERT;
ALTER DATABASE Gone SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
DROP DATABASE Gone;
ALTER DATABASE Renamed MODIFY NAME = RenamedX;
GO
USE CertGone;
DROP USER tiresias_broker_signer;
GO
USE [$(BrokerDatabase)];
CREATE TABLE #Expect (Name sysname COLLATE Latin1_General_BIN2 NOT NULL, Target varchar(16) NOT NULL, TargetSignature varchar(16) NULL);
INSERT #Expect VALUES (N'Gone', 'broken', 'missing'), (N'Renamed', 'broken', 'missing'), (N'RenamedX', 'not-allowed', NULL),
    (N'CertGone', 'broken', 'missing'), (N'Ten''ant]A', 'enrolled', 'intact');
DECLARE @Name sysname, @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit,
        @Expected varchar(16), @ExpectedSignature varchar(16), @Message nvarchar(400);
DECLARE expect CURSOR LOCAL FAST_FORWARD FOR SELECT Name, Target, TargetSignature FROM #Expect;
OPEN expect;
FETCH NEXT FROM expect INTO @Name, @Expected, @ExpectedSignature;
WHILE @@FETCH_STATUS = 0
BEGIN
    EXECUTE AS LOGIN = 'tiresias_provisioner';
    EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, @Name, @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
    REVERT;
    IF @T <> @Expected OR ISNULL(@TS, '-') <> ISNULL(@ExpectedSignature, '-') OR @S <> 'intact'
       OR (@Expected = 'enrolled' AND @V <> $(CurrentVersion)) OR (@Expected <> 'enrolled' AND @V <> 0)
    BEGIN
        SET @Message = CONCAT(N'[', @Name, N'] reported ', @T, N' / ', ISNULL(@TS, 'NULL'), N' / broker ', @S, N', not ', @Expected, N' / ', ISNULL(@ExpectedSignature, 'NULL'), N'.');
        THROW 50310, @Message, 1;
    END;
    FETCH NEXT FROM expect INTO @Name, @Expected, @ExpectedSignature;
END;
CLOSE expect;
DEALLOCATE expect;
DROP TABLE #Expect;
GO
-- No login into a broken target, and its cause (916 for the lost user) never escapes as a SQL error.
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Gone int = 0, @Cert int = 0;
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC tir.BeginLease '77889900', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'Gone';
END TRY
BEGIN CATCH
    SET @Gone = ERROR_NUMBER();
END CATCH;
BEGIN TRY
    EXEC tir.BeginLease '77889900', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'CertGone';
END TRY
BEGIN CATCH
    SET @Cert = ERROR_NUMBER();
END CATCH;
-- The dropped database's live lease still ends: its login is server-level.
EXEC tir.EndLease '66778899';
REVERT;
IF @Gone <> 50011 OR @Cert <> 50011
    THROW 50311, 'BeginLease must refuse a broken target with 50011.', 1;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name LIKE N'tir[_]66778899[_]%' OR name LIKE N'tir[_]77889900[_]%')
    OR EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = '66778899' AND EndedAt IS NULL)
    THROW 50312, 'A dropped database''s lease must still end, and a broken target get no login.', 1;
-- Unenrolling a dropped database touches no target and closes its row.
EXEC tir.UnenrollDatabase @Database = N'Gone';
IF EXISTS (SELECT 1 FROM tir.[Database] WHERE Name = N'Gone' AND UnenrolledAt IS NULL)
    THROW 50313, 'Unenrolling a dropped database must close its row.', 1;
GO
-- A user by the certificate user's name with another SID. With the certificate's user dropped, the
-- broker can't enter the target to read it (916, caught): missing. With the certificate's user kept
-- under another name, it reads the impostor's SID: mismatch. Either way enrolling again converges.
USE CertGone;
CREATE USER tiresias_broker_signer WITHOUT LOGIN;
GO
USE [$(BrokerDatabase)];
DECLARE @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit, @Message nvarchar(400);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'CertGone', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'broken' OR @TS <> 'missing' OR @S <> 'intact'
BEGIN
    SET @Message = CONCAT(N'An impostor in place of a dropped certificate user must report broken / missing, not ', @T, N' / ', ISNULL(@TS, 'NULL'), N' / ', @S, N'.');
    THROW 50314, @Message, 1;
END;
EXEC tir.EnrollDatabase @Database = N'CertGone';
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'CertGone', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'enrolled' OR @TS <> 'intact'
    OR (SELECT type FROM CertGone.sys.database_principals WHERE name = N'tiresias_broker_signer') <> 'C'
    THROW 50315, 'Enrolling again must replace an impostor tiresias_broker_signer with the certificate''s user.', 1;
GO
USE CertGone;
ALTER USER tiresias_broker_signer WITH NAME = kept_signer;
CREATE USER tiresias_broker_signer WITHOUT LOGIN;
GO
USE [$(BrokerDatabase)];
DECLARE @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit,
        @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Error int = 0, @Message nvarchar(400);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'CertGone', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
BEGIN TRY
    EXEC tir.BeginLease '7788990a', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'CertGone';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
REVERT;
IF @T <> 'broken' OR @TS <> 'mismatch' OR @S <> 'intact' OR @V <> 0
BEGIN
    SET @Message = CONCAT(N'A certificate user with another SID must report broken / mismatch, not ', @T, N' / ', ISNULL(@TS, 'NULL'), N' / ', @S, N'.');
    THROW 50318, @Message, 1;
END;
IF @Error <> 50011
    THROW 50319, 'BeginLease must refuse a target whose tiresias_broker_signer has another SID.', 1;
EXEC tir.EnrollDatabase @Database = N'CertGone';
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'CertGone', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'enrolled' OR @TS <> 'intact'
    OR EXISTS (SELECT 1 FROM CertGone.sys.database_principals WHERE name = N'kept_signer')
    THROW 50315, 'Enrolling again must give the certificate''s user its name back.', 1;
GO
-- A database restored over by another's backup (same name and database_id, another create_date)
-- is broken until enrolled again, which gives it a new key.
WAITFOR DELAY '00:00:01.100';
CREATE DATABASE Donor ON (NAME = 'donor', FILENAME = '$(TiresiasSqlTestDirectory)\donor.mdf')
    LOG ON (NAME = 'donor_log', FILENAME = '$(TiresiasSqlTestDirectory)\donor.ldf');
GO
USE Donor;
CREATE TABLE dbo.Items (Id int PRIMARY KEY);
GO
USE master;
BACKUP DATABASE Donor TO DISK = '$(TiresiasSqlTestDirectory)\donor.bak' WITH INIT;
DROP DATABASE Donor;
RESTORE DATABASE TenantB FROM DISK = '$(TiresiasSqlTestDirectory)\donor.bak' WITH REPLACE,
    MOVE 'donor' TO '$(TiresiasSqlTestDirectory)\tenantb.mdf', MOVE 'donor_log' TO '$(TiresiasSqlTestDirectory)\tenantb.ldf';
GO
USE [$(BrokerDatabase)];
DECLARE @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit,
        @OldKey int = (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'TenantB', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'broken'
BEGIN
    DECLARE @Detail nvarchar(400) = CONCAT(N'A database restored over must report broken, not ', @T, N'; row ',
        (SELECT CONVERT(nvarchar(30), CreateDate, 121) + N' #' + CAST(DatabaseId AS nvarchar(9)) FROM tir.[Database] WHERE DatabaseKey = @OldKey),
        N', now ', (SELECT CONVERT(nvarchar(30), create_date, 121) + N' #' + CAST(database_id AS nvarchar(9)) FROM sys.databases WHERE name = N'TenantB'), N'.');
    THROW 50316, @Detail, 1;
END;
EXEC tir.EnrollDatabase @Database = N'TenantB';
IF (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL) <= @OldKey
    THROW 50317, 'Enrolling a restored database must give it a new key.', 1;
GO

------------------------------------------------------------------------------------------------
-- Each of the six signed procedures: changed, its signature is missing; the script signs it again.
------------------------------------------------------------------------------------------------
CREATE OR ALTER PROCEDURE dbo.Recreate @Name nvarchar(256) AS
BEGIN
    DECLARE @Body nvarchar(max) = OBJECT_DEFINITION(OBJECT_ID(@Name));
    DECLARE @Procedure int = CHARINDEX(N'PROCEDURE ' + @Name, @Body);
    DECLARE @Found int = CASE WHEN @Procedure > 1 THEN CHARINDEX(N'ETAERC', REVERSE(LEFT(@Body, @Procedure - 1))) ELSE 0 END;
    IF @Found = 0
        THROW 50320, 'The procedure''s definition has no CREATE ... PROCEDURE to rewrite.', 1;
    DECLARE @Create int = @Procedure - @Found - 5;
    SET @Body = STUFF(@Body, @Create, @Procedure - @Create, N'ALTER ');
    EXEC (@Body);
END;
GO
EXEC dbo.Recreate N'tir.BeginLease';
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'missing' THROW 50321, 'A changed tir.BeginLease must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
EXEC dbo.Recreate N'tir.EndLease';
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'missing' THROW 50322, 'A changed tir.EndLease must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
EXEC dbo.Recreate N'tir.DropExpired';
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'missing' THROW 50323, 'A changed tir.DropExpired must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
EXEC dbo.Recreate N'tir.TidyUsers';
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'missing' THROW 50324, 'A changed tir.TidyUsers must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
EXEC dbo.Recreate N'tir.SchemaVersion';
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'missing' THROW 50325, 'A changed tir.SchemaVersion must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
DECLARE @V int, @S varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
REVERT;
IF @S <> 'intact' THROW 50326, 'Running the script again must sign every procedure again.', 1;
DROP PROCEDURE dbo.Recreate;
GO

------------------------------------------------------------------------------------------------
-- A hostile tenant. A CREATE_USER trigger borrowing the provisioner's token to call the broker
-- gets 50013 and the lease fails cleanly; a DROP_USER trigger never stops the server-level
-- cleanup, and the tidy skips its database without firing it.
------------------------------------------------------------------------------------------------
USE Hostile;
GO
CREATE TRIGGER borrow_lease ON DATABASE FOR CREATE_USER AS
BEGIN
    DECLARE @L sysname, @P nvarchar(128), @E datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
    EXEC [$(BrokerDatabase)].tir.BeginLease 'deadbeef', 'write', @E, @L OUTPUT, @P OUTPUT, N'Hostile';
END;
GO
USE [$(BrokerDatabase)];
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Error int = 0, @Message nvarchar(400);
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC tir.BeginLease '8899aabb', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'Hostile';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
    -- The broken CREATE USER dooms BeginLease's transaction; a broker's RPC batch rolls it back at its end.
    IF XACT_STATE() <> 0 ROLLBACK;
END CATCH;
REVERT;
IF @Error <> 50013
BEGIN
    SET @Message = CONCAT(N'A trigger calling tir.BeginLease must get 50013, not ', @Error, N'.');
    THROW 50330, @Message, 1;
END;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name LIKE N'tir[_]8899aabb[_]%' OR name LIKE N'tir[_]deadbeef[_]%')
    OR EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId IN ('8899aabb', 'deadbeef'))
    THROW 50331, 'A lease a trigger broke must leave no login and no row.', 1;
GO
USE Hostile;
GO
CREATE OR ALTER TRIGGER borrow_lease ON DATABASE FOR CREATE_USER AS
BEGIN
    DECLARE @V int;
    EXEC [$(BrokerDatabase)].tir.SchemaVersion @V OUTPUT;
END;
GO
USE [$(BrokerDatabase)];
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Error int = 0, @Message nvarchar(400);
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC tir.BeginLease '8899aabb', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'Hostile';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
    IF XACT_STATE() <> 0 ROLLBACK;
END CATCH;
REVERT;
IF @Error <> 50013
BEGIN
    SET @Message = CONCAT(N'A trigger calling tir.SchemaVersion must get 50013, not ', @Error, N'.');
    THROW 50332, @Message, 1;
END;
GO
USE Hostile;
DROP TRIGGER borrow_lease ON DATABASE;
GO
-- Leases into the tenant and TenantB, then a DROP_USER trigger in the tenant.
USE [$(BrokerDatabase)];
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.BeginLease '99aabbcc', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'Ten''ant]A';
EXEC tir.BeginLease '99aabbcc', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'TenantB';
REVERT;
GO
USE [Ten'ant]]A];
GO
CREATE TRIGGER stop_drops ON DATABASE FOR DROP_USER AS
BEGIN
    -- Records that it fired (a ROLLBACK here would erase the record too).
    INSERT dbo.Fired (EventType) VALUES (EVENTDATA().value('(/EVENT_INSTANCE/EventType)[1]', 'sysname'));
END;
GO
USE [$(BrokerDatabase)];
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '99aabbcc', 'killed';
REVERT;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name LIKE N'tir[_]99aabbcc[_]%')
    OR EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = '99aabbcc' AND (EndedAt IS NULL OR EndReason <> 'killed'))
    THROW 50333, 'A tenant''s DROP_USER trigger must not stop a lease from ending.', 1;
EXECUTE AS LOGIN = 'tiresias_cleanup';
EXEC tir.DropExpired;
EXEC tir.TidyUsers;
REVERT;
DECLARE @KeyA int = (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'Ten''ant]A' AND UnenrolledAt IS NULL),
        @KeyB int = (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL);
IF NOT EXISTS (SELECT 1 FROM tir.[Database] WHERE DatabaseKey = @KeyA AND TidySkippedAt IS NOT NULL)
    THROW 50334, 'The tidy must skip, and mark, a database with an enabled DDL trigger.', 1;
IF NOT EXISTS (SELECT 1 FROM [Ten'ant]]A].sys.database_principals WHERE name LIKE N'tir[_]99aabbcc[_]%')
    OR EXISTS (SELECT 1 FROM [Ten'ant]]A].dbo.Fired)
    THROW 50335, 'The tidy must leave a triggered database alone: its trigger never fires.', 1;
IF EXISTS (SELECT 1 FROM TenantB.sys.database_principals WHERE name LIKE N'tir[_]99aabbcc[_]%')
    OR EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = '99aabbcc' AND DatabaseKey = @KeyB AND UserDroppedAt IS NULL)
    THROW 50336, 'The tidy must go on to the next database.', 1;
DECLARE @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'Ten''ant]A', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'enrolled' OR @TB <> 1
    THROW 50337, 'A tidy-blocked database stays enrolled and reports @TidyBlocked = 1.', 1;
-- Unenrolling (like enrolling) refuses the trigger unless trusted.
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.UnenrollDatabase @Database = N'Ten''ant]A';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50016
    THROW 50338, 'UnenrollDatabase must refuse a database with an enabled DDL trigger.', 1;
-- Enrolling again, trusting the reviewed trigger, clears tidy-blocked.
EXEC tir.EnrollDatabase @Database = N'Ten''ant]A', @TrustTriggers = 1;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'Ten''ant]A', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @TB <> 0 OR EXISTS (SELECT 1 FROM [Ten'ant]]A].dbo.Fired)
    THROW 50339, 'Enrolling with @TrustTriggers = 1 must clear tidy-blocked without firing the trigger.', 1;
GO
-- A run that stopped inside the tenant (entered, never left) keeps it blocked; the next run still
-- tidies TenantB, and enrolling again clears it and tidies it.
USE [Ten'ant]]A];
DISABLE TRIGGER stop_drops ON DATABASE;
GO
USE [$(BrokerDatabase)];
UPDATE tir.[Database] SET TidyStartedAt = SYSUTCDATETIME(), TidyDoneAt = NULL WHERE Name = N'Ten''ant]A' AND UnenrolledAt IS NULL;
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.BeginLease 'aabbccdd', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'TenantB';
EXEC tir.EndLease 'aabbccdd';
REVERT;
EXECUTE AS LOGIN = 'tiresias_cleanup';
EXEC tir.TidyUsers;
REVERT;
IF EXISTS (SELECT 1 FROM TenantB.sys.database_principals WHERE name LIKE N'tir[_]aabbccdd[_]%')
    THROW 50340, 'A database blocked by a stopped run must not stop the tidy of the next.', 1;
IF NOT EXISTS (SELECT 1 FROM [Ten'ant]]A].sys.database_principals WHERE name LIKE N'tir[_]99aabbcc[_]%')
    OR NOT EXISTS (SELECT 1 FROM tir.[Database] WHERE Name = N'Ten''ant]A' AND UnenrolledAt IS NULL AND TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL)
    THROW 50341, 'A run that stopped inside a database must leave it blocked.', 1;
EXEC tir.EnrollDatabase @Database = N'Ten''ant]A';
IF EXISTS (SELECT 1 FROM [Ten'ant]]A].sys.database_principals WHERE name LIKE N'tir[_]99aabbcc[_]%')
    OR EXISTS (SELECT 1 FROM tir.[Database] WHERE Name = N'Ten''ant]A' AND UnenrolledAt IS NULL
               AND (TidyStartedAt IS NOT NULL OR TidyDoneAt IS NOT NULL OR TidySkippedAt IS NOT NULL))
    THROW 50342, 'Enrolling again must clear tidy-blocked and tidy the database.', 1;
GO

------------------------------------------------------------------------------------------------
-- Cleanup: an expired login is dropped; a login dropped by hand closes missing, expired or not;
-- a forged row never drops a login that isn't a lease's.
------------------------------------------------------------------------------------------------
USE [$(BrokerDatabase)];
DECLARE @Expired sysname, @HandDropped sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()),
        @Key int = (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL), @Sql nvarchar(400);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.BeginLease 'bbccddee', 'read', @End, @Expired OUTPUT, @Password OUTPUT, N'TenantB';
EXEC tir.BeginLease 'ccddeeff', 'read', @End, @HandDropped OUTPUT, @Password OUTPUT, N'TenantB';
REVERT;
UPDATE tir.Lease SET ExpiresAt = DATEADD(minute, -1, SYSUTCDATETIME()) WHERE LeaseId = 'bbccddee';
SET @Sql = N'DROP LOGIN ' + QUOTENAME(@HandDropped) + N';';
EXEC (@Sql);
CREATE LOGIN alice_app WITH PASSWORD = '$(ProvisionerPassword)';
INSERT tir.Lease (DatabaseKey, LoginName, LoginSid, LeaseId, GrantName, CreatedAt, ExpiresAt)
VALUES (@Key, N'alice_app', SUSER_SID(N'alice_app'), 'ddeeff00', 'read', SYSUTCDATETIME(), DATEADD(minute, -1, SYSUTCDATETIME()));
EXECUTE AS LOGIN = 'tiresias_cleanup';
EXEC tir.DropExpired;
REVERT;
IF SUSER_ID(@Expired) IS NOT NULL OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = 'bbccddee' AND EndReason = 'expired')
    THROW 50350, 'The cleanup must drop an expired login and log it expired.', 1;
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = 'ccddeeff' AND EndReason = 'missing')
    THROW 50351, 'A login dropped by hand, not yet expired, must close missing.', 1;
IF SUSER_ID(N'alice_app') IS NULL
    THROW 50352, 'A forged row must never drop a login that is not a lease''s.', 1;
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LeaseId = 'ddeeff00' AND EndReason = 'missing')
    THROW 50353, 'A forged row must close missing.', 1;
DROP LOGIN alice_app;
GO

------------------------------------------------------------------------------------------------
-- Re-enrolment: unenrol removes the certificate user; enrolling again gives a new key.
------------------------------------------------------------------------------------------------
DECLARE @OldKey int = (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL);
EXEC tir.UnenrollDatabase @Database = N'TenantB';
IF EXISTS (SELECT 1 FROM TenantB.sys.database_principals WHERE name = N'tiresias_broker_signer')
    OR EXISTS (SELECT 1 FROM TenantB.sys.certificates WHERE name = N'tiresias_broker_signing')
    OR NOT EXISTS (SELECT 1 FROM tir.[Database] WHERE DatabaseKey = @OldKey AND UnenrolledAt IS NOT NULL)
    THROW 50360, 'Unenrolling must remove the certificate user and key, and close the row.', 1;
DECLARE @V int, @S varchar(16), @M varchar(16), @B int, @T varchar(16), @TV int, @TS varchar(16), @TB bit;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT, N'TenantB', @M OUTPUT, @B OUTPUT, @T OUTPUT, @TV OUTPUT, @TS OUTPUT, @TB OUTPUT;
REVERT;
IF @T <> 'not-enrolled' OR @V <> 0
    THROW 50361, 'An unenrolled database must report not-enrolled.', 1;
EXEC tir.EnrollDatabase @Database = N'TenantB';
IF (SELECT DatabaseKey FROM tir.[Database] WHERE Name = N'TenantB' AND UnenrolledAt IS NULL) <= @OldKey
    THROW 50362, 'Enrolling again must give a new key.', 1;
-- EnrollAllowed enrols the rest and skips nothing here.
EXEC tir.UnenrollDatabase @Database = N'Hostile';
EXEC tir.EnrollAllowed;
IF NOT EXISTS (SELECT 1 FROM tir.[Database] WHERE Name = N'Hostile' AND UnenrolledAt IS NULL)
    THROW 50363, 'EnrollAllowed must enrol every allowed database that is not enrolled.', 1;
GO

------------------------------------------------------------------------------------------------
-- An older broker's calls: the version 3 shapes get version 0 (which it refuses with 409), a
-- version 3 BeginLease without @Database gets 50012.
------------------------------------------------------------------------------------------------
DECLARE @V int = -1, @S varchar(16), @V3 int = -1, @Error int = 0, @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT;
EXEC tir.SchemaVersion @Version = @V3 OUTPUT, @Signatures = @S OUTPUT;
BEGIN TRY
    EXEC tir.BeginLease '00112233', 'read', @End, @Login OUTPUT, @Password OUTPUT;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
REVERT;
IF @V <> 0 OR @V3 <> 0 OR @S <> 'intact'
    THROW 50370, 'An older broker''s tir.SchemaVersion calls must get version 0.', 1;
IF @Error <> 50012
    THROW 50371, 'An older broker''s BeginLease without @Database must get 50012.', 1;
GO
