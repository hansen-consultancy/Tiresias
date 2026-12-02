:on error exit
CREATE DATABASE [$(Database)] ON (NAME = 'app', FILENAME = '$(TiresiasSqlTestDirectory)\app.mdf')
    LOG ON (NAME = 'app_log', FILENAME = '$(TiresiasSqlTestDirectory)\app.ldf');
GO
USE [$(Database)];
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
CREATE TABLE dbo.Settings (Id int PRIMARY KEY);
GO
:r 01-tiresias-setup.sql

-- Start with a real lease. Model the previous release's role memberships and lease table
-- using the fixture administrator. The unrelated SQL login shares the reserved prefix only.
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXEC tir.BeginLease '00112233', 'write', @End, @Login OUTPUT, @Password OUTPUT;
ALTER TABLE tir.Lease DROP COLUMN LoginSid;
ALTER ROLE db_datareader ADD MEMBER tir_read;
ALTER ROLE db_datareader ADD MEMBER tir_write;
ALTER ROLE db_datawriter ADD MEMBER tir_write;
CREATE LOGIN tir_reporting WITH PASSWORD = '$(ProvisionerPassword)', DEFAULT_DATABASE = [$(Database)];
GO
:r 01-tiresias-setup.sql
IF IS_ROLEMEMBER('db_datareader', 'tir_read') <> 0 OR IS_ROLEMEMBER('db_datareader', 'tir_write') <> 0
    OR IS_ROLEMEMBER('db_datawriter', 'tir_write') <> 0
    THROW 50105, 'Setup must remove the database-wide role memberships.', 1;
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_00112233_write'
               AND LoginSid = SUSER_SID('tir_00112233_write') AND ExpiresAt <= SYSUTCDATETIME())
    THROW 50100, 'The legacy temporary login was not scheduled for retirement.', 1;
EXEC tir.DropExpired;
IF SUSER_ID('tir_00112233_write') IS NOT NULL OR SUSER_ID('tir_reporting') IS NULL
    THROW 50101, 'Cleanup did not preserve ownership boundaries.', 1;
GO
-- Use the provisioner's actual permissions to exercise module signing and catalog visibility.
EXECUTE AS LOGIN = 'tiresias_provisioner';
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXEC tir.BeginLease '11223344', 'write', @End, @Login OUTPUT, @Password OUTPUT;
EXEC tir.BeginLease '22334455', 'read', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
GO
:r 01-tiresias-setup.sql
EXECUTE AS USER = 'tir_11223344_write';
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE'), 0) <> 1
    OR ISNULL(HAS_PERMS_BY_NAME('dbo.Settings', 'OBJECT', 'INSERT'), 0) <> 1
    OR EXISTS (SELECT 1 FROM (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE')) AS perms(name)
               WHERE HAS_PERMS_BY_NAME('tir.Lease', 'OBJECT', perms.name) = 1)
    THROW 50102, 'The write grant must cover application data and exclude lease records.', 1;
REVERT;
EXECUTE AS USER = 'tir_22334455_read';
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'SELECT'), 0) <> 1
    OR HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE') = 1
    OR HAS_PERMS_BY_NAME('tir.Lease', 'OBJECT', 'SELECT') = 1
    THROW 50103, 'The read grant must be read-only and exclude lease records.', 1;
REVERT;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '11223344';
REVERT;
IF SUSER_ID('tir_11223344_write') IS NOT NULL OR SUSER_ID('tir_22334455_read') IS NULL
    THROW 50104, 'Ending the write lease must retire only its own login.', 1;
DECLARE @Version int;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT;
REVERT;
IF @Version IS NULL OR @Version <> $(CurrentVersion)
    THROW 50107, 'A fresh setup must report the current schema version to the provisioner.', 1;
-- Give the test driver this fixture login for the active-session cleanup check.
ALTER LOGIN tir_22334455_read WITH PASSWORD = '$(ProvisionerPassword)';
GO
-- The lease log (schema version 3): ended leases keep their row, with why and when they ended.
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_11223344_write' AND EndedAt IS NOT NULL
               AND EndReason = 'ended' AND SessionsKilled = 0)
    OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_00112233_write' AND EndReason = 'expired')
    THROW 50110, 'Ended and expired leases must stay in the lease log with their reason.', 1;
EXECUTE AS LOGIN = 'tiresias_provisioner';
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Error int = 0;
EXEC tir.BeginLease '55667788', 'write', @End, @Login OUTPUT, @Password OUTPUT;
EXEC tir.EndLease '55667788', 'killed';
EXEC tir.EndLease '55667788';
BEGIN TRY
    EXEC tir.EndLease '55667788', 'expired';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
-- The same login name again, beside its ended row.
EXEC tir.BeginLease '55667788', 'write', @End, @Login OUTPUT, @Password OUTPUT;
EXEC tir.BeginLease '66778899', 'read', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @Error <> 50005
    THROW 50111, 'EndLease must refuse a reason outside ended and killed.', 1;
IF (SELECT COUNT(*) FROM tir.Lease WHERE LoginName = 'tir_55667788_write' AND EndReason = 'killed') <> 1
    OR (SELECT COUNT(*) FROM tir.Lease WHERE LoginName = 'tir_55667788_write') <> 2
    OR SUSER_ID('tir_55667788_write') IS NULL
    THROW 50112, 'A killed lease must be logged once, and a second end must change nothing.', 1;
-- A login dropped by hand is closed as missing; ended rows are purged after @RetainDays, never with 0.
DROP USER tir_66778899_read;
DROP LOGIN tir_66778899_read;
UPDATE tir.Lease SET EndedAt = DATEADD(DAY, -10, SYSUTCDATETIME()) WHERE LoginName = 'tir_11223344_write';
EXEC tir.DropExpired @RetainDays = 0;
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_66778899_read' AND EndReason = 'missing')
    OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_11223344_write')
    THROW 50113, 'Cleanup must close a hand-dropped login as missing and keep the log with 0 retention days.', 1;
EXEC tir.DropExpired @RetainDays = 5;
IF EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_11223344_write')
    OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_66778899_read')
    OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_55667788_write' AND EndedAt IS NULL)
    THROW 50114, 'Cleanup must purge only rows that ended more than @RetainDays ago.', 1;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '55667788';
REVERT;
-- The provisioner still holds EXECUTE on its three entry points and nothing else.
IF EXISTS (SELECT 1 FROM sys.database_permissions
           WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('tiresias_provisioner') AND permission_name <> 'CONNECT'
             AND NOT (permission_name = 'EXECUTE' AND major_id IN (OBJECT_ID('tir.BeginLease'), OBJECT_ID('tir.EndLease'), OBJECT_ID('tir.SchemaVersion'))))
    OR (SELECT COUNT(*) FROM sys.database_permissions
        WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('tiresias_provisioner') AND permission_name = 'EXECUTE') <> 3
    THROW 50115, 'The provisioner must hold EXECUTE on BeginLease, EndLease and SchemaVersion only.', 1;
GO
-- The signature check, as the provisioner sees it: intact; missing once a signed procedure is
-- recreated (its own included, which then sees nothing: it must not report intact); mismatch when
-- master's tiresias_signer is another certificate; intact again after setup runs again.
CREATE OR ALTER PROCEDURE dbo.ExpectSignatures @Expected varchar(16), @Error int AS
BEGIN
    DECLARE @Version int, @Signatures varchar(16);
    EXECUTE AS LOGIN = 'tiresias_provisioner';
    EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
    REVERT;
    IF @Signatures IS NULL OR @Signatures <> @Expected
    BEGIN
        DECLARE @Message nvarchar(200) = CONCAT(N'The signature check reported ', ISNULL(@Signatures, 'NULL'), N', not ', @Expected, N'.');
        THROW @Error, @Message, 1;
    END;
END;
GO
-- Runs a procedure's own definition again as ALTER, which drops its signature. Its CREATE is found
-- as the last one before "PROCEDURE <name>", however SQL Server rendered it (CREATE OR ALTER is
-- stored with spaces in place of OR ALTER), so the header comment before it can't match.
CREATE OR ALTER PROCEDURE dbo.Recreate @Name nvarchar(256) AS
BEGIN
    DECLARE @Body nvarchar(max) = OBJECT_DEFINITION(OBJECT_ID(@Name));
    DECLARE @Procedure int = CHARINDEX(N'PROCEDURE ' + @Name, @Body);
    DECLARE @Found int = CASE WHEN @Procedure > 1 THEN CHARINDEX(N'ETAERC', REVERSE(LEFT(@Body, @Procedure - 1))) ELSE 0 END;
    IF @Found = 0
        THROW 50124, 'The procedure''s definition has no CREATE ... PROCEDURE to rewrite.', 1;
    DECLARE @Create int = @Procedure - @Found - 5;
    SET @Body = STUFF(@Body, @Create, @Procedure - @Create, N'ALTER ');
    EXEC (@Body);
END;
GO
EXEC dbo.ExpectSignatures 'intact', 50120;
EXEC dbo.Recreate N'tir.DropLogins';
EXEC dbo.ExpectSignatures 'missing', 50121;
GO
:r 01-tiresias-setup.sql
EXEC dbo.ExpectSignatures 'intact', 50122;
EXEC dbo.Recreate N'tir.SchemaVersion';
EXEC dbo.ExpectSignatures 'missing', 50123;
GO
:r 01-tiresias-setup.sql
USE master;
DROP LOGIN tiresias_signer;
DROP CERTIFICATE tiresias_signing;
CREATE CERTIFICATE tiresias_signing ENCRYPTION BY PASSWORD = '$(SigningCertPassword)' WITH SUBJECT = N'Another certificate';
CREATE LOGIN tiresias_signer FROM CERTIFICATE tiresias_signing;
USE [$(Database)];
EXEC dbo.ExpectSignatures 'mismatch', 50124;
USE master;
DROP LOGIN tiresias_signer;
DROP CERTIFICATE tiresias_signing;
USE [$(Database)];
GO
:r 01-tiresias-setup.sql
EXEC dbo.ExpectSignatures 'intact', 50125;
DROP PROCEDURE dbo.ExpectSignatures;
GO
