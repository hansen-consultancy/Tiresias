-- Server mode, in a fresh LocalDB instance: the broker database leases into enrolled databases only,
-- each lease login reaches its own target and nothing else, the signed procedures refuse nested
-- calls, and the signature check sees what changed. Run by Test-SqlPermissions.ps1.
:on error exit
CREATE DATABASE [$(Database)] ON (NAME = 'app', FILENAME = '$(TiresiasSqlTestDirectory)\app.mdf')
    LOG ON (NAME = 'app_log', FILENAME = '$(TiresiasSqlTestDirectory)\app.ldf');
CREATE DATABASE TenantB ON (NAME = 'tenant', FILENAME = '$(TiresiasSqlTestDirectory)\tenant.mdf')
    LOG ON (NAME = 'tenant_log', FILENAME = '$(TiresiasSqlTestDirectory)\tenant.ldf');
CREATE DATABASE Audited ON (NAME = 'audited', FILENAME = '$(TiresiasSqlTestDirectory)\audited.mdf')
    LOG ON (NAME = 'audited_log', FILENAME = '$(TiresiasSqlTestDirectory)\audited.ldf');
-- Explicit files: LocalDB's default folder outlives a deleted instance.
CREATE DATABASE [$(BrokerDatabase)] ON (NAME = 'broker', FILENAME = '$(TiresiasSqlTestDirectory)\broker.mdf')
    LOG ON (NAME = 'broker_log', FILENAME = '$(TiresiasSqlTestDirectory)\broker.ldf');
GO
USE [$(Database)];
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
CREATE TABLE dbo.Settings (Id int PRIMARY KEY);
GO
USE Audited;
GO
CREATE TRIGGER audit_ddl ON DATABASE FOR CREATE_USER AS SET NOCOUNT ON;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
-- The allowlist refuses a pattern that would admit any database.
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.AllowDatabase @Kind = 'like', @Name = N'%';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50017
    THROW 50130, 'AllowDatabase must refuse a pattern starting with %.', 1;
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'$(Database)';
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'Audited';
EXEC tir.EnrollDatabase @Database = N'$(Database)';
-- An enabled DDL trigger would run as the sysadmin: refused unless trusted.
SET @Error = 0;
BEGIN TRY
    EXEC tir.EnrollDatabase @Database = N'Audited';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50016
    THROW 50131, 'EnrollDatabase must refuse a database with an enabled DDL trigger.', 1;
GO
-- Running the script again changes nothing it shouldn't.
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
GO
-- The provisioner's actual permissions: leases into the enrolled target only.
EXECUTE AS LOGIN = 'tiresias_provisioner';
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME()), @Error int = 0, @Missing int = 0, @Nested int = 0;
EXEC tir.BeginLease '11223344', 'write', @End, @Login OUTPUT, @Password OUTPUT, N'$(Database)';
EXEC tir.BeginLease '22334455', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'$(Database)';
BEGIN TRY
    EXEC tir.BeginLease '33445566', 'read', @End, @Login OUTPUT, @Password OUTPUT, N'TenantB';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
BEGIN TRY
    EXEC tir.BeginLease '33445566', 'read', @End, @Login OUTPUT, @Password OUTPUT;
END TRY
BEGIN CATCH
    SET @Missing = ERROR_NUMBER();
END CATCH;
BEGIN TRY
    EXEC sp_executesql N'DECLARE @L sysname, @P nvarchar(128), @E datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
        EXEC tir.BeginLease ''44556677'', ''read'', @E, @L OUTPUT, @P OUTPUT, N''$(Database)'';';
END TRY
BEGIN CATCH
    SET @Nested = ERROR_NUMBER();
END CATCH;
REVERT;
IF @Error <> 50011
    THROW 50132, 'BeginLease must refuse a database that is not enrolled.', 1;
IF @Missing <> 50012
    THROW 50133, 'BeginLease must refuse a call that names no database.', 1;
IF @Nested <> 50013
    THROW 50134, 'BeginLease must refuse a call from another module.', 1;
IF SUSER_ID('tir_11223344_1_write') IS NULL OR SUSER_ID('tir_22334455_1_read') IS NULL OR SUSER_ID('tir_33445566_2_read') IS NOT NULL
    THROW 50135, 'The leases must be named for their lease, database key and grant.', 1;
GO
USE [$(Database)];
EXECUTE AS USER = 'tir_11223344_1_write';
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE'), 0) <> 1
    OR ISNULL(HAS_PERMS_BY_NAME('dbo.Settings', 'OBJECT', 'INSERT'), 0) <> 1
    OR HAS_PERMS_BY_NAME('orders', 'SCHEMA', 'ALTER') = 1
    THROW 50102, 'The write grant must cover application data and not the schema.', 1;
REVERT;
EXECUTE AS USER = 'tir_22334455_1_read';
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'SELECT'), 0) <> 1
    OR HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE') = 1
    THROW 50103, 'The read grant must be read-only.', 1;
REVERT;
-- A lease login reaches its target and no other database, the broker's least of all.
EXECUTE AS LOGIN = 'tir_11223344_1_write';
IF HAS_DBACCESS(N'$(BrokerDatabase)') = 1 OR HAS_DBACCESS(N'TenantB') = 1
    THROW 50136, 'A lease login must reach only its own database.', 1;
REVERT;
GO
USE [$(BrokerDatabase)];
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '11223344';
REVERT;
IF SUSER_ID('tir_11223344_1_write') IS NOT NULL OR SUSER_ID('tir_22334455_1_read') IS NULL
    THROW 50104, 'Ending the write lease must retire only its own login.', 1;
IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_11223344_1_write' AND EndReason = 'ended' AND SessionsKilled = 0)
    THROW 50110, 'An ended lease must stay in the lease log with its reason.', 1;
DECLARE @Version int, @Signatures varchar(16), @Mode varchar(16), @Broker int, @Target varchar(16), @TargetVersion int, @TargetSignature varchar(16), @Tidy bit;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT, N'$(Database)', @Mode OUTPUT, @Broker OUTPUT, @Target OUTPUT, @TargetVersion OUTPUT, @TargetSignature OUTPUT, @Tidy OUTPUT;
REVERT;
IF @Version IS NULL OR @Version <> $(CurrentVersion) OR @Broker <> $(CurrentVersion) OR @Mode <> 'server' OR @Target <> 'enrolled'
    OR @Signatures <> 'intact' OR @TargetSignature <> 'intact' OR @Tidy <> 0
    THROW 50107, 'A fresh setup must report the current version, server mode and an intact enrolment to the provisioner.', 1;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT, N'TenantB', @Mode OUTPUT, @Broker OUTPUT, @Target OUTPUT, @TargetVersion OUTPUT, @TargetSignature OUTPUT, @Tidy OUTPUT;
REVERT;
IF @Version <> 0 OR @Target <> 'not-allowed'
    THROW 50137, 'A database off the allowlist must be reported as not-allowed, version 0.', 1;
-- The provisioner holds EXECUTE on its three entry points and nothing else in the broker database.
IF EXISTS (SELECT 1 FROM sys.database_permissions
           WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('tiresias_provisioner') AND permission_name <> 'CONNECT'
             AND NOT (permission_name = 'EXECUTE' AND major_id IN (OBJECT_ID('tir.BeginLease'), OBJECT_ID('tir.EndLease'), OBJECT_ID('tir.SchemaVersion'))))
    OR (SELECT COUNT(*) FROM sys.database_permissions
        WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID('tiresias_provisioner') AND permission_name = 'EXECUTE') <> 3
    THROW 50115, 'The provisioner must hold EXECUTE on BeginLease, EndLease and SchemaVersion only.', 1;
-- The cleanup login runs the cleanup and the tidy, and drops the ended lease's user from the target.
EXECUTE AS LOGIN = 'tiresias_cleanup';
EXEC tir.DropExpired;
EXEC tir.TidyUsers;
REVERT;
IF EXISTS (SELECT 1 FROM [$(Database)].sys.database_principals WHERE name = N'tir_11223344_1_write')
    OR NOT EXISTS (SELECT 1 FROM [$(Database)].sys.database_principals WHERE name = N'tir_22334455_1_read')
    THROW 50138, 'The tidy must drop only the users of ended leases.', 1;
-- Give the test driver this fixture login for the active-session cleanup check.
ALTER LOGIN tir_22334455_1_read WITH PASSWORD = '$(ProvisionerPassword)';
GO
-- The signature check, as the provisioner sees it: intact; missing once a signed procedure is
-- recreated; mismatch when master's tiresias_broker_signer is another certificate; intact again
-- after the script runs again.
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
-- as the last one before "PROCEDURE <name>", however SQL Server rendered it.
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
-- ExpectSignatures calls SchemaVersion from a module, which its guard refuses: call it directly here.
DECLARE @Version int, @Signatures varchar(16), @Nested int = 0;
BEGIN TRY
    EXEC dbo.ExpectSignatures 'intact', 50120;
END TRY
BEGIN CATCH
    SET @Nested = ERROR_NUMBER();
END CATCH;
IF @Nested <> 50013
    THROW 50139, 'SchemaVersion must refuse a call from another module.', 1;
DROP PROCEDURE dbo.ExpectSignatures;
GO
EXECUTE AS LOGIN = 'tiresias_provisioner';
DECLARE @Version int, @Signatures varchar(16);
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Signatures <> 'intact' THROW 50120, 'The signatures must start intact.', 1;
EXEC dbo.Recreate N'tir.DropLogins';
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Signatures <> 'missing' THROW 50121, 'A recreated procedure must report its signature missing.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
DECLARE @Version int, @Signatures varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Signatures <> 'intact' THROW 50122, 'Running the script again must sign the procedures again.', 1;
USE master;
DROP LOGIN tiresias_broker_signer;
DROP CERTIFICATE tiresias_broker_signing;
CREATE CERTIFICATE tiresias_broker_signing ENCRYPTION BY PASSWORD = '$(SigningCertPassword)' WITH SUBJECT = N'Another certificate';
CREATE LOGIN tiresias_broker_signer FROM CERTIFICATE tiresias_broker_signing;
USE [$(BrokerDatabase)];
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Signatures <> 'mismatch' THROW 50124, 'Another certificate behind master''s login must report a mismatch.', 1;
USE master;
DROP LOGIN tiresias_broker_signer;
DROP CERTIFICATE tiresias_broker_signing;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
DECLARE @Version int, @Signatures varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Signatures <> 'intact' THROW 50125, 'Running the script again must restore master''s copy.', 1;
DROP PROCEDURE dbo.Recreate;
GO
