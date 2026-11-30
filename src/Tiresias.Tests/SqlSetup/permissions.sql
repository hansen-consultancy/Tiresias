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
