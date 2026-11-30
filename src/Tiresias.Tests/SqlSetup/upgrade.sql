-- An upgrade from the last release's setup script (previous-setup.sql, extracted from its tag by
-- Test-SqlPermissions.ps1 into the working folder beside a copy of the current one) to the current one, in a LocalDB instance of its own: leases issued
-- before keep being retired, new ones work, and the database ends at the current version.
:on error exit
CREATE DATABASE [$(Database)] ON (NAME = 'app', FILENAME = '$(TiresiasSqlTestDirectory)\app.mdf')
    LOG ON (NAME = 'app_log', FILENAME = '$(TiresiasSqlTestDirectory)\app.ldf');
GO
USE [$(Database)];
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
GO
:r previous-setup.sql

-- What the broker meets in a database the previous release set up: no version procedure
-- (error 2812, which it reads as unversioned), and a lease in flight.
DECLARE @Error int = 0;
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC sp_executesql N'DECLARE @Version int; EXEC tir.SchemaVersion @Version OUTPUT;';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXEC tir.BeginLease '33445566', 'write', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @Error <> 2812
    THROW 50200, 'The previous release''s setup must have no tir.SchemaVersion for the provisioner.', 1;
GO
:r 01-tiresias-setup.sql

-- The provisioner reads the current version, the old lease is retired, a new one works.
DECLARE @Version int;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT;
REVERT;
IF @Version IS NULL OR @Version <> $(CurrentVersion)
    THROW 50201, 'The upgraded database must report the current schema version to the provisioner.', 1;
EXEC tir.DropExpired;
IF SUSER_ID('tir_33445566_write') IS NOT NULL
    THROW 50202, 'The lease issued before the upgrade must be retired by the cleanup.', 1;
GO
EXECUTE AS LOGIN = 'tiresias_provisioner';
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXEC tir.BeginLease '44556677', 'write', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
EXECUTE AS USER = 'tir_44556677_write';
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE'), 0) <> 1
    OR HAS_PERMS_BY_NAME('tir.Lease', 'OBJECT', 'SELECT') = 1
    THROW 50203, 'A lease after the upgrade must reach application data and not the lease records.', 1;
REVERT;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease '44556677';
REVERT;
IF SUSER_ID('tir_44556677_write') IS NOT NULL
    THROW 50204, 'Ending a lease after the upgrade must drop its login.', 1;
GO
