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

-- What the broker meets in a database the previous release set up: the version it reports, or no
-- version procedure (error 2812, which it reads as version 1), and a lease in flight.
DECLARE @Error int = 0, @PreviousVersion int;
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC sp_executesql N'EXEC tir.SchemaVersion @Version OUTPUT;', N'@Version int OUTPUT', @Version = @PreviousVersion OUTPUT;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
DECLARE @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXEC tir.BeginLease '33445566', 'write', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @Error = 2812
    SET @PreviousVersion = 1;
ELSE IF @Error <> 0 OR @PreviousVersion IS NULL
    THROW 50200, 'The previous release''s tir.SchemaVersion must answer the provisioner.', 1;
IF @PreviousVersion > $(CurrentVersion)
    THROW 50205, 'The previous release''s setup must not be newer than the current one.', 1;
CREATE TABLE #Previous (Version int NOT NULL);
INSERT #Previous VALUES (@PreviousVersion);
GO
:r 01-tiresias-setup.sql

-- The provisioner reads the current version, the old lease ends as the upgrade allows, a new one works.
DECLARE @Version int;
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT;
REVERT;
IF @Version IS NULL OR @Version <> $(CurrentVersion)
    THROW 50201, 'The upgraded database must report the current schema version to the provisioner.', 1;
-- Version 2 records each login's SID, and leases from before it can't be matched to theirs, so
-- the upgrade from version 1 expires them; a re-run from version 2 or later keeps a live lease.
DECLARE @Previous int = (SELECT Version FROM #Previous);
EXEC tir.DropExpired;
IF @Previous = 1 AND SUSER_ID('tir_33445566_write') IS NOT NULL
    THROW 50202, 'A lease issued before the upgrade from version 1 must be retired by the cleanup.', 1;
IF @Previous > 1
BEGIN
    IF SUSER_ID('tir_33445566_write') IS NULL
        THROW 50206, 'A live lease issued before a re-run of the setup must survive the cleanup.', 1;
    EXECUTE AS LOGIN = 'tiresias_provisioner';
    EXEC tir.EndLease '33445566';
    REVERT;
    IF SUSER_ID('tir_33445566_write') IS NOT NULL
        THROW 50207, 'Ending a lease issued before a re-run of the setup must drop its login.', 1;
END;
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
