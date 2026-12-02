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
-- A version 2 procedure refuses @Signatures (error 8144), which the broker reads as not checked.
DECLARE @Error int = 0, @PreviousVersion int, @SignaturesError int = 0;
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC sp_executesql N'EXEC tir.SchemaVersion @Version OUTPUT;', N'@Version int OUTPUT', @Version = @PreviousVersion OUTPUT;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
BEGIN TRY
    EXEC sp_executesql N'DECLARE @Version int, @Signatures varchar(16); EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;';
END TRY
BEGIN CATCH
    SET @SignaturesError = ERROR_NUMBER();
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
IF @PreviousVersion < 3 AND @SignaturesError NOT IN (2812, 8144)
    THROW 50209, 'A setup before version 3 must refuse @Signatures, which the broker relies on.', 1;
CREATE TABLE #Previous (Version int NOT NULL);
INSERT #Previous VALUES (@PreviousVersion);
GO
:r 01-tiresias-setup.sql

-- The provisioner reads the current version and intact signatures, the old lease ends as the
-- upgrade allows, a new one works.
DECLARE @Version int, @Signatures varchar(16);
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT;
REVERT;
IF @Version IS NULL OR @Version <> $(CurrentVersion)
    THROW 50201, 'The upgraded database must report the current schema version to the provisioner.', 1;
IF @Signatures IS NULL OR @Signatures <> 'intact'
    THROW 50208, 'The upgraded database must report its signatures intact.', 1;
-- Version 2 records each login's SID, and leases from before it can't be matched to theirs, so
-- the upgrade from version 1 expires them; from version 2 on a live lease stays live and its own
-- end retires it, logged as ended by a broker that passes no reason.
DECLARE @Previous int = (SELECT Version FROM #Previous);
EXEC tir.DropExpired;
IF @Previous = 1 AND SUSER_ID('tir_33445566_write') IS NOT NULL
    THROW 50202, 'A lease issued before the upgrade from version 1 must be retired by the cleanup.', 1;
IF @Previous > 1
BEGIN
    IF SUSER_ID('tir_33445566_write') IS NULL
        OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_33445566_write' AND EndedAt IS NULL)
        THROW 50206, 'A live lease issued before a re-run of the setup must survive the upgrade and the cleanup.', 1;
    EXECUTE AS LOGIN = 'tiresias_provisioner';
    EXEC tir.EndLease '33445566';
    REVERT;
    IF SUSER_ID('tir_33445566_write') IS NOT NULL
        OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_33445566_write' AND EndReason = 'ended')
        THROW 50207, 'A lease from before the upgrade must end, and be logged, like any other.', 1;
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
EXEC tir.EndLease '44556677', 'killed';
REVERT;
IF SUSER_ID('tir_44556677_write') IS NOT NULL
    OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_44556677_write' AND EndReason = 'killed')
    THROW 50204, 'Ending a lease after the upgrade must drop its login and log why.', 1;
GO
