-- Adopting per-database installs of schema versions 1, 2 and 3 into a broker database, in a LocalDB
-- instance of its own. Test-SqlPermissions.ps1 writes legacy-v1.sql and legacy-v2.sql (from their
-- release tags) into the working folder, beside legacy-v3-setup.sql and a copy of the broker script.
-- A per-database install puts its certificate in master, so only one lives on the instance at a
-- time: each is installed, adopted, and master's legacy objects dropped, before the next.
--   v1: an open lease; the broker script makes the broker database the provisioner's default;
--       interrupted after the freeze (step 2), where the provisioner gets version 0, not 229.
--   v2: an open lease; interrupted after the per-database procedures went (step 5).
--   v3: an open lease, logged killed; its certificate's private key removed; interrupted after
--       the enrolment (step 6).
-- Each interrupted adoption still reads as one to adopt (a legacy marker remains) and converges on a
-- re-run: leases drained, enrolled with a public-key-only certificate, new leases work.
:on error exit
:setvar Database AppV1
:setvar OldLogin none
CREATE DATABASE [$(BrokerDatabase)] ON (NAME = 'broker', FILENAME = '$(TiresiasSqlTestDirectory)\broker.mdf')
    LOG ON (NAME = 'broker_log', FILENAME = '$(TiresiasSqlTestDirectory)\broker.ldf');
CREATE DATABASE AppV1 ON (NAME = 'appv1', FILENAME = '$(TiresiasSqlTestDirectory)\appv1.mdf')
    LOG ON (NAME = 'appv1_log', FILENAME = '$(TiresiasSqlTestDirectory)\appv1.ldf');
CREATE DATABASE AppV2 ON (NAME = 'appv2', FILENAME = '$(TiresiasSqlTestDirectory)\appv2.mdf')
    LOG ON (NAME = 'appv2_log', FILENAME = '$(TiresiasSqlTestDirectory)\appv2.ldf');
CREATE DATABASE AppV3 ON (NAME = 'appv3', FILENAME = '$(TiresiasSqlTestDirectory)\appv3.mdf')
    LOG ON (NAME = 'appv3_log', FILENAME = '$(TiresiasSqlTestDirectory)\appv3.ldf');
GO
USE AppV1;
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
GO
USE AppV2;
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
GO
USE AppV3;
GO
CREATE SCHEMA orders;
GO
CREATE TABLE orders.Items (Id int PRIMARY KEY);
GO
-- What a half-adopted database still holds. expect-adopted.sql checks a converged one (its
-- provisioner calls must run at nesting level 1, so it is a script, not a procedure).
USE [$(BrokerDatabase)];
GO
CREATE PROCEDURE #ExpectAdopting @Database sysname AS
BEGIN
    DECLARE @Markers nvarchar(max), @Message nvarchar(400);
    EXEC [$(BrokerDatabase)].tir.LegacyMarkers @Database = @Database, @Markers = @Markers OUTPUT;
    IF @Markers IS NULL
    BEGIN
        SET @Message = CONCAT(N'An interrupted adoption of ', @Database, N' must keep a legacy marker, so it reads as one to adopt.');
        THROW 50220, @Message, 1;
    END;
END;
GO
------------------------------------------------------------------------------------------------
-- Version 1 (no tir.SchemaVersion), before the broker exists.
------------------------------------------------------------------------------------------------
:r legacy-v1.sql
USE AppV1;
DECLARE @Error int = 0, @V int, @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
BEGIN TRY
    EXEC sp_executesql N'EXEC tir.SchemaVersion @Version OUTPUT;', N'@Version int OUTPUT', @Version = @V OUTPUT;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
EXEC tir.BeginLease '11112222', 'write', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @Error <> 2812
    THROW 50200, 'A version 1 install has no tir.SchemaVersion (2812), which the broker reads as version 1.', 1;
IF SUSER_ID('tir_11112222_write') IS NULL
    THROW 50210, 'The version 1 install must issue a lease.', 1;
IF (SELECT default_database_name FROM sys.server_principals WHERE name = N'tiresias_provisioner') <> N'AppV1'
    THROW 50214, 'The version 1 install must make its database the provisioner''s default.', 1;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
IF (SELECT default_database_name FROM sys.server_principals WHERE name = N'tiresias_provisioner') <> N'$(BrokerDatabase)'
    THROW 50215, 'The broker script must make the broker database the provisioner''s default.', 1;
-- Enrolment refuses a per-database install: it must be adopted.
DECLARE @Error int = 0;
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'AppV1';
BEGIN TRY
    EXEC tir.EnrollDatabase @Database = N'AppV1';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @Error <> 50014
    THROW 50211, 'EnrollDatabase must refuse a per-database install with 50014.', 1;
GO
-- Interrupted after the freeze: the first DROP LOGIN of the drain fails.
CREATE TRIGGER stop_login_drops ON ALL SERVER FOR DROP_LOGIN AS THROW 50999, 'Interrupted.', 1;
GO
DECLARE @Error int = 0, @V int = -1;
BEGIN TRY
    EXEC tir.AdoptDatabase @Database = N'AppV1';
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @@TRANCOUNT > 0 ROLLBACK;
IF @Error = 0
    THROW 50216, 'The interruption must stop the adoption of AppV1.', 1;
EXEC #ExpectAdopting N'AppV1';
IF SUSER_ID('tir_11112222_write') IS NULL OR OBJECT_ID(N'AppV1.tir.BeginLease') IS NOT NULL
    THROW 50217, 'Interrupted after the freeze, AppV1 must have lost tir.BeginLease and kept its lease.', 1;
-- The stub answers the provisioner (a version 1 install never granted it tir.SchemaVersion).
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC AppV1.tir.SchemaVersion @V OUTPUT;
REVERT;
IF @V <> 0
    THROW 50218, 'A frozen version 1 database must answer the provisioner with version 0.', 1;
GO
DROP TRIGGER stop_login_drops ON ALL SERVER;
GO
EXEC tir.AdoptDatabase @Database = N'AppV1';
GO
:setvar OldLogin tir_11112222_write
:r expect-adopted.sql
EXEC tir.DropLegacyMaster;
IF SUSER_ID('tiresias_signer') IS NOT NULL OR EXISTS (SELECT 1 FROM master.sys.certificates WHERE name = N'tiresias_signing')
    THROW 50213, 'DropLegacyMaster must remove master''s legacy signer once nothing uses it.', 1;
GO

------------------------------------------------------------------------------------------------
-- Version 2, installed beside the broker.
------------------------------------------------------------------------------------------------
:setvar Database AppV2
:r legacy-v2.sql
USE AppV2;
DECLARE @V int, @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT;
EXEC tir.BeginLease '22223333', 'read', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @V <> 2 OR SUSER_ID('tir_22223333_read') IS NULL
    THROW 50230, 'The version 2 install must report version 2 and issue a lease.', 1;
GO
-- Interrupted after its procedures went: the enrolment's first certificate fails.
CREATE TRIGGER stop_certificates ON DATABASE FOR CREATE_CERTIFICATE AS THROW 50999, 'Interrupted.', 1;
GO
USE [$(BrokerDatabase)];
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'AppV2';
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.AdoptDatabase @Database = N'AppV2', @TrustTriggers = 1;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @@TRANCOUNT > 0 ROLLBACK;
IF @Error = 0
    THROW 50231, 'The interruption must stop the adoption of AppV2.', 1;
EXEC #ExpectAdopting N'AppV2';
IF SUSER_ID('tir_22223333_read') IS NOT NULL OR OBJECT_ID(N'AppV2.tir.EndLease') IS NOT NULL
    OR EXISTS (SELECT 1 FROM [$(BrokerDatabase)].tir.[Database] WHERE Name = N'AppV2')
    THROW 50232, 'Interrupted after step 5, AppV2 must be drained, without its procedures, and not enrolled yet.', 1;
GO
USE AppV2;
DROP TRIGGER stop_certificates ON DATABASE;
GO
USE [$(BrokerDatabase)];
EXEC tir.AdoptDatabase @Database = N'AppV2';
GO
:setvar OldLogin tir_22223333_read
:r expect-adopted.sql
EXEC tir.DropLegacyMaster;
GO

------------------------------------------------------------------------------------------------
-- Version 3, its certificate's private key removed (the hardening its header suggests).
------------------------------------------------------------------------------------------------
:setvar Database AppV3
:r legacy-v3-setup.sql
USE AppV3;
ALTER CERTIFICATE tiresias_signing REMOVE PRIVATE KEY;
DECLARE @V int, @S varchar(16), @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @V OUTPUT, @S OUTPUT;
EXEC tir.BeginLease '33334444', 'write', @End, @Login OUTPUT, @Password OUTPUT;
REVERT;
IF @V <> 3 OR @S <> 'intact' OR SUSER_ID('tir_33334444_write') IS NULL
    THROW 50240, 'The version 3 install must report version 3, intact, and issue a lease.', 1;
GO
-- Interrupted after the enrolment: dropping the old certificate's user fails.
CREATE TRIGGER keep_signer ON DATABASE FOR DROP_USER AS
BEGIN
    IF EVENTDATA().value('(/EVENT_INSTANCE/ObjectName)[1]', 'sysname') = N'tiresias_signer'
        THROW 50999, 'Interrupted.', 1;
END;
GO
USE [$(BrokerDatabase)];
EXEC tir.AllowDatabase @Kind = 'exact', @Name = N'AppV3';
DECLARE @Error int = 0;
BEGIN TRY
    EXEC tir.AdoptDatabase @Database = N'AppV3', @TrustTriggers = 1;
END TRY
BEGIN CATCH
    SET @Error = ERROR_NUMBER();
END CATCH;
IF @@TRANCOUNT > 0 ROLLBACK;
IF @Error = 0
    THROW 50241, 'The interruption must stop the adoption of AppV3.', 1;
EXEC #ExpectAdopting N'AppV3';
IF SUSER_ID('tir_33334444_write') IS NOT NULL
    OR NOT EXISTS (SELECT 1 FROM AppV3.tir.Lease WHERE LoginName = N'tir_33334444_write' AND EndReason = 'killed')
    OR NOT EXISTS (SELECT 1 FROM [$(BrokerDatabase)].tir.[Database] WHERE Name = N'AppV3' AND UnenrolledAt IS NULL)
    THROW 50242, 'Interrupted after step 6, AppV3 must be drained (its lease logged killed) and enrolled.', 1;
GO
USE AppV3;
DROP TRIGGER keep_signer ON DATABASE;
GO
USE [$(BrokerDatabase)];
EXEC tir.AdoptDatabase @Database = N'AppV3';
GO
:setvar OldLogin tir_33334444_write
:r expect-adopted.sql
EXEC tir.DropLegacyMaster;
IF SUSER_ID('tiresias_signer') IS NOT NULL OR EXISTS (SELECT 1 FROM master.sys.certificates WHERE name = N'tiresias_signing')
    THROW 50213, 'DropLegacyMaster must remove master''s legacy signer once nothing uses it.', 1;
-- Adopted, then unenrolled: no marker left, a plain database.
DECLARE @Markers nvarchar(max);
EXEC tir.UnenrollDatabase @Database = N'AppV3';
EXEC tir.LegacyMarkers @Database = N'AppV3', @Markers = @Markers OUTPUT;
IF @Markers IS NOT NULL
    THROW 50243, 'An adopted, then unenrolled, database must hold no legacy marker.', 1;
GO
