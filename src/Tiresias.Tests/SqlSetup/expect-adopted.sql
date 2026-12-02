-- Included by upgrade.sql after each adoption, with :setvar Database and OldLogin: the database is
-- enrolled with a public-key-only certificate, holds no legacy marker, its old lease is gone, and a
-- new lease into it reaches application data and ends.
USE [$(BrokerDatabase)];
GO
DECLARE @Markers nvarchar(max), @KeyType char(2);
EXEC tir.LegacyMarkers @Database = N'$(Database)', @Markers = @Markers OUTPUT;
IF @Markers IS NOT NULL
    THROW 50221, 'Adopting $(Database) must remove every legacy marker.', 1;
IF SUSER_ID(N'$(OldLogin)') IS NOT NULL
    THROW 50222, 'Adopting $(Database) must end the lease $(OldLogin) issued before it.', 1;
SELECT @KeyType = pvt_key_encryption_type FROM [$(Database)].sys.certificates WHERE name = N'tiresias_broker_signing';
IF ISNULL(@KeyType, '-') <> 'NA'
    THROW 50223, 'The adopted $(Database) must hold the broker certificate''s public key only.', 1;
DECLARE @Version int, @Signatures varchar(16), @Mode varchar(16), @Broker int, @Target varchar(16), @TargetVersion int, @TargetSignature varchar(16), @Tidy bit,
        @Login sysname, @Password nvarchar(128), @End datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.SchemaVersion @Version OUTPUT, @Signatures OUTPUT, N'$(Database)', @Mode OUTPUT, @Broker OUTPUT, @Target OUTPUT, @TargetVersion OUTPUT, @TargetSignature OUTPUT, @Tidy OUTPUT;
EXEC tir.BeginLease 'feedf00d', 'write', @End, @Login OUTPUT, @Password OUTPUT, N'$(Database)';
REVERT;
IF @Version <> $(CurrentVersion) OR @Mode <> 'server' OR @Target <> 'enrolled' OR @Signatures <> 'intact' OR @TargetSignature <> 'intact'
    THROW 50224, 'The adopted $(Database) must be enrolled at the current version with intact signatures.', 1;
USE [$(Database)];
EXECUTE AS USER = @Login;
IF ISNULL(HAS_PERMS_BY_NAME('orders.Items', 'OBJECT', 'UPDATE'), 0) <> 1
    THROW 50225, 'A lease into the adopted $(Database) must reach application data.', 1;
REVERT;
USE [$(BrokerDatabase)];
EXECUTE AS LOGIN = 'tiresias_provisioner';
EXEC tir.EndLease 'feedf00d', 'killed';
REVERT;
IF SUSER_ID(@Login) IS NOT NULL OR NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = @Login AND EndReason = 'killed')
    THROW 50226, 'Ending a lease after the adoption of $(Database) must drop its login and log why.', 1;
GO
