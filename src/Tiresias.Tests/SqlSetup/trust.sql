-- The broker database's trust rules, one case per rule: each breach turns up in the trust check
-- (trust-check.sql, the block between the trust-check markers of 01-tiresias-broker.sql, which the
-- app's setup runs read-only), and undoing it clears it. Run by Test-SqlPermissions.ps1 after
-- server.sql, in the working folder where it wrote trust-check.sql beside a copy of the broker
-- script; it then checks that 01 run by hand THROWs 50015 on a breach.
:on error exit
USE [$(BrokerDatabase)];
GO
CREATE PROCEDURE #Expect @Case nvarchar(200), @Pattern nvarchar(400) AS
BEGIN
    DECLARE @Found nvarchar(max) = (SELECT STRING_AGG(CAST(Problem AS nvarchar(max)), N'; ') FROM #TrustProblems), @Message nvarchar(2048);
    IF @Pattern IS NULL AND @Found IS NOT NULL
    BEGIN
        SET @Message = LEFT(CONCAT(@Case, N': the broker database must be trusted, but the check found: ', @Found), 2048);
        THROW 50400, @Message, 1;
    END;
    IF @Pattern IS NOT NULL AND NOT EXISTS (SELECT 1 FROM #TrustProblems WHERE Problem LIKE N'%' + @Pattern + N'%' ESCAPE N'\')
    BEGIN
        SET @Message = LEFT(CONCAT(@Case, N': the trust check must report ', @Pattern, N', but found: ', ISNULL(@Found, N'nothing')), 2048);
        THROW 50401, @Message, 1;
    END;
END;
GO
CREATE LOGIN alice_owner WITH PASSWORD = '$(ProvisionerPassword)';
CREATE USER alice WITHOUT LOGIN;
GO
:r trust-check.sql
GO
EXEC #Expect N'A fresh broker database', NULL;
GO

-- Settings.
ALTER AUTHORIZATION ON DATABASE::[$(BrokerDatabase)] TO alice_owner;
GO
:r trust-check.sql
GO
EXEC #Expect N'A non-sysadmin owner', N'its owner \[alice_owner] is not a sysadmin';
DECLARE @Sa nvarchar(max) = N'ALTER AUTHORIZATION ON DATABASE::[$(BrokerDatabase)] TO ' + QUOTENAME(SUSER_SNAME(0x01)) + N';';
EXEC (@Sa);
-- A renamed sa still owns it by SID.
DECLARE @Rename nvarchar(max) = N'ALTER LOGIN ' + QUOTENAME(SUSER_SNAME(0x01)) + N' WITH NAME = renamed_admin;';
EXEC (@Rename);
GO
:r trust-check.sql
GO
EXEC #Expect N'A renamed sa as owner', NULL;
DECLARE @Back nvarchar(max) = N'ALTER LOGIN renamed_admin WITH NAME = sa;';
EXEC (@Back);
ALTER DATABASE [$(BrokerDatabase)] SET TRUSTWORTHY ON;
GO
:r trust-check.sql
GO
EXEC #Expect N'TRUSTWORTHY', N'TRUSTWORTHY is on';
ALTER DATABASE [$(BrokerDatabase)] SET TRUSTWORTHY OFF;
ALTER DATABASE [$(BrokerDatabase)] SET DB_CHAINING ON;
GO
:r trust-check.sql
GO
EXEC #Expect N'Chaining', N'cross-database ownership chaining is on';
ALTER DATABASE [$(BrokerDatabase)] SET DB_CHAINING OFF;
GO
CREATE TRIGGER watch_ddl ON DATABASE FOR DDL_DATABASE_LEVEL_EVENTS AS BEGIN SET NOCOUNT ON; END;
GO
:r trust-check.sql
GO
EXEC #Expect N'An enabled DDL trigger', N'the database DDL trigger \[watch_ddl] is enabled';
DISABLE TRIGGER watch_ddl ON DATABASE;
GO
:r trust-check.sql
GO
EXEC #Expect N'A disabled DDL trigger', NULL;
DROP TRIGGER watch_ddl ON DATABASE;
GO

-- Ownership.
ALTER AUTHORIZATION ON SCHEMA::tir TO alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'Schema tir owned by another', N'schema tir is owned by \[alice]%';
ALTER AUTHORIZATION ON SCHEMA::tir TO dbo;
ALTER AUTHORIZATION ON OBJECT::tir.Allowed TO alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'A tir object owned by another', N'tir.\[Allowed] is owned by \[alice]%';
ALTER AUTHORIZATION ON OBJECT::tir.Allowed TO SCHEMA OWNER;
ALTER AUTHORIZATION ON CERTIFICATE::tiresias_broker_signing TO alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'The certificate owned by another', N'the certificate tiresias_broker_signing is owned by \[alice]%';
ALTER AUTHORIZATION ON CERTIFICATE::tiresias_broker_signing TO dbo;
GO

-- Signatures: a seventh module signed by the broker certificate.
CREATE PROCEDURE tir.Seventh AS SELECT 1;
GO
ADD SIGNATURE TO tir.Seventh BY CERTIFICATE tiresias_broker_signing;
GO
:r trust-check.sql
GO
EXEC #Expect N'A seventh signed module', N'the broker certificate signs \[tir].\[Seventh]%';
DROP PROCEDURE tir.Seventh;
GO

-- Role memberships: each fixed role, and one reached through nested roles.
ALTER ROLE db_datawriter ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'db_datawriter', N'\[alice] is a member of db_datawriter';
ALTER ROLE db_datawriter DROP MEMBER alice;
ALTER ROLE db_ddladmin ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'db_ddladmin', N'\[alice] is a member of db_ddladmin';
ALTER ROLE db_ddladmin DROP MEMBER alice;
ALTER ROLE db_securityadmin ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'db_securityadmin', N'\[alice] is a member of db_securityadmin';
ALTER ROLE db_securityadmin DROP MEMBER alice;
ALTER ROLE db_accessadmin ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'db_accessadmin', N'\[alice] is a member of db_accessadmin';
ALTER ROLE db_accessadmin DROP MEMBER alice;
CREATE ROLE outer_role;
CREATE ROLE inner_role;
ALTER ROLE db_owner ADD MEMBER outer_role;
ALTER ROLE outer_role ADD MEMBER inner_role;
ALTER ROLE inner_role ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'db_owner through nested roles', N'\[outer_role] is a member of db_owner';
ALTER ROLE inner_role DROP MEMBER alice;
ALTER ROLE outer_role DROP MEMBER inner_role;
ALTER ROLE db_owner DROP MEMBER outer_role;
DROP ROLE inner_role;
DROP ROLE outer_role;
GO

-- Rights that could change the procedures, tables or certificate.
GRANT CONTROL ON CERTIFICATE::tiresias_broker_signing TO alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'CONTROL on the certificate', N'\[alice] holds CONTROL on the broker certificate';
REVOKE CONTROL ON CERTIFICATE::tiresias_broker_signing FROM alice;
CREATE ROLE builders;
GRANT CREATE PROCEDURE TO builders;
ALTER ROLE builders ADD MEMBER alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'A role holding CREATE PROCEDURE', N'\[builders] holds CREATE PROCEDURE on the database';
ALTER ROLE builders DROP MEMBER alice;
DROP ROLE builders;
GRANT INSERT ON OBJECT::tir.Allowed TO public;
GO
:r trust-check.sql
GO
EXEC #Expect N'public with INSERT', N'\[public] holds INSERT on tir.\[Allowed]';
REVOKE INSERT ON OBJECT::tir.Allowed FROM public;
GRANT EXECUTE ON SCHEMA::tir TO public;
GO
:r trust-check.sql
GO
EXEC #Expect N'public with EXECUTE on tir', N'\[public] holds EXECUTE on schema tir';
REVOKE EXECUTE ON SCHEMA::tir FROM public;
GRANT ALTER ANY SCHEMA TO guest;
GO
:r trust-check.sql
GO
EXEC #Expect N'guest with ALTER ANY SCHEMA', N'\[guest] holds ALTER ANY SCHEMA on the database';
REVOKE ALTER ANY SCHEMA FROM guest;
GRANT IMPERSONATE ON USER::dbo TO alice;
GO
:r trust-check.sql
GO
EXEC #Expect N'IMPERSONATE on dbo', N'\[alice] holds IMPERSONATE on dbo';
REVOKE IMPERSONATE ON USER::dbo FROM alice;
-- Tiresias' own users: anything beyond their exact rights.
GRANT SELECT ON OBJECT::tir.Lease TO tiresias_provisioner;
GO
:r trust-check.sql
GO
EXEC #Expect N'The provisioner reading the lease log', N'\[tiresias_provisioner] holds SELECT on tir.\[Lease]';
REVOKE SELECT ON OBJECT::tir.Lease FROM tiresias_provisioner;
GRANT EXECUTE ON OBJECT::tir.BeginLease TO tiresias_cleanup;
GO
:r trust-check.sql
GO
EXEC #Expect N'tiresias_cleanup beginning leases', N'\[tiresias_cleanup] holds EXECUTE on tir.\[BeginLease]';
REVOKE EXECUTE ON OBJECT::tir.BeginLease FROM tiresias_cleanup;
GRANT VIEW DEFINITION TO tiresias_broker_signer;
GO
:r trust-check.sql
GO
EXEC #Expect N'The broker signer beyond schema tir', N'\[tiresias_broker_signer] holds VIEW DEFINITION on the database';
REVOKE VIEW DEFINITION FROM tiresias_broker_signer;
-- A DENY is no right.
DENY INSERT ON SCHEMA::tir TO public;
GO
:r trust-check.sql
GO
EXEC #Expect N'A DENY to public', NULL;
REVOKE INSERT ON SCHEMA::tir FROM public;
GO

-- A sysadmin owner other than sa passes, and the script sets sa.
CREATE LOGIN bob_admin WITH PASSWORD = '$(ProvisionerPassword)';
ALTER SERVER ROLE sysadmin ADD MEMBER bob_admin;
ALTER AUTHORIZATION ON DATABASE::[$(BrokerDatabase)] TO bob_admin;
GO
:r trust-check.sql
GO
EXEC #Expect N'A sysadmin owner', NULL;
GO
:r 01-tiresias-broker.sql
USE [$(BrokerDatabase)];
GO
IF (SELECT owner_sid FROM sys.databases WHERE database_id = DB_ID()) <> 0x01
    THROW 50402, 'The broker script must give a sysadmin-owned broker database to sa.', 1;
DROP LOGIN bob_admin;
DROP USER alice;
DROP LOGIN alice_owner;
GO
:r trust-check.sql
GO
EXEC #Expect N'After every case', NULL;
GO
