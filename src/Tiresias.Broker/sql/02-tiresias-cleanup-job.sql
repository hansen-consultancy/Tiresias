/*
    Tiresias failsafe: two SQL Agent jobs, both owned by tiresias_cleanup (schema version 4, #197).
    The broker drops a lease's logins itself at lease end (tir.EndLease); these jobs cover a broker
    that died mid-lease, so a temporary login never outlives its expiry by more than one run.

      "Tiresias cleanup", every CleanupMinutes minutes: tir.DropExpired drops expired logins in every
      database, closes lease rows whose login was dropped by hand and purges ended rows older than
      RetainDays days (0 keeps the lease log forever). Server DDL only: no tenant code runs, so no
      tenant can stop it.
      "Tiresias tidy", hourly: tir.TidyUsers drops the inert users left in enrolled databases, one
      database at a time; a database with an enabled DDL trigger is skipped and reported by the doctor.

    Run after 01-tiresias-broker.sql, as a sysadmin, with the same BrokerDatabase. Idempotent: jobs of
    the same names are replaced. The app's SQL Server setup runs it with RetainDays=90 CleanupMinutes=15;
    pass your own by hand:

        sqlcmd -S <host> -E -i 02-tiresias-cleanup-job.sql -v BrokerDatabase="Tiresias" RetainDays=90 CleanupMinutes=15

    The jobs run as tiresias_cleanup, which holds EXECUTE on those two procedures and nothing else;
    their signatures carry the rights. Never disable tiresias_cleanup: SQL Agent fails the steps of a
    disabled owner (01-tiresias-broker.sql enables it again on every run). SQL Agent must be
    running. Express has no Agent: there, schedule these from Task Scheduler instead, every
    CleanupMinutes minutes and hourly. Each must switch to tiresias_cleanup first: a bare EXEC would
    run as the task's own (sysadmin) account, and a tenant's DDL trigger with it.

        sqlcmd -S <host> -E -d Tiresias -Q "EXECUTE AS LOGIN = N'tiresias_cleanup' WITH NO REVERT; EXEC tir.DropExpired @RetainDays = 90;"
        sqlcmd -S <host> -E -d Tiresias -Q "EXECUTE AS LOGIN = N'tiresias_cleanup' WITH NO REVERT; EXEC tir.TidyUsers;"
*/
:on error exit
SET NOCOUNT ON;
GO
USE msdb;
GO
-- Checked before the old jobs go, so a bad value never leaves the server without them.
IF $(CleanupMinutes) NOT BETWEEN 1 AND 720 OR $(RetainDays) NOT BETWEEN 0 AND 36500
    THROW 50010, N'CleanupMinutes must be 1 to 720 and RetainDays 0 to 36500.', 1;
IF SUSER_ID(N'tiresias_cleanup') IS NULL
    THROW 50010, N'Run 01-tiresias-broker.sql first: the login tiresias_cleanup is missing.', 1;

DECLARE @Job sysname = N'Tiresias cleanup';
IF EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = @Job)
    EXEC dbo.sp_delete_job @job_name = @Job, @delete_unused_schedule = 1;
EXEC dbo.sp_add_job
    @job_name = @Job,
    @description = N'Drops expired logins issued by Tiresias. See src/Tiresias.Broker/sql.',
    @owner_login_name = N'tiresias_cleanup',
    @enabled = 1;
EXEC dbo.sp_add_jobstep
    @job_name = @Job,
    @step_name = N'tir.DropExpired',
    @subsystem = N'TSQL',
    @database_name = N'$(BrokerDatabase)',
    @command = N'EXEC tir.DropExpired @RetainDays = $(RetainDays);',
    @retry_attempts = 0,
    @on_success_action = 1,
    @on_fail_action = 2;
EXEC dbo.sp_add_jobschedule
    @job_name = @Job,
    @name = N'Every $(CleanupMinutes) minutes',
    @enabled = 1,
    @freq_type = 4,              -- daily
    @freq_interval = 1,
    @freq_subday_type = 4,       -- minutes
    @freq_subday_interval = $(CleanupMinutes),
    @active_start_time = 0;
EXEC dbo.sp_add_jobserver @job_name = @Job, @server_name = N'(local)';

SET @Job = N'Tiresias tidy';
IF EXISTS (SELECT 1 FROM dbo.sysjobs WHERE name = @Job)
    EXEC dbo.sp_delete_job @job_name = @Job, @delete_unused_schedule = 1;
EXEC dbo.sp_add_job
    @job_name = @Job,
    @description = N'Drops the users of ended Tiresias logins in enrolled databases. See src/Tiresias.Broker/sql.',
    @owner_login_name = N'tiresias_cleanup',
    @enabled = 1;
EXEC dbo.sp_add_jobstep
    @job_name = @Job,
    @step_name = N'tir.TidyUsers',
    @subsystem = N'TSQL',
    @database_name = N'$(BrokerDatabase)',
    @command = N'EXEC tir.TidyUsers;',
    @retry_attempts = 0,
    @on_success_action = 1,
    @on_fail_action = 2;
EXEC dbo.sp_add_jobschedule
    @job_name = @Job,
    @name = N'Hourly',
    @enabled = 1,
    @freq_type = 4,
    @freq_interval = 1,
    @freq_subday_type = 8,       -- hours
    @freq_subday_interval = 1,
    @active_start_time = 0;
EXEC dbo.sp_add_jobserver @job_name = @Job, @server_name = N'(local)';
GO
