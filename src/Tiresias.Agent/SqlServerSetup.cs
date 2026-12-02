using System.Data;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;
using Tiresias.Policy;
using Tiresias.Sql;
using Tiresias.Vault;

namespace Tiresias.Agent;

/// <summary>How the one-off administrator connection signs in. Nothing about it is kept.</summary>
/// <param name="User"><c>null</c> for Windows authentication as the signed-in user.</param>
public sealed record SqlAdminSignIn(string? User = null, string? Password = null);

/// <summary>A secret the setup has a value for, sealed by <see cref="SqlServerSetup.Seal"/>; the value is never a member that prints.</summary>
/// <param name="IsNew">The vault has no such secret yet.</param>
/// <param name="AfterApproval">Points the secret at the broker database: seal only once the vault change is approved.</param>
public sealed record PendingSeal(string SecretSlug, bool IsNew, bool AfterApproval)
{
    internal byte[]? Value;
}

/// <param name="Services">The vault services to save, which the caller has the user approve.</param>
/// <param name="Warnings">What didn't work but doesn't stop the service working, e.g. no cleanup job.</param>
public sealed record SqlServerSetupResult(IReadOnlyList<Service> Services, IReadOnlyList<PendingSeal> Seals, IReadOnlyList<string> Warnings);

/// <summary>
/// Sets a SQL Server up for per-lease logins from the app, in server mode: one broker database
/// (<c>01-tiresias-broker.sql</c>) leasing into enrolled databases, with the cleanup jobs where SQL
/// Server Agent runs. <see cref="ObserveAsync"/> reads what the instance holds, the planner decides,
/// <see cref="RunAsync"/> runs the plan over one administrator connection and proves the provisioner
/// with a trial lease; <see cref="Seal"/> seals, before and after the caller's approval. The
/// administrator's password is used for that connection only. The logon trigger (<c>03</c>) is never
/// applied: it would refuse the very logins this hands to applications on other PCs.
/// </summary>
public static class SqlServerSetup
{
    const string Provisioner = "tiresias_provisioner";

    /// <summary>Reads, as the sysadmin and changing nothing, what the planner needs about the instance.</summary>
    /// <param name="pastedProvisioner">A provisioner password someone pasted, tried only for <see cref="SqlServerFacts.PastedSignsIn"/>; empty for none.</param>
    /// <exception cref="InvalidOperationException">Can't connect or not a sysadmin; the message says which.</exception>
    public static async Task<SqlServerFacts> ObserveAsync(SqlServerSetupInput input, VaultDocument vault, HelloKeyWrapper hello,
        SqlAdminSignIn admin, ReadOnlyMemory<char> pastedProvisioner, bool trustServerCertificate, CancellationToken ct)
    {
        var form = SqlServerSetupPlanner.Plan(input, vault);
        if (form.Service is not { } service)
            throw new InvalidOperationException(form.Problems[0].Message);
        await using var connection = await OpenAdminAsync(form.Server, admin, trustServerCertificate, ct);
        if (await ScalarAsync<int?>(connection, "SELECT IS_SRVROLEMEMBER(N'sysadmin');", ct) != 1)
            throw new InvalidOperationException($"{Describe(admin)} isn't a sysadmin on {form.Server}; the setup creates logins and a server certificate, which needs one.");

        var version = await ScalarAsync<string>(connection, "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(32)) + N' ' + CAST(SERVERPROPERTY('Edition') AS nvarchar(64));", ct) ?? "";
        var hasAgent = await ScalarAsync<int>(connection, "SELECT COUNT(*) FROM sys.dm_server_services WHERE servicename LIKE N'SQL Server Agent%' AND status = 4;", ct) > 0;
        var sqlAuth = await ScalarAsync<int?>(connection, "SELECT CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int);", ct) == 0;
        var masterObjects = await ScalarAsync<int>(connection,
            "SELECT CASE WHEN CERT_ID(N'tiresias_broker_signing') IS NOT NULL OR SUSER_ID(N'tiresias_broker_signer') IS NOT NULL THEN 1 ELSE 0 END;", ct) == 1;
        var provisionerExists = await ScalarAsync<int?>(connection, $"SELECT SUSER_ID(N'{Provisioner}');", ct) is not null;
        var cleanupUsable = await ScalarAsync<int>(connection,
            "SELECT COUNT(*) FROM sys.sql_logins WHERE name = N'tiresias_cleanup' AND is_disabled = 0 AND is_expiration_checked = 0;", ct) > 0;
        var legacyJobs = await NamesAsync(connection, "SELECT name FROM msdb.dbo.sysjobs WHERE name LIKE N'Tiresias cleanup (%)';", ct);

        // One pass over every user database, as the sysadmin: what it holds of Tiresias.
        var unreadable = new List<string>();
        var catalog = new List<(string Name, bool BeginLease, bool OtherMarker, bool Broker, IReadOnlyList<string> Triggers, byte[]? SignerSid, int Id, DateTime Created)>();
        foreach (var (name, id, created, readable) in await DatabasesAsync(connection, ct))
        {
            if (!readable)
            {
                unreadable.Add(name);
                continue;
            }
            var db = Bracket(name);
            await using var command = new SqlCommand($"""
                EXEC {db}.sys.sp_executesql N'
                    SELECT CASE WHEN OBJECT_ID(N''tir.BeginLease'') IS NOT NULL THEN 1 ELSE 0 END,
                           CASE WHEN OBJECT_ID(N''tir.EndLease'') IS NOT NULL OR OBJECT_ID(N''tir.DropLogins'') IS NOT NULL OR OBJECT_ID(N''tir.DropExpired'') IS NOT NULL
                                  OR OBJECT_ID(N''tir.LeasePrincipal'') IS NOT NULL OR DATABASE_PRINCIPAL_ID(N''tiresias_signer'') IS NOT NULL
                                  OR CERT_ID(N''tiresias_signing'') IS NOT NULL THEN 1 ELSE 0 END,
                           CASE WHEN OBJECT_ID(N''tir.[Database]'', N''U'') IS NOT NULL AND OBJECT_ID(N''tir.Allowed'', N''U'') IS NOT NULL
                                  AND CERT_ID(N''tiresias_broker_signing'') IS NOT NULL
                                  AND EXISTS (SELECT 1 FROM sys.certificates WHERE name = N''tiresias_broker_signing'' AND pvt_key_encryption_type <> ''NA'') THEN 1 ELSE 0 END,
                           (SELECT STRING_AGG(name, NCHAR(10)) FROM sys.triggers WHERE parent_class = 0 AND is_disabled = 0),
                           (SELECT sid FROM sys.database_principals WHERE name = N''tiresias_broker_signer'');';
                """, connection);
            await using var reader = await command.ExecuteReaderAsync(ct);
            if (!await reader.ReadAsync(ct))
                continue;
            catalog.Add((name, reader.GetInt32(0) == 1, reader.GetInt32(1) == 1 || legacyJobs.Contains($"Tiresias cleanup ({name})"), reader.GetInt32(2) == 1,
                reader.IsDBNull(3) ? [] : reader.GetString(3).Split('\n'), reader.IsDBNull(4) ? null : (byte[])reader.GetValue(4), id, created));
        }

        var brokers = catalog.Where(d => d.Broker).Select(d => d.Name).ToList();
        int? brokerVersion = null;
        var keyUsable = true;
        IReadOnlyList<string> untrusted = [];
        IReadOnlyList<SqlAllowEntry> allowlist = [];
        var enrolments = new List<(string Name, int Id, DateTime Created, bool TidyBlocked)>();
        byte[]? brokerSigner = null;
        var brokerName = brokers.Count == 1 ? brokers[0] : input.BrokerDatabase ?? SqlServerSetupPlanner.DefaultBrokerDatabase;
        if (brokers.Count == 1)
        {
            var broker = Bracket(brokerName);
            brokerVersion = await BrokerVersionAsync(connection, broker, ct);
            keyUsable = await ScalarAsync<int>(connection,
                $"EXEC {broker}.sys.sp_executesql N'SELECT CASE WHEN SIGNBYCERT(CERT_ID(N''tiresias_broker_signing''), N''probe'') IS NULL THEN 0 ELSE 1 END;';", ct) == 1;
            untrusted = await TrustProblemsAsync(connection, broker, ct);
            allowlist = await AllowlistAsync(connection, broker, ct);
            brokerSigner = catalog.First(d => d.Name == brokerName).SignerSid;
            await using var rows = new SqlCommand($"""
                SELECT Name, DatabaseId, CreateDate,
                       CASE WHEN (TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL) OR TidySkippedAt IS NOT NULL THEN 1 ELSE 0 END
                FROM {broker}.tir.[Database] WHERE UnenrolledAt IS NULL;
                """, connection);
            await using var reader = await rows.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
                enrolments.Add((reader.GetString(0), reader.GetInt32(1), reader.GetDateTime(2), reader.GetInt32(3) == 1));
        }
        else if (await ScalarAsync<int?>(connection, "SELECT DB_ID(@db);", ct, ("@db", brokerName)) is not null)
            untrusted = await TrustProblemsAsync(connection, Bracket(brokerName), ct);

        var databases = new List<SqlDatabaseFact>();
        foreach (var d in catalog.Where(d => !d.Broker))
        {
            var enrolment = enrolments.FirstOrDefault(e => string.Equals(e.Name, d.Name, StringComparison.Ordinal));
            var (kind, versionOf) = d.BeginLease ? (SqlDatabaseKind.PerDatabase, await LegacyVersionAsync(connection, d.Name, ct))
                : d.OtherMarker ? (SqlDatabaseKind.Adopting, (int?)null)
                : enrolment.Name is null ? (SqlDatabaseKind.Plain, (int?)null)
                : enrolment.Id == d.Id && enrolment.Created == d.Created && brokerSigner is not null && d.SignerSid is not null && d.SignerSid.SequenceEqual(brokerSigner)
                    ? (SqlDatabaseKind.Enrolled, (int?)null)
                    : (SqlDatabaseKind.Broken, (int?)null);
            databases.Add(new(d.Name, kind, versionOf, allowlist.Any(e => SqlDatabaseNames.Matches(e, d.Name)), d.Triggers, enrolment.Name is not null && enrolment.TidyBlocked));
        }

        // This vault's provisioner secrets on the instance: where each points and whether it signs in, never the value.
        var secrets = new List<SqlSecretFact>();
        foreach (var slug in vault.Services.Where(s => s.Upstream.Scheme == "mssql" && string.Equals(s.Upstream.Host, service.Upstream.Host, StringComparison.OrdinalIgnoreCase))
            .SelectMany(s => s.Grants).Where(g => g.IssuesLogins).Select(g => g.SecretSlug).Distinct(StringComparer.Ordinal))
        {
            if (ReadSecret(slug, hello) is not { } value)
                continue;
            SqlConnectionStringBuilder builder;
            try
            {
                builder = new SqlConnectionStringBuilder(value);
            }
            catch (ArgumentException)
            {
                continue;
            }
            secrets.Add(new(slug, builder.DataSource, builder.InitialCatalog, sqlAuth && await SignsInAsync(new SqlConnectionStringBuilder(value) { InitialCatalog = "master" }.ConnectionString, ct)));
        }
        var pastedSignsIn = sqlAuth && pastedProvisioner.Length > 0
            && await SignsInAsync(ConnectionString(form.Server, new(Provisioner, pastedProvisioner.ToString()), trustServerCertificate, "master"), ct);

        return new(version, hasAgent, sqlAuth, brokers, masterObjects, brokerVersion, keyUsable, untrusted,
            provisionerExists, cleanupUsable, pastedSignsIn, unreadable, allowlist, databases, secrets);
    }

    /// <summary>Runs the plan's SQL and a trial lease; seals nothing (<see cref="Seal"/> does, around the approval).</summary>
    /// <returns>The services to save, which the caller has the user approve, and the values to seal.</returns>
    /// <exception cref="InvalidOperationException">A step failed; the message names it. Nothing is sealed, except that once the
    /// provisioner's password changed, the secrets that sign in as it are sealed again with it (password only), so the failure
    /// doesn't lose it.</exception>
    public static async Task<SqlServerSetupResult> RunAsync(SqlServerSetupPlan plan, SqlAdminSignIn admin, ReadOnlyMemory<char> pastedProvisioner,
        bool trustServerCertificate, HelloKeyWrapper hello, IProgress<string> progress, CancellationToken ct)
    {
        if (plan.Service is null || plan.ProvisionerSource is not { } source)
            throw new InvalidOperationException("The plan has problems.");
        var warnings = new List<string>(plan.Warnings);
        var broker = Bracket(plan.BrokerDatabase);
        var password = source.Kind switch
        {
            SqlProvisionerSourceKind.New or SqlProvisionerSourceKind.Rotate => NewPassword(),
            SqlProvisionerSourceKind.Pasted => pastedProvisioner.ToString(),
            _ => ReadSecret(source.SecretSlug!, hello) is { } value ? new SqlConnectionStringBuilder(value).Password
                : throw new InvalidOperationException($"{source.SecretSlug} can't be read from this vault any more; set up again."),
        };

        var provisioner = ConnectionString(plan.Server, new(Provisioner, password), trustServerCertificate, plan.BrokerDatabase);
        var passwordChanged = false;
        try
        {
            await using (var connection = await OpenAdminAsync(plan.Server, admin, trustServerCertificate, ct))
                foreach (var step in plan.Actions)
                    switch (step.Action)
                    {
                        case SqlSetupAction.ReplaceBrokerKey:
                            progress.Report(step.Text);
                            await ExecuteAsync(connection, ReplaceBrokerKey(broker), ct);
                            break;
                        case SqlSetupAction.InstallBroker:
                            progress.Report(step.Text);
                            // A fresh password every run: 01 uses it only when the login doesn't exist yet.
                            await RunScriptAsync(connection, "01-tiresias-broker.sql",
                                plan.ScriptVariables(source.Kind == SqlProvisionerSourceKind.New ? password : NewPassword()), ct);
                            passwordChanged |= source.Kind == SqlProvisionerSourceKind.New;
                            break;
                        case SqlSetupAction.AllowDatabase:
                            progress.Report(step.Text);
                            await ProcedureAsync(connection, $"{broker}.tir.AllowDatabase", ct, ("@Kind", "exact"), ("@Name", step.Database!));
                            break;
                        case SqlSetupAction.Adopt:
                            progress.Report(step.Text);
                            await ProcedureAsync(connection, $"{broker}.tir.AdoptDatabase", ct, ("@Database", step.Database!));
                            break;
                        case SqlSetupAction.Enroll or SqlSetupAction.Reenroll:
                            progress.Report(step.Text);
                            await ProcedureAsync(connection, $"{broker}.tir.EnrollDatabase", ct, ("@Database", step.Database!));
                            break;
                        case SqlSetupAction.DropLegacyMaster:
                            progress.Report(step.Text);
                            await ProcedureAsync(connection, $"{broker}.tir.DropLegacyMaster", ct);
                            break;
                        case SqlSetupAction.ScheduleCleanup:
                            progress.Report(step.Text);
                            try
                            {
                                await RunScriptAsync(connection, "02-tiresias-cleanup-job.sql", plan.ScriptVariables(NewPassword()), ct);
                            }
                            catch (SqlException e)
                            {
                                warnings.Add($"The cleanup jobs couldn't be scheduled ({e.Message}). Leases still drop their logins when they end; the jobs only catch a broker that stopped mid-lease.");
                            }
                            break;
                        case SqlSetupAction.RotateProvisioner:
                            progress.Report(step.Text);
                            // NewPassword is letters and digits only: nothing to quote.
                            await ExecuteAsync(connection, $"ALTER LOGIN {Provisioner} WITH PASSWORD = N'{password}';", ct);
                            passwordChanged = true;
                            break;
                    }

            progress.Report($"Checking {Provisioner} can start a lease in {plan.Database}");
            await TrialLeaseAsync(plan, provisioner, ct);
        }
        catch (Exception e) when (passwordChanged)
        {
            // The server holds a password nothing else knows: keep it, without pointing anything at the broker database.
            var kept = new SqlServerSetupResult([], PasswordSeals(plan, password, provisioner, hello, [], pointAtBroker: false), []);
            try
            {
                Seal(kept, afterApproval: false, hello);
            }
            finally
            {
                Discard(kept);
            }
            if (e is InvalidOperationException)
                throw new InvalidOperationException($"{e.Message} {Provisioner}'s new password is sealed in this vault; set up again once that's fixed.", e);
            throw;
        }

        return new(plan.Services, PasswordSeals(plan, password, provisioner, hello, warnings, pointAtBroker: true), warnings);
    }

    /// <summary>The secrets that sign in as the provisioner, with <paramref name="password"/>; <paramref name="pointAtBroker"/> also
    /// points the after-approval ones at the broker database, otherwise each keeps its catalog and all seal before approval.</summary>
    static List<PendingSeal> PasswordSeals(SqlServerSetupPlan plan, string password, string provisioner, HelloKeyWrapper hello, List<string> warnings, bool pointAtBroker)
    {
        var vault = VaultEditor.Load();
        var seals = new List<PendingSeal>();
        if (vault.FindSecret(plan.ProvisionerSecret) is null)
            seals.Add(Pending(plan.ProvisionerSecret, isNew: true, afterApproval: false, provisioner));
        foreach (var step in plan.Actions.Where(a => a.Action == SqlSetupAction.ResealService))
        {
            if (ReadSecret(step.SecretSlug!, hello) is not { } current)
            {
                warnings.Add($"{step.SecretSlug} can't be read from this vault, so it wasn't sealed again.");
                continue;
            }
            var builder = new SqlConnectionStringBuilder(current) { UserID = Provisioner, Password = password, IntegratedSecurity = false };
            if (step.AfterApproval && pointAtBroker)
                builder.InitialCatalog = plan.BrokerDatabase;
            seals.Add(Pending(step.SecretSlug!, isNew: false, step.AfterApproval && pointAtBroker, builder.ConnectionString));
        }
        return seals;
    }

    /// <summary>
    /// Seals the result's values due at this point and forgets them: <paramref name="afterApproval"/>
    /// <c>false</c> before the caller's approval (new secrets, password-only reseals), <c>true</c> only
    /// once it succeeded (secrets pointed at the broker database). With no vault change, both at once.
    /// </summary>
    public static void Seal(SqlServerSetupResult result, bool afterApproval, HelloKeyWrapper hello)
    {
        foreach (var seal in result.Seals.Where(s => s.AfterApproval == afterApproval && s.Value is not null))
        {
            try
            {
                VaultEditor.SealSecret(seal.SecretSlug, seal.Value!, hello);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seal.Value);
                seal.Value = null;
            }
        }
    }

    /// <summary>Forgets every value not sealed, e.g. after a declined approval.</summary>
    public static void Discard(SqlServerSetupResult result)
    {
        foreach (var seal in result.Seals.Where(s => s.Value is not null))
        {
            CryptographicOperations.ZeroMemory(seal.Value);
            seal.Value = null;
        }
    }

    static PendingSeal Pending(string slug, bool isNew, bool afterApproval, string value) =>
        new(slug, isNew, afterApproval) { Value = Encoding.UTF8.GetBytes(value) };

    /// <summary>
    /// A real lease into the target, created and ended at once: a permission check alone misses what
    /// the database runs around CREATE USER, such as an auditing DDL trigger.
    /// </summary>
    static async Task TrialLeaseAsync(SqlServerSetupPlan plan, string provisioner, CancellationToken ct)
    {
        await using var check = new SqlConnection(provisioner);
        try
        {
            await check.OpenAsync(ct);
        }
        catch (SqlException e)
        {
            throw new InvalidOperationException($"{Provisioner} can't sign in to {plan.Server} ({e.Message}). Is SQL Server authentication on? (Server properties, Security, SQL Server and Windows Authentication mode, then restart the service.)", e);
        }
        var trial = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        try
        {
            await using (var begin = new SqlCommand("tir.BeginLease", check) { CommandType = CommandType.StoredProcedure })
            {
                begin.Parameters.Add("@LeaseId", SqlDbType.VarChar, 32).Value = trial;
                begin.Parameters.Add("@Grant", SqlDbType.VarChar, 16).Value = "read";
                begin.Parameters.Add("@ExpiresAt", SqlDbType.DateTime2).Value = DateTime.UtcNow.AddMinutes(5);
                begin.Parameters.Add("@Login", SqlDbType.NVarChar, 128).Direction = ParameterDirection.Output;
                begin.Parameters.Add("@Password", SqlDbType.NVarChar, 128).Direction = ParameterDirection.Output;
                begin.Parameters.Add("@Database", SqlDbType.NVarChar, 128).Value = plan.Database;
                await begin.ExecuteNonQueryAsync(ct);
            }
            await using var end = new SqlCommand("tir.EndLease", check) { CommandType = CommandType.StoredProcedure };
            end.Parameters.Add("@LeaseId", SqlDbType.VarChar, 32).Value = trial;
            await end.ExecuteNonQueryAsync(ct);
        }
        catch (SqlException e)
        {
            throw new InvalidOperationException($"{Provisioner} can't start a lease in {plan.Database}: {e.Message}{SqlServerSetupPlanner.TrialLeaseHint(e.Number, e.Message, plan.Database, plan.TargetTriggers)}", e);
        }
    }

    /// <summary>
    /// Drops the broker's signing key so <c>01</c> makes a new one: the six signatures, the
    /// certificate and its user, the database master key, and master's copy and login. Enrolment
    /// again converges every target's copy.
    /// </summary>
    static string ReplaceBrokerKey(string broker) => $"""
        USE {broker};
        DECLARE @Module nvarchar(600), @Sql nvarchar(max);
        DECLARE signed CURSOR LOCAL STATIC READ_ONLY FOR
            SELECT QUOTENAME(OBJECT_SCHEMA_NAME(p.major_id)) + N'.' + QUOTENAME(OBJECT_NAME(p.major_id))
            FROM sys.crypt_properties AS p JOIN sys.certificates AS c ON c.thumbprint = p.thumbprint
            WHERE c.name = N'tiresias_broker_signing' AND p.class = 1;
        OPEN signed;
        FETCH NEXT FROM signed INTO @Module;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            SET @Sql = N'DROP SIGNATURE FROM ' + @Module + N' BY CERTIFICATE tiresias_broker_signing;';
            EXEC (@Sql);
            FETCH NEXT FROM signed INTO @Module;
        END;
        CLOSE signed;
        DEALLOCATE signed;
        IF DATABASE_PRINCIPAL_ID(N'tiresias_broker_signer') IS NOT NULL DROP USER tiresias_broker_signer;
        IF CERT_ID(N'tiresias_broker_signing') IS NOT NULL DROP CERTIFICATE tiresias_broker_signing;
        IF EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = N'##MS_DatabaseMasterKey##')
           AND NOT EXISTS (SELECT 1 FROM sys.certificates WHERE pvt_key_encryption_type = 'MK')
           AND NOT EXISTS (SELECT 1 FROM sys.asymmetric_keys WHERE pvt_key_encryption_type = 'MK')
            DROP MASTER KEY;
        USE master;
        IF SUSER_ID(N'tiresias_broker_signer') IS NOT NULL DROP LOGIN tiresias_broker_signer;
        IF CERT_ID(N'tiresias_broker_signing') IS NOT NULL DROP CERTIFICATE tiresias_broker_signing;
        """;

    static async Task<IReadOnlyList<(string Name, int Id, DateTime Created, bool Readable)>> DatabasesAsync(SqlConnection connection, CancellationToken ct)
    {
        await using var command = new SqlCommand("""
            SELECT name, database_id, create_date,
                   CASE WHEN state = 0 AND user_access <> 1 AND HAS_DBACCESS(name) = 1 THEN 1 ELSE 0 END
            FROM sys.databases WHERE database_id > 4 ORDER BY name;
            """, connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var databases = new List<(string, int, DateTime, bool)>();
        while (await reader.ReadAsync(ct))
            databases.Add((reader.GetString(0), reader.GetInt32(1), reader.GetDateTime(2), reader.GetInt32(3) == 1));
        return databases;
    }

    static async Task<int?> BrokerVersionAsync(SqlConnection connection, string broker, CancellationToken ct)
    {
        await using var command = new SqlCommand($"{broker}.tir.SchemaVersion", connection) { CommandType = CommandType.StoredProcedure };
        var version = command.Parameters.Add("@Version", SqlDbType.Int);
        version.Direction = ParameterDirection.Output;
        var brokerVersion = command.Parameters.Add("@BrokerVersion", SqlDbType.Int);
        brokerVersion.Direction = ParameterDirection.Output;
        try
        {
            await command.ExecuteNonQueryAsync(ct);
            return brokerVersion.Value as int?;
        }
        catch (SqlException)
        {
            return null;
        }
    }

    /// <summary>A per-database install's version, as the sysadmin: 1 without <c>tir.SchemaVersion</c> (2812), <c>null</c> on any other error.</summary>
    static async Task<int?> LegacyVersionAsync(SqlConnection connection, string database, CancellationToken ct)
    {
        await using var command = new SqlCommand($"{Bracket(database)}.tir.SchemaVersion", connection) { CommandType = CommandType.StoredProcedure };
        var version = command.Parameters.Add("@Version", SqlDbType.Int);
        version.Direction = ParameterDirection.Output;
        try
        {
            await command.ExecuteNonQueryAsync(ct);
            return version.Value as int?;
        }
        catch (SqlException e)
        {
            return e.Number == 2812 ? 1 : null;
        }
    }

    /// <summary>The broker database's trust check: the same block <c>01</c> runs before it changes anything.</summary>
    static async Task<IReadOnlyList<string>> TrustProblemsAsync(SqlConnection connection, string broker, CancellationToken ct)
    {
        var script = Script("01-tiresias-broker.sql");
        var begin = script.IndexOf("-- trust-check begin", StringComparison.Ordinal);
        var end = script.IndexOf("-- trust-check end", StringComparison.Ordinal);
        if (begin < 0 || end < begin)
            throw new InvalidOperationException("01-tiresias-broker.sql has no trust check.");
        await using var command = new SqlCommand($"EXEC {broker}.sys.sp_executesql @Check;", connection);
        command.Parameters.Add("@Check", SqlDbType.NVarChar, -1).Value = script[begin..end] + "\nSELECT Problem FROM #TrustProblems;";
        await using var reader = await command.ExecuteReaderAsync(ct);
        var problems = new List<string>();
        while (await reader.ReadAsync(ct))
            problems.Add(reader.GetString(0));
        return problems;
    }

    static async Task<IReadOnlyList<SqlAllowEntry>> AllowlistAsync(SqlConnection connection, string broker, CancellationToken ct)
    {
        await using var command = new SqlCommand($"SELECT Kind, Name FROM {broker}.tir.Allowed;", connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var entries = new List<SqlAllowEntry>();
        while (await reader.ReadAsync(ct))
            entries.Add(new(reader.GetString(0) == "like" ? SqlAllowKind.Like : SqlAllowKind.Exact, reader.GetString(1)));
        return entries;
    }

    /// <summary>Whether a provisioner value signs in; never says why, so no message can carry it.</summary>
    static async Task<bool> SignsInAsync(string connectionString, CancellationToken ct)
    {
        try
        {
            await using var connection = new SqlConnection(new SqlConnectionStringBuilder(connectionString) { ConnectTimeout = 15, Pooling = false }.ConnectionString);
            await connection.OpenAsync(ct);
            return true;
        }
        catch (Exception e) when (e is SqlException or ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    static async Task<SqlConnection> OpenAdminAsync(string server, SqlAdminSignIn admin, bool trustServerCertificate, CancellationToken ct)
    {
        var connection = new SqlConnection(ConnectionString(server, admin, trustServerCertificate, "master"));
        try
        {
            await connection.OpenAsync(ct);
            return connection;
        }
        catch (SqlException e)
        {
            await connection.DisposeAsync();
            var hint = e.Message.Contains("certificate", StringComparison.OrdinalIgnoreCase)
                ? " The server's certificate isn't trusted by this PC; tick \"Trust the server's certificate\" for a server you know, such as one on your own network."
                : "";
            throw new InvalidOperationException($"Couldn't connect to {server} as {Describe(admin)}: {e.Message}{hint}", e);
        }
    }

    static string ConnectionString(string server, SqlAdminSignIn signIn, bool trustServerCertificate, string database)
    {
        var builder = new SqlConnectionStringBuilder
        {
            DataSource = server,
            InitialCatalog = database,
            Encrypt = SqlConnectionEncryptOption.Mandatory,
            TrustServerCertificate = trustServerCertificate,
            ConnectTimeout = 15,
            // Shows in the server's audit (APP_NAME(), DDL trigger logs) as what made the changes.
            ApplicationName = "Tiresias setup",
        };
        if (signIn.User is null)
            builder.IntegratedSecurity = true;
        else
        {
            builder.UserID = signIn.User;
            builder.Password = signIn.Password ?? "";
        }
        return builder.ConnectionString;
    }

    static string Describe(SqlAdminSignIn admin) => admin.User ?? $@"{Environment.UserDomainName}\{Environment.UserName}";

    static async Task RunScriptAsync(SqlConnection connection, string name, IReadOnlyDictionary<string, string> variables, CancellationToken ct)
    {
        foreach (var batch in SqlServerSetupPlanner.Batches(Script(name), variables))
        {
            try
            {
                await ExecuteAsync(connection, batch, ct);
            }
            catch (SqlException e) when (name.StartsWith("01", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{name} failed: {e.Message}", e);
            }
        }
    }

    static string Script(string name)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream($"sql/{name}")
            ?? throw new InvalidOperationException($"{name} isn't in this build.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    /// <summary>A broker procedure, its arguments as parameters: a database name never enters SQL text.</summary>
    static async Task ProcedureAsync(SqlConnection connection, string procedure, CancellationToken ct, params (string Name, string Value)[] parameters)
    {
        await using var command = new SqlCommand(procedure, connection) { CommandType = CommandType.StoredProcedure, CommandTimeout = 600 };
        foreach (var (name, value) in parameters)
            command.Parameters.Add(name, name == "@Kind" ? SqlDbType.VarChar : SqlDbType.NVarChar, 128).Value = value;
        try
        {
            await command.ExecuteNonQueryAsync(ct);
        }
        catch (SqlException e)
        {
            throw new InvalidOperationException($"{procedure} failed: {e.Message}", e);
        }
    }

    static async Task ExecuteAsync(SqlConnection connection, string sql, CancellationToken ct)
    {
        await using var command = new SqlCommand(sql, connection) { CommandTimeout = 120 };
        await command.ExecuteNonQueryAsync(ct);
    }

    static async Task<T?> ScalarAsync<T>(SqlConnection connection, string sql, CancellationToken ct, params (string Name, object Value)[] parameters)
    {
        await using var command = new SqlCommand(sql, connection);
        foreach (var (name, parameter) in parameters)
            command.Parameters.AddWithValue(name, parameter);
        var value = await command.ExecuteScalarAsync(ct);
        // SQL Server picks the width (DB_ID is smallint, COUNT int), so convert rather than unbox.
        return value is null or DBNull ? default
            : (T)Convert.ChangeType(value, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T), System.Globalization.CultureInfo.InvariantCulture);
    }

    static async Task<IReadOnlyList<string>> NamesAsync(SqlConnection connection, string sql, CancellationToken ct)
    {
        await using var command = new SqlCommand(sql, connection);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var names = new List<string>();
        while (await reader.ReadAsync(ct))
            names.Add(reader.GetString(0));
        return names;
    }

    static string Bracket(string name) => $"[{name.Replace("]", "]]", StringComparison.Ordinal)}]";

    /// <summary>
    /// 32 characters from letters and digits, with at least one of each kind, which every password
    /// policy accepts and which needs no quoting in SQL or a connection string.
    /// </summary>
    internal static string NewPassword()
    {
        const string lower = "abcdefghijkmnopqrstuvwxyz", upper = "ABCDEFGHJKLMNPQRSTUVWXYZ", digits = "23456789";
        const string all = lower + upper + digits;
        while (true)
        {
            var password = RandomNumberGenerator.GetString(all, 32);
            if (password.Any(lower.Contains) && password.Any(upper.Contains) && password.Any(digits.Contains))
                return password;
        }
    }

    internal static string? ReadSecret(string slug, HelloKeyWrapper hello)
    {
        var vault = VaultEditor.Load();
        if (vault.FindSecret(slug) is not { } secret || SecretEnvelope.UnwrapDek(secret, hello) is not { } dek)
            return null;
        try
        {
            // An unbound secret is read too: setting the service up again is what binds it.
            return (secret.PolicyHash is null || PolicyBinding.Allows(vault, secret)) && SecretEnvelope.Open(secret, dek) is { } value
                ? Encoding.UTF8.GetString(value) : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }
}
