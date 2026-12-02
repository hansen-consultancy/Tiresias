using System.Data;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tiresias.Transport;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Options;

namespace Tiresias.Broker;

/// <summary>Which database, as whom, and until when: everything a gateway needs to get a temporary login for a lease.</summary>
/// <param name="ProvisionerConnectionString">The grant's secret: connects as <c>tiresias_provisioner</c>, which may only run <c>tir.BeginLease</c>, <c>tir.EndLease</c> and <c>tir.SchemaVersion</c>.</param>
/// <param name="Database">The service's upstream path (<see cref="Tiresias.Sql.SqlDatabaseNames.TargetOf"/>): the database a broker database leases into; a label for a per-database install.</param>
public sealed record SqlLeaseTarget(string LeaseId, string Instance, string Grant, string ProvisionerConnectionString, string? Database, DateTimeOffset ExpiresAt);

/// <param name="ReadOnly">Run inside a transaction that is always rolled back.</param>
public sealed record SqlQuery(string Sql, IReadOnlyDictionary<string, object?> Parameters, bool ReadOnly, int MaxRows, TimeSpan Timeout);

/// <param name="Truncated">More rows existed than <see cref="SqlQuery.MaxRows"/>.</param>
/// <param name="RecordsAffected">As SQL Server reports it; -1 for a SELECT.</param>
public sealed record SqlResult(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, bool Truncated, int RecordsAffected);

/// <summary>A temporary login as an application's connection string, valid until <paramref name="ExpiresAt"/>.</summary>
public sealed record SqlLogin(string ConnectionString, DateTimeOffset ExpiresAt);

/// <summary>What <c>tir.SchemaVersion</c> reports about a database's Tiresias setup.</summary>
/// <param name="Version">Per database: the install's version. Server mode: the version serving the target, 0 unless it is enrolled.</param>
/// <param name="Signatures">Server mode: the broker database's six signed procedures and master's login.</param>
/// <param name="ConnectionDatabase">The provisioner connection's database: the install's, or the broker database.</param>
/// <param name="TargetSignature">Server mode: the target's certificate user, only when it has a live enrolment.</param>
/// <param name="TidyBlocked">Server mode: the tidy job skips the target, only when it has a live enrolment.</param>
public sealed record SqlSetupHealth(int Version, SqlSignatures Signatures,
    SqlMode Mode = SqlMode.PerDatabase, string ConnectionDatabase = "",
    int? BrokerVersion = null, SqlTargetState? Target = null, int? TargetVersion = null,
    SqlSignatures? TargetSignature = null, bool TidyBlocked = false);

public enum SqlMode
{
    /// <summary>A per-database install (versions 1 to 3).</summary>
    PerDatabase,

    /// <summary>A broker database (version 4 on), serving enrolled targets.</summary>
    Server,
}

/// <summary>A target database as the broker database sees it (<c>@Target</c>).</summary>
public enum SqlTargetState { Enrolled, NotEnrolled, NotAllowed, Broken }

/// <summary>Server mode: the target is not usable, so no login was created. Never carries a secret.</summary>
public sealed class SqlDatabaseRefusedException(string? database, SqlTargetState? state, string message) : Exception(message)
{
    public string? Database { get; } = database;

    public SqlTargetState? State { get; } = state;
}

/// <summary>Whether the setup's signed procedures still carry the signature that gives them their rights.</summary>
public enum SqlSignatures
{
    /// <summary>The database's setup predates the check (version 2 or older).</summary>
    Unknown,

    /// <summary>Every signed procedure still carries the setup certificate's signature.</summary>
    Intact,

    /// <summary>A signed procedure lost its signature, e.g. to a CREATE OR ALTER since setup.</summary>
    Missing,

    /// <summary>The server's <c>tiresias_signer</c> login is not made from this database's certificate.</summary>
    Mismatch,
}

/// <summary>An error SQL Server raised for the caller's own statement (syntax, permission, timeout), safe to hand back.</summary>
public sealed class SqlStatementException(int number, string message) : Exception(message)
{
    public int Number { get; } = number;
}

/// <summary>
/// Runs statements as a lease's temporary login (<c>tir_&lt;lease&gt;_&lt;grant&gt;</c>), creating it on
/// first use through the provisioner and dropping it at lease end. The temporary password lives only
/// in this process's memory, for the lease; it is never logged, returned or written.
/// </summary>
public interface ISqlGateway
{
    /// <exception cref="SqlStatementException">SQL Server refused the statement.</exception>
    Task<SqlResult> QueryAsync(SqlLeaseTarget target, SqlQuery query, CancellationToken ct);

    /// <summary>
    /// The lease's temporary login as a connection string an application can use (pooled, unlike the
    /// broker's own), created on first use. The same login the broker runs statements as.
    /// </summary>
    Task<SqlLogin> LoginAsync(SqlLeaseTarget target, CancellationToken ct);

    /// <summary>
    /// Drops the lease's temporary logins and forgets their passwords; the database's lease log
    /// records why, from the broker's <paramref name="reason"/>. Never throws; the SQL Agent job is the backstop.
    /// </summary>
    Task EndLeaseAsync(string leaseId, string reason);

    /// <summary>
    /// The setup's <c>tir.SchemaVersion</c> and signature checks, read as the provisioner in one call;
    /// <see cref="SqlSchema.Unversioned"/> when it has none, <see cref="SqlSignatures.Unknown"/> before version 3.
    /// A broker database also reports <paramref name="database"/>'s state.
    /// </summary>
    /// <exception cref="SqlStatementException">SQL Server couldn't be reached or refused the provisioner.</exception>
    Task<SqlSetupHealth> SetupHealthAsync(string provisionerConnectionString, string? database, CancellationToken ct);
}

/// <summary><c>POST /sql/{instance}/{grant}</c> with <c>{ sql, parameters }</c> → <c>{ rows, truncated, recordsAffected }</c>.</summary>
sealed partial class SqlEndpoint(BrokerState state, ISqlGateway gateway, IOptions<BrokerOptions> options)
{
    public async Task<IResult> HandleAsync(HttpContext context, string instance, string grant, SqlRequest body)
    {
        if (string.IsNullOrWhiteSpace(body.Sql))
            return Results.Json(new { reason = "no-sql" }, statusCode: StatusCodes.Status400BadRequest);
        var parameters = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in body.Parameters ?? [])
        {
            if (!ParameterName().IsMatch(name) || !TryScalar(value, out var scalar))
                return Results.Json(new { reason = "invalid-parameter", parameter = name }, statusCode: StatusCodes.Status400BadRequest);
            parameters[name] = scalar;
        }

        var observed = context.Request.Headers[ForwarderHeaders.ObservedProcess].FirstOrDefault();
        var (allowed, refusal) = state.AuthorizeSql(context.Request.Headers.Authorization, instance, grant, body.Sql,
            string.IsNullOrEmpty(observed) ? null : observed);
        if (refusal is not null)
            return Results.Json(new { refusal.Reason, refusal.ElevationNeeded, refusal.Problems }, statusCode: refusal.Status);

        using (allowed)
        {
            var target = Target(allowed!, instance, grant);
            var settings = options.Value;
            try
            {
                var result = await gateway.QueryAsync(target,
                    new(body.Sql, parameters, grant == SqlGrants.Read, settings.SqlMaxRows, TimeSpan.FromSeconds(settings.SqlTimeoutSeconds)),
                    context.RequestAborted);
                allowed!.Complete(StatusCodes.Status200OK);
                return Results.Ok(new { rows = result.Rows, truncated = result.Truncated, recordsAffected = result.RecordsAffected });
            }
            catch (SqlSchemaTooOldException e)
            {
                return SchemaTooOld(allowed!, e);
            }
            catch (SqlDatabaseRefusedException e)
            {
                return DatabaseRefused(allowed!, e);
            }
            catch (SqlStatementException e)
            {
                allowed!.Complete(StatusCodes.Status422UnprocessableEntity, $"sql-error {e.Number}");
                return Results.Json(new { reason = "sql-error", number = e.Number, message = e.Message }, statusCode: StatusCodes.Status422UnprocessableEntity);
            }
        }
    }

    /// <summary><c>POST /sql/{instance}/{grant}/login</c> → <c>{ connectionString, expiresAt }</c>, for a grant that issues logins.</summary>
    public async Task<IResult> HandleLoginAsync(HttpContext context, string instance, string grant)
    {
        var observed = context.Request.Headers[ForwarderHeaders.ObservedProcess].FirstOrDefault();
        var (allowed, refusal) = state.AuthorizeSqlLogin(context.Request.Headers.Authorization, instance, grant,
            string.IsNullOrEmpty(observed) ? null : observed);
        if (refusal is not null)
            return Results.Json(new { refusal.Reason, refusal.ElevationNeeded, refusal.Problems }, statusCode: refusal.Status);

        using (allowed)
        {
            try
            {
                var login = await gateway.LoginAsync(Target(allowed!, instance, grant), context.RequestAborted);
                allowed!.Complete(StatusCodes.Status200OK);
                return Results.Ok(new { connectionString = login.ConnectionString, expiresAt = login.ExpiresAt.ToUnixTimeSeconds() });
            }
            catch (SqlSchemaTooOldException e)
            {
                return SchemaTooOld(allowed!, e);
            }
            catch (SqlDatabaseRefusedException e)
            {
                return DatabaseRefused(allowed!, e);
            }
            catch (SqlStatementException e)
            {
                allowed!.Complete(StatusCodes.Status502BadGateway, $"sql-error {e.Number}");
                return Results.Json(new { reason = "sql-error", number = e.Number, message = e.Message }, statusCode: StatusCodes.Status502BadGateway);
            }
        }
    }

    /// <summary>
    /// <c>GET /sql-schema/{service}</c>, device-signed: the version of the Tiresias setup in the
    /// service's database and whether its procedures are still signed →
    /// <c>{ version, required, recommended, signatures, mode, database, broker, upstreamMismatch }</c>, for
    /// <c>tir doctor</c>. <c>signatures</c> is <c>intact</c>, <c>missing</c> or <c>mismatch</c>, or <c>null</c>
    /// for a setup older than the check. Server mode: <c>version</c> is 0 unless the target is enrolled,
    /// <c>database</c> describes the service's target and no other, <c>broker</c> the broker database.
    /// Per database: <c>upstreamMismatch</c> when the service's path isn't the database it reaches.
    /// 200 even for a refused target, so the doctor can say why.
    /// </summary>
    public async Task<IResult> HandleSchemaAsync(HttpContext context, string service)
    {
        var (allowed, refusal) = state.AuthorizeSqlSchema(service, (string)context.Items[DeviceSignatureMiddleware.DeviceItem]!);
        if (refusal is not null)
            return Results.Json(new { refusal.Reason, refusal.ElevationNeeded }, statusCode: refusal.Status);

        using (allowed)
        {
            try
            {
                var path = Tiresias.Sql.SqlDatabaseNames.TargetOf(allowed!.Service.Upstream);
                var health = await gateway.SetupHealthAsync(allowed.TakeSecret(), path, context.RequestAborted);
                var signatures = Text(health.Signatures);
                var server = health.Mode == SqlMode.Server;
                allowed.Complete(StatusCodes.Status200OK, (signatures is null ? $"version {health.Version}" : $"version {health.Version}, signatures {signatures}")
                    + (!server ? "" : path is null ? ", no database in the upstream path" : $", database {SqlSchema.StateText(health.Target)}"));
                return Results.Ok(new
                {
                    version = health.Version,
                    required = server ? SqlSchema.ServerRequired : SqlSchema.Required,
                    recommended = server ? SqlSchema.TargetRecommended : SqlSchema.Recommended,
                    signatures,
                    mode = server ? "server" : "per-database",
                    database = server
                        ? new
                        {
                            state = SqlSchema.StateText(health.Target),
                            version = health.TargetVersion,
                            signatures = health.TargetSignature is { } target ? Text(target) : null,
                            tidyBlocked = health.TargetSignature is null ? (bool?)null : health.TidyBlocked,
                        }
                        : null,
                    broker = server ? new { version = health.BrokerVersion } : null,
                    upstreamMismatch = !server && !string.Equals(path, health.ConnectionDatabase, StringComparison.OrdinalIgnoreCase)
                        ? new { connection = health.ConnectionDatabase, path }
                        : null,
                });
            }
            catch (SqlStatementException e)
            {
                allowed!.Complete(StatusCodes.Status502BadGateway, $"sql-error {e.Number}");
                return Results.Json(new { reason = "sql-error", number = e.Number }, statusCode: StatusCodes.Status502BadGateway);
            }
        }
    }

    static string? Text(SqlSignatures signatures) => signatures == SqlSignatures.Unknown ? null : signatures.ToString().ToLowerInvariant();

    /// <summary>The lease's target: the service's upstream path names the database.</summary>
    static SqlLeaseTarget Target(AllowedRequest allowed, string instance, string grant) =>
        new(allowed.LeaseId, instance, grant, allowed.TakeSecret(), Tiresias.Sql.SqlDatabaseNames.TargetOf(allowed.Service.Upstream), allowed.LeaseExpiresAt);

    /// <summary>403 naming only the requested database and its state; never another database, never a secret.</summary>
    static IResult DatabaseRefused(AllowedRequest allowed, SqlDatabaseRefusedException e)
    {
        var state = SqlSchema.StateText(e.State);
        allowed.Complete(StatusCodes.Status403Forbidden, $"sql-database-refused {state}");
        return Results.Json(new { reason = "sql-database-refused", database = e.Database, state, message = e.Message },
            statusCode: StatusCodes.Status403Forbidden);
    }

    static IResult SchemaTooOld(AllowedRequest allowed, SqlSchemaTooOldException e)
    {
        allowed.Complete(StatusCodes.Status409Conflict, $"sql-schema {e.Version}");
        return Results.Json(new { reason = "sql-schema-too-old", version = e.Version, required = e.Required, message = e.Message },
            statusCode: StatusCodes.Status409Conflict);
    }

    /// <returns><c>false</c> for a value with no single SQL scalar meaning (an object or array).</returns>
    static bool TryScalar(JsonElement value, out object? scalar)
    {
        scalar = value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => value.TryGetInt64(out var l) ? l : value.GetDecimal(),
            _ => null,
        };
        return value.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array);
    }

    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]{0,127}$")]
    private static partial Regex ParameterName();
}

sealed record SqlRequest(string Sql, Dictionary<string, JsonElement>? Parameters);

/// <summary>
/// The real gateway, over Microsoft.Data.SqlClient. Pooling is off for the temporary logins, so a
/// dropped login leaves no pooled connection behind and every statement is a fresh session the
/// logon trigger sees.
/// </summary>
sealed class SqlServerGateway(ILogger<SqlServerGateway> logger) : ISqlGateway, IDisposable
{
    readonly SemaphoreSlim gate = new(1, 1);
    readonly Dictionary<(string LeaseId, string Instance, string Grant, string? Database), (string Provisioner, string Temporary, DateTimeOffset ExpiresAt, int SchemaVersion)> logins = [];
    readonly HashSet<string> endedLeases = [];

    public async Task<SqlResult> QueryAsync(SqlLeaseTarget target, SqlQuery query, CancellationToken ct)
    {
        try
        {
            var (connectionString, _) = await TemporaryLoginAsync(target, ct);
            await using var connection = new SqlConnection(connectionString);
            await connection.OpenAsync(ct);
            await using var transaction = query.ReadOnly ? connection.BeginTransaction(IsolationLevel.ReadCommitted) : null;
            await using var command = new SqlCommand(query.Sql, connection, transaction) { CommandTimeout = (int)query.Timeout.TotalSeconds };
            foreach (var (name, value) in query.Parameters)
                command.Parameters.AddWithValue("@" + name, value ?? DBNull.Value);

            var rows = new List<IReadOnlyDictionary<string, object?>>();
            var truncated = false;
            int affected;
            await using (var reader = await command.ExecuteReaderAsync(ct))
            {
                while (await reader.ReadAsync(ct))
                {
                    if (rows.Count == query.MaxRows)
                    {
                        truncated = true;
                        break;
                    }
                    var row = new Dictionary<string, object?>(reader.FieldCount);
                    for (var i = 0; i < reader.FieldCount; i++)
                        row[reader.GetName(i) is { Length: > 0 } column ? column : $"column{i}"] = Json(reader.GetValue(i));
                    rows.Add(row);
                }
                if (truncated)
                    command.Cancel();
                affected = reader.RecordsAffected;
            }
            if (transaction is not null)
                await transaction.RollbackAsync(ct);
            return new(rows, truncated, affected);
        }
        catch (SqlException e)
        {
            throw new SqlStatementException(e.Number, e.Message);
        }
    }

    public async Task<SqlLogin> LoginAsync(SqlLeaseTarget target, CancellationToken ct)
    {
        try
        {
            var (connectionString, expiresAt) = await TemporaryLoginAsync(target, ct);
            // The broker's statements need a fresh session each; an application wants its pool.
            var forApp = new SqlConnectionStringBuilder(connectionString);
            forApp.Remove("Pooling");
            forApp.Remove("Application Name");
            return new(forApp.ConnectionString, expiresAt);
        }
        catch (SqlException e)
        {
            throw new SqlStatementException(e.Number, e.Message);
        }
    }

    public async Task EndLeaseAsync(string leaseId, string reason)
    {
        List<(string Provisioner, int SchemaVersion)> provisioners;
        await gate.WaitAsync();
        try
        {
            if (endedLeases.Count > 1024)
                endedLeases.Clear();
            endedLeases.Add(leaseId);
            var ended = logins.Where(l => l.Key.LeaseId == leaseId).ToArray();
            foreach (var (key, _) in ended)
                logins.Remove(key);
            // The version read when the login was issued: a database upgraded mid-lease logs "ended" until its next login.
            provisioners = ended.GroupBy(l => l.Value.Provisioner, StringComparer.Ordinal)
                .Select(g => (g.Key, g.Min(l => l.Value.SchemaVersion))).ToList();
        }
        finally
        {
            gate.Release();
        }

        foreach (var (provisioner, schemaVersion) in provisioners)
        {
            try
            {
                await using var connection = new SqlConnection(AsBroker(provisioner));
                await connection.OpenAsync();
                await using var command = new SqlCommand("tir.EndLease", connection) { CommandType = CommandType.StoredProcedure };
                command.Parameters.Add("@LeaseId", SqlDbType.VarChar, 32).Value = leaseId;
                if (SqlSchema.EndReason(schemaVersion, reason) is { } sqlReason)
                    command.Parameters.Add("@Reason", SqlDbType.VarChar, 16).Value = sqlReason;
                await command.ExecuteNonQueryAsync();
            }
            catch (Exception e)
            {
                logger.LogWarning("tir.EndLease failed for lease {LeaseId} ({Error}); the cleanup job will drop its logins", leaseId, e.Message);
            }
        }
    }

    public async Task<SqlSetupHealth> SetupHealthAsync(string provisionerConnectionString, string? database, CancellationToken ct)
    {
        try
        {
            await using var connection = new SqlConnection(AsBroker(provisionerConnectionString));
            await connection.OpenAsync(ct);
            return await ProbeAsync(connection, database, ct);
        }
        catch (SqlException e)
        {
            throw new SqlStatementException(e.Number, e.Message);
        }
    }

    /// <summary>
    /// <c>tir.SchemaVersion</c> by the newest call the procedure takes: version 4 (every parameter,
    /// <c>@Database</c> included), then version 3 on 8144 (too many arguments) or 8145 (no such
    /// parameter), version 2 on 8144, version 1 on 2812 (no procedure). Every fallback is a
    /// per-database install. Tests/SqlSetup pins each number.
    /// </summary>
    static async Task<SqlSetupHealth> ProbeAsync(SqlConnection connection, string? database, CancellationToken ct)
    {
        try
        {
            return await CallAsync(connection, 4, database, ct);
        }
        catch (SqlException e) when (e.Number is 8144 or 8145)
        {
        }
        catch (SqlException e) when (e.Number == 2812)
        {
            return new(SqlSchema.Unversioned, SqlSignatures.Unknown, ConnectionDatabase: connection.Database);
        }
        try
        {
            return await CallAsync(connection, 3, null, ct);
        }
        catch (SqlException e) when (e.Number == 8144)
        {
            return await CallAsync(connection, 2, null, ct);
        }
    }

    static async Task<SqlSetupHealth> CallAsync(SqlConnection connection, int shape, string? database, CancellationToken ct)
    {
        await using var command = new SqlCommand("tir.SchemaVersion", connection) { CommandType = CommandType.StoredProcedure };
        var version = Output(command, "@Version", SqlDbType.Int);
        var signatures = shape >= 3 ? Output(command, "@Signatures", SqlDbType.VarChar, 16) : null;
        SqlParameter? mode = null, broker = null, target = null, targetVersion = null, targetSignature = null, tidyBlocked = null;
        if (shape >= 4)
        {
            command.Parameters.Add("@Database", SqlDbType.NVarChar, 128).Value = (object?)database ?? DBNull.Value;
            mode = Output(command, "@Mode", SqlDbType.VarChar, 16);
            broker = Output(command, "@BrokerVersion", SqlDbType.Int);
            target = Output(command, "@Target", SqlDbType.VarChar, 16);
            targetVersion = Output(command, "@TargetVersion", SqlDbType.Int);
            targetSignature = Output(command, "@TargetSignature", SqlDbType.VarChar, 16);
            tidyBlocked = Output(command, "@TidyBlocked", SqlDbType.Bit);
        }
        await command.ExecuteNonQueryAsync(ct);
        var stamped = version.Value is int v ? v : SqlSchema.Unversioned;
        if (mode?.Value is not "server")
            return new(stamped, Signatures(signatures?.Value), ConnectionDatabase: connection.Database);
        return new(stamped, Signatures(signatures!.Value), SqlMode.Server, connection.Database,
            broker!.Value as int?,
            target!.Value switch
            {
                "enrolled" => SqlTargetState.Enrolled,
                "not-enrolled" => SqlTargetState.NotEnrolled,
                "not-allowed" => SqlTargetState.NotAllowed,
                "broken" => SqlTargetState.Broken,
                _ => null,
            },
            targetVersion!.Value as int?,
            targetSignature!.Value is DBNull ? null : Signatures(targetSignature.Value),
            tidyBlocked!.Value is true);
    }

    static SqlParameter Output(SqlCommand command, string name, SqlDbType type, int size = 0)
    {
        var parameter = size > 0 ? command.Parameters.Add(name, type, size) : command.Parameters.Add(name, type);
        parameter.Direction = ParameterDirection.Output;
        return parameter;
    }

    static SqlSignatures Signatures(object? value) => value switch
    {
        "intact" => SqlSignatures.Intact,
        "missing" => SqlSignatures.Missing,
        "mismatch" => SqlSignatures.Mismatch,
        _ => SqlSignatures.Unknown,
    };

    static string OneLine(string value) => value.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);

    public void Dispose() => gate.Dispose();

    /// <summary>What the server's audit (APP_NAME(), DDL trigger logs, sessions) shows for the broker's own connections.</summary>
    const string ApplicationName = "Tiresias broker";

    // The sealed provisioner secret may name another application (or none); the broker's statements say who ran them.
    static string AsBroker(string connectionString) =>
        new SqlConnectionStringBuilder(connectionString) { ApplicationName = ApplicationName }.ConnectionString;

    async Task<(string ConnectionString, DateTimeOffset ExpiresAt)> TemporaryLoginAsync(SqlLeaseTarget target, CancellationToken ct)
    {
        await gate.WaitAsync(ct);
        try
        {
            if (endedLeases.Contains(target.LeaseId))
                throw new OperationCanceledException("The lease has ended.");
            var key = (target.LeaseId, target.Instance, target.Grant, target.Database);
            if (logins.TryGetValue(key, out var known))
                return (known.Temporary, known.ExpiresAt);

            await using var connection = new SqlConnection(AsBroker(target.ProvisionerConnectionString));
            await connection.OpenAsync(ct);
            // Before creating anything, so a setup too old or a target not served fails here, not mid-lease.
            var health = await ProbeAsync(connection, target.Database, ct);
            var (route, refusal) = SqlSchema.Route(health, target.Database);
            if (route == SqlRoute.Refused)
            {
                logger.LogError("{Problem} No login issued for {Instance}", OneLine(refusal!), OneLine(target.Instance));
                throw new SqlDatabaseRefusedException(target.Database, health.Target, refusal!);
            }
            var server = route == SqlRoute.Server;
            // Server mode: the broker database's version, which decides EndLease's @Reason.
            var schema = server ? health.BrokerVersion ?? SqlSchema.ServerRequired : health.Version;
            // The instance comes from the request path and the database from the sealed connection string (or the service's path): one line each in the log.
            var database = server ? target.Database! : connection.Database;
            var problem = OneLine(server ? SqlSchema.Describe(health.TargetVersion ?? schema, database, SqlSchema.ServerRequired, SqlSchema.TargetRecommended) : SqlSchema.Describe(schema, database));
            switch (SqlSchema.Assess(health))
            {
                case SqlSchemaStatus.Refused:
                    var tooOld = server ? new SqlSchemaTooOldException(health.BrokerVersion ?? 0, database, SqlSchema.ServerRequired) : new SqlSchemaTooOldException(schema, database);
                    logger.LogError("{Problem} No login issued for {Instance}", OneLine(tooOld.Message), OneLine(target.Instance));
                    throw tooOld;
                case SqlSchemaStatus.Outdated:
                    logger.LogWarning("{Problem}", problem);
                    break;
            }
            await using var command = new SqlCommand("tir.BeginLease", connection) { CommandType = CommandType.StoredProcedure };
            command.Parameters.Add("@LeaseId", SqlDbType.VarChar, 32).Value = target.LeaseId;
            command.Parameters.Add("@Grant", SqlDbType.VarChar, 16).Value = target.Grant;
            // The procedure refuses more than 10 hours; the workday cap is under that, the clamp is for clock skew.
            var expires = target.ExpiresAt.UtcDateTime < DateTime.UtcNow.AddHours(10) ? target.ExpiresAt.UtcDateTime : DateTime.UtcNow.AddHours(10).AddMinutes(-1);
            command.Parameters.Add("@ExpiresAt", SqlDbType.DateTime2).Value = expires;
            var login = command.Parameters.Add("@Login", SqlDbType.NVarChar, 128);
            login.Direction = ParameterDirection.Output;
            var password = command.Parameters.Add("@Password", SqlDbType.NVarChar, 128);
            password.Direction = ParameterDirection.Output;
            if (server)
                command.Parameters.Add("@Database", SqlDbType.NVarChar, 128).Value = database;
            try
            {
                await command.ExecuteNonQueryAsync(ct);
            }
            catch (SqlException e) when (server && e.Number == 50011)
            {
                // The allowlist or the target changed since the probe: the state it is in now, if the broker database still answers.
                SqlTargetState? now = null;
                try
                {
                    now = (await ProbeAsync(connection, database, ct)).Target;
                }
                catch (SqlException)
                {
                }
                throw new SqlDatabaseRefusedException(database, now, OneLine(e.Message));
            }

            var builder = new SqlConnectionStringBuilder(target.ProvisionerConnectionString)
            {
                UserID = (string)login.Value,
                Password = (string)password.Value,
                IntegratedSecurity = false,
                Pooling = false,
                ApplicationName = ApplicationName,
            };
            // Server mode: the provisioner's catalog is the broker database; the login works in the target.
            if (server)
                builder.InitialCatalog = database;
            var temporary = builder.ConnectionString;
            var expiresAt = new DateTimeOffset(expires, TimeSpan.Zero);
            logins[key] = (target.ProvisionerConnectionString, temporary, expiresAt, schema);
            return (temporary, expiresAt);
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>A column value as something System.Text.Json writes faithfully; anything exotic (UDTs, sql_variant oddities) as text.</summary>
    static object? Json(object value) => value switch
    {
        DBNull => null,
        string or bool or byte or short or int or long or float or double or decimal or Guid
            or DateTime or DateTimeOffset or TimeSpan or byte[] => value,
        _ => value.ToString(),
    };
}
