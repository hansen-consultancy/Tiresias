using System.Text.Json;
using Tiresias.Sql;

namespace Tiresias.Client;

/// <summary>The broker's <c>/sql-schema</c> answer: the version of the Tiresias setup in a SQL service's database, and what the broker needs.</summary>
/// <param name="Signatures">
/// Whether the setup's signed procedures still carry their signature: <c>intact</c>, <c>missing</c> or
/// <c>mismatch</c>; <c>null</c> when the broker or the database predates the check. Server mode: the broker database's.
/// </param>
/// <param name="Mode"><c>server</c> (a broker database), <c>per-database</c>, or <c>null</c> from a broker before server mode.</param>
/// <param name="DatabaseState">Server mode: the service's database, <c>enrolled</c>, <c>not-enrolled</c>, <c>not-allowed</c> or <c>broken</c>.</param>
/// <param name="DatabaseSignatures">Server mode: the target's certificate user, <c>null</c> without a live enrolment.</param>
/// <param name="TidyBlocked">Server mode: the tidy job skips the target; <c>null</c> without a live enrolment.</param>
/// <param name="MismatchConnection">Per database: the database the service's secret reaches when its path names another (<see cref="MismatchPath"/>).</param>
public sealed record DoctorSqlSchema(int Version, int Required, int Recommended, string? Signatures = null,
    string? Mode = null, string? DatabaseState = null, int? DatabaseVersion = null, string? DatabaseSignatures = null,
    bool? TidyBlocked = null, int? BrokerVersion = null, string? MismatchConnection = null, string? MismatchPath = null)
{
    /// <summary><c>{"version":…,"required":…,"recommended":…,"signatures":…, …}</c>, everything after <c>recommended</c> optional; <c>null</c> when the body isn't one.</summary>
    public static DoctorSqlSchema? FromBroker(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object || Int(root, "version") is not { } v || Int(root, "required") is not { } r || Int(root, "recommended") is not { } c)
                return null;
            var database = root.TryGetProperty("database", out var d) && d.ValueKind == JsonValueKind.Object ? d : default;
            var broker = root.TryGetProperty("broker", out var b) && b.ValueKind == JsonValueKind.Object ? b : default;
            var mismatch = root.TryGetProperty("upstreamMismatch", out var m) && m.ValueKind == JsonValueKind.Object ? m : default;
            return new(v, r, c, Str(root, "signatures"), Str(root, "mode"),
                Str(database, "state"), Int(database, "version"), Str(database, "signatures"),
                database.ValueKind == JsonValueKind.Object && database.TryGetProperty("tidyBlocked", out var t) && t.ValueKind is JsonValueKind.True or JsonValueKind.False ? t.GetBoolean() : null,
                Int(broker, "version"), Str(mismatch, "connection"), Str(mismatch, "path"));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    static int? Int(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var i) ? i : null;

    static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
}

/// <summary>A SQL Server service in the vault: its slug and the host and database of its <c>mssql://</c> upstream.</summary>
public sealed record DoctorSqlService(string Service, string Host, string Database);

public static partial class Doctor
{
    /// <summary>
    /// One line per SQL service: whether its database's Tiresias setup is as recent as the broker
    /// recommends. Behind the recommended version warns, behind the required one fails (the broker
    /// issues no logins for it). Setting up again is an administrator's step, so the fix is the app's
    /// SQL Server setup run again from this vault, or the scripts by hand. Where the setup checks its
    /// signed procedures, a second line: a lost or mismatched signature fails (the procedures no
    /// longer run with the rights setup gave them, or were changed), and the same re-run signs them
    /// again. Server mode adds the target: not served (fails), its certificate user (fails unless
    /// intact), skipped by the tidy job (warns). Per database, a service labelled with another
    /// database than the one its secret reaches warns.
    /// </summary>
    /// <param name="answers">Each service with the broker's answer, or <c>null</c> when it didn't answer or wasn't asked.</param>
    public static IEnumerable<DoctorCheck> SqlSchema(IEnumerable<(DoctorSqlService Service, DoctorBrokerAnswer? Answer)> answers)
    {
        foreach (var (sql, answer) in answers)
        {
            var service = sql.Service;
            var name = $"SQL setup for {service}";
            if ((answer is { Status: 200 } ? DoctorSqlSchema.FromBroker(answer.Body) : null) is not { } schema)
            {
                yield return new(name, DoctorStatus.Ok, $"skipped: {Unanswered(answer)}");
                continue;
            }
            var server = schema.Mode == "server";
            DoctorFix fix = server ? new EnrollSqlDatabase(service, sql.Host, sql.Database) : new UpgradeSqlSetup(service, sql.Host, sql.Database);
            if (server && schema.DatabaseState == "none")
                yield return new(name, DoctorStatus.Fail, $"the upstream of {service} names no database, so the server's Tiresias broker issues no logins for it: "
                    + $"make it mssql://{sql.Host}/Database, the database the apps use", Kind: "SQL databases not enrolled");
            else if (server && schema.DatabaseState is { } state && state != "enrolled")
                yield return new(name, DoctorStatus.Fail, $"{sql.Database} is {state} on the server's Tiresias broker, which issues no logins for {service} until it is enrolled",
                    fix, Kind: "SQL databases not enrolled");
            else if (schema.Version < schema.Required)
                yield return new(name, DoctorStatus.Fail, $"version {schema.Version}; the broker needs {schema.Required} and issues no logins for {service} until the setup is re-run",
                    fix, Kind: "SQL setups too old to use");
            else if (schema.Version < schema.Recommended)
                yield return new(name, DoctorStatus.Warn, $"version {schema.Version}; {schema.Recommended} is recommended. Logins still work, but the database misses fixes until the setup is re-run",
                    fix, Kind: "SQL setups to re-run");
            else
                yield return new(name, DoctorStatus.Ok, $"version {schema.Version}");

            if (schema is { Signatures: { } signatures })
                yield return SignatureCheck($"SQL signatures for {service}", signatures, server, fix);
            if (server && schema.DatabaseSignatures is { } target)
                yield return TargetSignatureCheck($"SQL target signature for {service}", target, sql, fix);
            if (server && schema.TidyBlocked is true)
                yield return new($"SQL tidy for {service}", DoctorStatus.Warn,
                    $"the tidy job skips {sql.Database}: it has an enabled DDL trigger, or a run never finished there. Review its triggers, then have a sysadmin run "
                    + $"EXEC tir.EnrollDatabase @Database = {SqlDatabaseNames.Literal(sql.Database)} in the broker database by sqlcmd (with @TrustTriggers = 1 to keep a reviewed trigger)",
                    Kind: "SQL databases the tidy job skips");
            if (!server && schema.MismatchConnection is { } connection)
                yield return new($"SQL label for {service}", DoctorStatus.Warn,
                    $"the service is labelled {schema.MismatchPath ?? "(no database)"} but uses {connection}; set it up again to relabel it",
                    fix, Kind: "SQL services labelled with another database");
        }
    }

    static DoctorCheck SignatureCheck(string name, string signatures, bool server, DoctorFix fix) => signatures switch
    {
        "intact" => new(name, DoctorStatus.Ok, "the signed procedures carry their signature"),
        "missing" => new(name, DoctorStatus.Fail,
            "a signed tir procedure has lost its signature: it was changed since setup, and no longer runs as set up",
            fix, Kind: "SQL setups with broken signatures"),
        "mismatch" => new(name, DoctorStatus.Fail,
            server
                ? "the server's tiresias_broker_signer login isn't made from the broker database's signing certificate, so the signed procedures lack their rights"
                : "the server's tiresias_signer login isn't made from this database's signing certificate, so the signed procedures lack their rights",
            fix, Kind: "SQL setups with broken signatures"),
        _ => new(name, DoctorStatus.Warn, $"the broker reported '{signatures}', which this version doesn't know"),
    };

    static DoctorCheck TargetSignatureCheck(string name, string signatures, DoctorSqlService sql, DoctorFix fix) => signatures switch
    {
        "intact" => new(name, DoctorStatus.Ok, $"{sql.Database} holds the broker's tiresias_broker_signer"),
        "missing" or "mismatch" => new(name, DoctorStatus.Fail,
            $"{sql.Database}'s tiresias_broker_signer user is {(signatures == "missing" ? "gone" : "made from another certificate")}, so the broker can't create logins there",
            fix, Kind: "SQL databases with broken signatures"),
        _ => new(name, DoctorStatus.Warn, $"the broker reported '{signatures}', which this version doesn't know"),
    };
}

/// <summary>
/// Move the service's database to the server's broker database (per-database install, versions 1
/// to 3): the app's SQL Server setup, from the vault that set it up, adopts it; by hand, the scripts.
/// </summary>
public sealed record UpgradeSqlSetup(string Service, string Server, string Database) : DoctorFix
{
    public override string Instruction =>
        $"in the Tiresias app: Add..., Set up a SQL Server for {Server} ({Database}) as {Service}, as a sysadmin, from the vault that set it up; "
        + $"by hand, have a sysadmin run 01-tiresias-broker.sql, then EXEC tir.AdoptDatabase @Database = {SqlDatabaseNames.Literal(Database)} in the broker database (docs/databases.md)";
}

/// <summary>
/// Server mode: set the broker database up again and enrol the service's database (again): the
/// app's SQL Server setup, or by hand <c>01-tiresias-broker.sql</c> and <c>tir.EnrollDatabase</c>.
/// </summary>
public sealed record EnrollSqlDatabase(string Service, string Server, string Database) : DoctorFix
{
    public override string Instruction =>
        $"in the Tiresias app: Add..., Set up a SQL Server for {Server} ({Database}) as {Service}, as a sysadmin; "
        + $"by hand, have a sysadmin run 01-tiresias-broker.sql (which signs the procedures and tiresias_broker_signer again), "
        + $"then EXEC tir.AllowDatabase and tir.EnrollDatabase @Database = {SqlDatabaseNames.Literal(Database)} in the broker database (docs/databases.md)";
}
