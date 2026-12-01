using System.Text.Json;

namespace Tiresias.Client;

/// <summary>The broker's <c>/sql-schema</c> answer: the version of the Tiresias setup in a SQL service's database, and what the broker needs.</summary>
/// <param name="Signatures">
/// Whether the setup's signed procedures still carry their signature: <c>intact</c>, <c>missing</c> or
/// <c>mismatch</c>; <c>null</c> when the broker or the database predates the check.
/// </param>
public sealed record DoctorSqlSchema(int Version, int Required, int Recommended, string? Signatures = null)
{
    /// <summary><c>{"version":…,"required":…,"recommended":…,"signatures":…}</c>, <c>signatures</c> optional; <c>null</c> when the body isn't one.</summary>
    public static DoctorSqlSchema? FromBroker(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            return json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("version", out var version) && version.ValueKind == JsonValueKind.Number && version.TryGetInt32(out var v)
                && json.RootElement.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.Number && required.TryGetInt32(out var r)
                && json.RootElement.TryGetProperty("recommended", out var recommended) && recommended.ValueKind == JsonValueKind.Number && recommended.TryGetInt32(out var c)
                ? new(v, r, c, json.RootElement.TryGetProperty("signatures", out var signatures) && signatures.ValueKind == JsonValueKind.String ? signatures.GetString() : null)
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

/// <summary>A SQL Server service in the vault: its slug and the host and database of its <c>mssql://</c> upstream.</summary>
public sealed record DoctorSqlService(string Service, string Host, string Database);

public static partial class Doctor
{
    /// <summary>
    /// One line per SQL service: whether its database's Tiresias setup is as recent as the broker
    /// recommends. Behind the recommended version warns, behind the required one fails (the broker
    /// issues no logins for it). Re-running the setup script is an administrator's step, so the fix
    /// is the app's SQL Server setup run again from this vault, or the script by hand. Where the
    /// database checks its signed procedures, a second line: a lost or mismatched signature fails
    /// (the procedures no longer run with the rights setup gave them, or were changed), and the same
    /// re-run signs them again.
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
            if (schema.Version < schema.Required)
                yield return new(name, DoctorStatus.Fail, $"version {schema.Version}; the broker needs {schema.Required} and issues no logins for {service} until the setup is re-run",
                    new UpgradeSqlSetup(service, sql.Host, sql.Database), Kind: "SQL setups too old to use");
            else if (schema.Version < schema.Recommended)
                yield return new(name, DoctorStatus.Warn, $"version {schema.Version}; {schema.Recommended} is recommended. Logins still work, but the database misses fixes until the setup is re-run",
                    new UpgradeSqlSetup(service, sql.Host, sql.Database), Kind: "SQL setups to re-run");
            else
                yield return new(name, DoctorStatus.Ok, $"version {schema.Version}");

            if (schema is { Signatures: { } signatures })
                yield return SignatureCheck($"SQL signatures for {service}", signatures, sql);
        }
    }

    static DoctorCheck SignatureCheck(string name, string signatures, DoctorSqlService sql) => signatures switch
    {
        "intact" => new(name, DoctorStatus.Ok, "the signed procedures carry their signature"),
        "missing" => new(name, DoctorStatus.Fail,
            "a signed tir procedure has lost its signature: it was changed since setup, and no longer runs as set up",
            new UpgradeSqlSetup(sql.Service, sql.Host, sql.Database), Kind: "SQL setups with broken signatures"),
        "mismatch" => new(name, DoctorStatus.Fail,
            "the server's tiresias_signer login isn't made from this database's signing certificate, so the signed procedures lack their rights",
            new UpgradeSqlSetup(sql.Service, sql.Host, sql.Database), Kind: "SQL setups with broken signatures"),
        _ => new(name, DoctorStatus.Warn, $"the broker reported '{signatures}', which this version doesn't know"),
    };
}

/// <summary>
/// Run the SQL setup on the service's database again: the app's SQL Server setup, from the vault
/// that set it up (it holds the signing password), or, for a database set up by hand, the script.
/// </summary>
public sealed record UpgradeSqlSetup(string Service, string Server, string Database) : DoctorFix
{
    public override string Instruction =>
        $"in the Tiresias app: Add..., Set up a SQL Server for {Server} ({Database}) as {Service}, as a sysadmin, from the vault that set it up; "
        + "for a database set up by hand, have a sysadmin re-run 01-tiresias-setup.sql following the upgrade steps in its header (docs/databases.md)";
}
