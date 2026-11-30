using System.Text.Json;

namespace Tiresias.Client;

/// <summary>The broker's <c>/sql-schema</c> answer: the version of the Tiresias setup in a SQL service's database, and what the broker needs.</summary>
public sealed record DoctorSqlSchema(int Version, int Required, int Recommended)
{
    /// <summary><c>{"version":…,"required":…,"recommended":…}</c>; <c>null</c> when the body isn't one.</summary>
    public static DoctorSqlSchema? FromBroker(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            return json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("version", out var version) && version.ValueKind == JsonValueKind.Number && version.TryGetInt32(out var v)
                && json.RootElement.TryGetProperty("required", out var required) && required.ValueKind == JsonValueKind.Number && required.TryGetInt32(out var r)
                && json.RootElement.TryGetProperty("recommended", out var recommended) && recommended.ValueKind == JsonValueKind.Number && recommended.TryGetInt32(out var c)
                ? new(v, r, c)
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

public static partial class Doctor
{
    /// <summary>
    /// One line per SQL service: whether its database's Tiresias setup is as recent as the broker
    /// recommends. Behind the recommended version warns, behind the required one fails (the broker
    /// issues no logins for it). Re-running the setup script is an administrator's step, so the fix
    /// is an instruction.
    /// </summary>
    /// <param name="answers">Each service with the broker's answer, or <c>null</c> when it didn't answer or wasn't asked.</param>
    public static IEnumerable<DoctorCheck> SqlSchema(IEnumerable<(string Service, DoctorBrokerAnswer? Answer)> answers)
    {
        foreach (var (service, answer) in answers)
        {
            var name = $"SQL setup for {service}";
            if ((answer is { Status: 200 } ? DoctorSqlSchema.FromBroker(answer.Body) : null) is not { } schema)
                yield return new(name, DoctorStatus.Ok, $"skipped: {Unanswered(answer)}");
            else if (schema.Version < schema.Required)
                yield return new(name, DoctorStatus.Fail, $"version {schema.Version}; the broker needs {schema.Required} and issues no logins for {service} until the setup is re-run",
                    new UpgradeSqlSetup(service), Kind: "SQL setups too old to use");
            else if (schema.Version < schema.Recommended)
                yield return new(name, DoctorStatus.Warn, $"version {schema.Version}; {schema.Recommended} is recommended. Logins still work, but the database misses fixes until the setup is re-run",
                    new UpgradeSqlSetup(service), Kind: "SQL setups to re-run");
            else
                yield return new(name, DoctorStatus.Ok, $"version {schema.Version}");
        }
    }
}

/// <summary>Have a sysadmin re-run the SQL setup script on the service's database.</summary>
public sealed record UpgradeSqlSetup(string Service) : DoctorFix
{
    public override string Instruction =>
        $"have a sysadmin re-run 01-tiresias-setup.sql on {Service}'s database, following the upgrade steps in its header (docs/databases.md)";
}
