namespace Tiresias.Broker;

/// <summary>
/// The versions of <c>sql/01-tiresias-setup.sql</c> this broker works with. The script stamps its
/// version last in <c>tir.SchemaVersion</c>; a database set up before that procedure existed is
/// <see cref="Unversioned"/>. The broker reads it before each new temporary login and in
/// <c>/sql-schema</c>, never changes it: re-running the script is an administrator's step.
/// </summary>
public static class SqlSchema
{
    /// <summary>What the shipped script stamps. Bump it with the script's <c>SET @Version</c> and an Upgrade line in CHANGELOG.md.</summary>
    public const int Current = 3;

    /// <summary>Below this the broker refuses to issue logins: the procedures it calls are missing or differ.</summary>
    public const int Required = 1;

    /// <summary>Below this the broker issues logins but warns: the database misses a fix the script carries.</summary>
    public const int Recommended = 3;

    /// <summary>A database whose setup predates <c>tir.SchemaVersion</c> (0.6.0 and earlier): same procedures, older roles and lease table.</summary>
    public const int Unversioned = 1;

    /// <summary>The first version whose <c>tir.EndLease</c> takes a <c>@Reason</c> and keeps the lease log.</summary>
    const int LeaseLog = 3;

    /// <summary>
    /// The <c>@Reason</c> to pass to <c>tir.EndLease</c> for why the broker ended a lease, or
    /// <c>null</c> when the database predates the parameter. A lease the user or an administrator
    /// cut short (revoked, superseded by another device) is <c>killed</c>; any other end
    /// (hard cap, lost heartbeat, broker shutdown) is <c>ended</c>.
    /// </summary>
    public static string? EndReason(int schemaVersion, string brokerReason) =>
        schemaVersion < LeaseLog ? null
        : Kills.Contains(brokerReason, StringComparer.OrdinalIgnoreCase) ? "killed"
        : "ended";

    /// <summary>The broker's reasons (<c>BrokerState.EndLease</c>, <c>LeaseEnd</c> names) for a lease cut short.</summary>
    static readonly string[] Kills = ["revoked", "device-revoked", "superseded"];

    public static SqlSchemaStatus Assess(int version) =>
        version < Required ? SqlSchemaStatus.Refused
        : version < Recommended ? SqlSchemaStatus.Outdated
        : SqlSchemaStatus.Ok;

    /// <summary>What an administrator reads when the version is behind; names the database, never a credential.</summary>
    public static string Describe(int version, string database) => Assess(version) switch
    {
        SqlSchemaStatus.Refused =>
            $"The Tiresias SQL setup in {database} is version {version}; this broker needs at least {Required}. " + Rerun,
        SqlSchemaStatus.Outdated =>
            $"The Tiresias SQL setup in {database} is version {version}; version {Recommended} is recommended. " + Rerun,
        _ => $"The Tiresias SQL setup in {database} is version {version}.",
    };

    const string Rerun = "Set the database up again in the Tiresias app (Add..., Set up a SQL Server) as a sysadmin, from the vault that set it up; "
        + "for a database set up by hand, re-run 01-tiresias-setup.sql as a sysadmin, following the upgrade steps in its header.";
}

public enum SqlSchemaStatus
{
    Ok,

    /// <summary>Works, but should be re-run.</summary>
    Outdated,

    /// <summary>The broker issues no logins for this database.</summary>
    Refused,
}

/// <summary>The database's Tiresias setup is older than <see cref="SqlSchema.Required"/>; no login was created.</summary>
public sealed class SqlSchemaTooOldException(int version, string database) : Exception(SqlSchema.Describe(version, database))
{
    public int Version { get; } = version;
}
