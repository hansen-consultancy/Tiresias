namespace Tiresias.Broker;

/// <summary>
/// The versions of the Tiresias SQL setup this broker works with: a broker database
/// (<c>sql/01-tiresias-broker.sql</c>, version 4 on, server mode) or a per-database install
/// (versions 1 to 3, retired, still served). The script stamps its version last in
/// <c>tir.SchemaVersion</c>; a database set up before that procedure existed is
/// <see cref="Unversioned"/>. The broker reads it before each new temporary login and in
/// <c>/sql-schema</c>, never changes it: setting up again is an administrator's step.
/// </summary>
public static class SqlSchema
{
    /// <summary>What the shipped script stamps. Bump it with the script's <c>SET @Version</c> and an Upgrade line in CHANGELOG.md.</summary>
    public const int Current = 4;

    /// <summary>Server mode: below this broker database version the broker issues no logins.</summary>
    public const int ServerRequired = 4;

    /// <summary>Server mode: below this enrolment version the broker issues logins but warns.</summary>
    public const int TargetRecommended = 4;

    /// <summary>Below this the broker refuses to issue logins: the procedures it calls are missing or differ.</summary>
    public const int Required = 1;

    /// <summary>Below this the broker issues logins but warns: the database misses a fix the script carries.</summary>
    public const int Recommended = 3;

    /// <summary>A database whose setup predates <c>tir.SchemaVersion</c> (0.6.0 and earlier): same procedures, older roles and lease table.</summary>
    public const int Unversioned = 1;

    /// <summary>The first version whose <c>tir.EndLease</c> takes a <c>@Reason</c> and keeps the lease log.</summary>
    const int LeaseLog = 3;

    /// <summary>The broker's reasons (<c>BrokerState.EndLease</c>, <c>LeaseEnd</c> names) for a lease cut short.</summary>
    static readonly string[] Kills = ["revoked", "device-revoked", "superseded"];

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

    /// <summary>
    /// Where a lease's logins come from, given what <c>tir.SchemaVersion</c> answered for its target.
    /// A per-database install (versions 1 to 3) is <see cref="SqlRoute.Legacy"/> whatever the
    /// service's path says. In server mode only an <see cref="SqlTargetState.Enrolled"/> target is
    /// served; a missing target is refused, never the connection's own database (the broker's).
    /// </summary>
    /// <returns>The route and, for <see cref="SqlRoute.Refused"/>, why; it names only <paramref name="targetDatabase"/>.</returns>
    public static (SqlRoute Route, string? Refusal) Route(SqlSetupHealth health, string? targetDatabase) =>
        health.Mode == SqlMode.PerDatabase ? (SqlRoute.Legacy, null)
        : targetDatabase is null ? (SqlRoute.Refused, "The service names no database: its upstream must be mssql://host/Database.")
        : health.Target == SqlTargetState.Enrolled ? (SqlRoute.Server, null)
        : (SqlRoute.Refused, $"The database {targetDatabase} is {StateText(health.Target)} on this server's Tiresias broker. "
            + "Set it up in the Tiresias app (Add..., Set up a SQL Server), or enrol it by hand: EXEC tir.EnrollDatabase (docs/databases.md).");

    /// <summary>The T-SQL string for a target state (<c>@Target</c>), <c>none</c> without one.</summary>
    public static string StateText(SqlTargetState? state) => state switch
    {
        SqlTargetState.Enrolled => "enrolled",
        SqlTargetState.NotEnrolled => "not-enrolled",
        SqlTargetState.NotAllowed => "not-allowed",
        SqlTargetState.Broken => "broken",
        _ => "none",
    };

    /// <summary>Per database: <see cref="Assess(int)"/>. Server mode: the broker database against <see cref="ServerRequired"/>, the enrolment against <see cref="TargetRecommended"/>.</summary>
    public static SqlSchemaStatus Assess(SqlSetupHealth health) =>
        health.Mode == SqlMode.PerDatabase ? Assess(health.Version)
        : (health.BrokerVersion ?? 0) < ServerRequired ? SqlSchemaStatus.Refused
        : health.TargetVersion is { } target && target < TargetRecommended ? SqlSchemaStatus.Outdated
        : SqlSchemaStatus.Ok;

    public static SqlSchemaStatus Assess(int version) =>
        version < Required ? SqlSchemaStatus.Refused
        : version < Recommended ? SqlSchemaStatus.Outdated
        : SqlSchemaStatus.Ok;

    /// <summary>What an administrator reads when the version is behind; names the database, never a credential.</summary>
    /// <param name="required">The bar refused below: <see cref="Required"/> per database, <see cref="ServerRequired"/> for a broker database.</param>
    public static string Describe(int version, string database, int required = Required, int recommended = Recommended) =>
        (version < required ? SqlSchemaStatus.Refused : version < recommended ? SqlSchemaStatus.Outdated : SqlSchemaStatus.Ok) switch
    {
        SqlSchemaStatus.Refused =>
            $"The Tiresias SQL setup in {database} is version {version}; this broker needs at least {required}. " + Rerun,
        SqlSchemaStatus.Outdated =>
            $"The Tiresias SQL setup in {database} is version {version}; version {recommended} is recommended. " + Rerun,
        _ => $"The Tiresias SQL setup in {database} is version {version}.",
    };

    const string Rerun = "Set the database up again in the Tiresias app (Add..., Set up a SQL Server) as a sysadmin, from the vault that set it up, "
        + "which moves it to the server's broker database; by hand, run 01-tiresias-broker.sql as a sysadmin, then EXEC tir.AdoptDatabase "
        + "(or tir.EnrollDatabase) for the database (docs/databases.md).";
}

public enum SqlRoute
{
    /// <summary>A per-database install: the call goes to the connection's database.</summary>
    Legacy,

    /// <summary>The broker database, leasing into an enrolled target.</summary>
    Server,

    /// <summary>Server mode with no usable target: no login.</summary>
    Refused,
}

public enum SqlSchemaStatus
{
    Ok,

    /// <summary>Works, but should be re-run.</summary>
    Outdated,

    /// <summary>The broker issues no logins for this database.</summary>
    Refused,
}

/// <summary>The database's Tiresias setup is older than <paramref name="required"/>; no login was created.</summary>
/// <param name="required"><see cref="SqlSchema.Required"/> per database, <see cref="SqlSchema.ServerRequired"/> for a broker database.</param>
public sealed class SqlSchemaTooOldException(int version, string database, int required = SqlSchema.Required)
    : Exception(SqlSchema.Describe(version, database, required))
{
    public int Version { get; } = version;

    public int Required { get; } = required;
}
