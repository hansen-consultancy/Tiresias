using Tiresias.Sql;

namespace Tiresias.Vault;

/// <summary>What a database on the instance holds of Tiresias, legacy checked before enrolment.</summary>
public enum SqlDatabaseKind
{
    /// <summary>Nothing of Tiresias, or only what an adoption leaves (a version stub, the lease archive, the roles).</summary>
    Plain,
    /// <summary>A per-database install (versions 1 to 3): <c>tir.BeginLease</c> in the database.</summary>
    PerDatabase,
    /// <summary>Another legacy marker without <c>tir.BeginLease</c>: an adoption that stopped part-way.</summary>
    Adopting,
    /// <summary>A live enrolment whose identity and certificate user match.</summary>
    Enrolled,
    /// <summary>A live enrolment that no longer matches (renamed, restored over, certificate user gone).</summary>
    Broken,
}

/// <param name="Version">A per-database install's schema version (1 when it has no <c>tir.SchemaVersion</c>); <c>null</c> otherwise or when unknown.</param>
/// <param name="DdlTriggers">The database's enabled database-level DDL triggers.</param>
/// <param name="TidyBlocked">The tidy job skipped or never left it; enrolment again clears it.</param>
public sealed record SqlDatabaseFact(string Name, SqlDatabaseKind Kind, int? Version, bool Allowed,
    IReadOnlyList<string> DdlTriggers, bool TidyBlocked);

/// <summary>A provisioner secret of this vault on the instance: where its value points, never the value.</summary>
/// <param name="SignsIn">The value signs in as <c>tiresias_provisioner</c> now (another vault may have rotated it).</param>
public sealed record SqlSecretFact(string SecretSlug, string DataSource, string InitialCatalog, bool SignsIn);

/// <summary>What the app's setup observed on an instance, read-only, as the sysadmin; the planner's input beside the form.</summary>
/// <param name="BrokerDatabases">Online databases holding <c>tir.[Database]</c> and the certificate <c>tiresias_broker_signing</c>.</param>
/// <param name="BrokerMasterObjectsExist">master holds the certificate <c>tiresias_broker_signing</c> or the login <c>tiresias_broker_signer</c>.</param>
/// <param name="BrokerDbUntrusted">The broker database's trust-check failures; empty when it is trusted or doesn't exist.</param>
/// <param name="UnreadableDatabases">Databases not online or not readable: their legacy state is unknown.</param>
public sealed record SqlServerFacts(string ProductVersion, bool HasAgent, bool SqlAuthenticationOn,
    IReadOnlyList<string> BrokerDatabases, bool BrokerMasterObjectsExist,
    int? BrokerVersion, bool BrokerKeyUsable,
    IReadOnlyList<string> BrokerDbUntrusted,
    bool ProvisionerLoginExists, bool CleanupLoginUsable, bool PastedSignsIn,
    IReadOnlyList<string> UnreadableDatabases,
    IReadOnlyList<SqlAllowEntry> Allowlist, IReadOnlyList<SqlDatabaseFact> Databases, IReadOnlyList<SqlSecretFact> Secrets);
