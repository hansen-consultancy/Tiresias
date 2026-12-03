using Tiresias.Vault;

namespace Tiresias.App.Logic;

/// <summary>What the "Set up a SQL Server" form shows, given what the instance holds.</summary>
public static class SqlSetupForm
{
    /// <summary>
    /// The provisioner password field: only once <c>tiresias_provisioner</c> exists and no secret of
    /// this vault signs in as it on <paramref name="server"/>, so someone has to paste its password.
    /// With SQL authentication off nothing signs in, and that is the problem to fix first.
    /// </summary>
    public static bool AsksForProvisioner(SqlServerFacts? facts, string server) =>
        facts is { SqlAuthenticationOn: true, ProvisionerLoginExists: true }
        && !facts.Secrets.Any(s => s.SignsIn && SqlServerSetupPlanner.SameInstance(s.DataSource, server));
}
