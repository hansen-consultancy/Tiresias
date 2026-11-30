using Tiresias.Client;
using Tiresias.Policy;
using Tiresias.Access;
using Tiresias.EnvironmentVariables;
using Tiresias.Vault;

namespace Tiresias.Agent;

/// <summary>
/// Mints and revokes the placeholders <see cref="EnvironmentDelivery"/> hands out, through this
/// device's broker. The app keeps one per terminal and variable (<see cref="ShellPlaceholders"/>);
/// <c>tir run</c> mints for its one command and revokes when it exits.
/// </summary>
public static class PlaceholderMinter
{
    /// <summary>
    /// A placeholder can stand in only for an https API the forwarder relays, whose secret is the
    /// key as the Authorization header; a GitHub App mints its own tokens instead.
    /// </summary>
    public static bool CanStandIn(Service service) => service.Upstream.Scheme == Uri.UriSchemeHttps && !ExecPlan.IsGitHubApp(service)
        && (service.Grants.Count == 0 || service.Grants.Any(g => !RavenSetupPlanner.IsCertificateGrant(service, g)));

    /// <summary>The vault's services a placeholder can stand in for, by slug.</summary>
    public static IReadOnlyList<string> Services() =>
        [.. VaultEditor.Load().Services.Where(CanStandIn).Select(s => s.Slug).Order(StringComparer.Ordinal)];

    /// <summary>The forwarder, which relays to a remote broker. A solo broker is called directly.</summary>
    static readonly Uri Forwarder = new("http://127.0.0.1:7781");

    /// <summary>Where a process sends its placeholders.</summary>
    public static Uri Endpoint => KeyringStore.Tenant is { Solo: true } ? SoloBroker.Url : Forwarder;

    /// <param name="consumer">Who the placeholder is for, as the audit log shows it, e.g. <c>terminal:pwsh</c>.</param>
    /// <param name="observed">The process the app identified, which the requester can't choose.</param>
    /// <param name="hello">The open Hello wrapper whose approval key signs the request (<see cref="Approvals"/>).</param>
    public static async Task<MintedPlaceholder> MintAsync(HelloKeyWrapper hello, EnvironmentPlaceholder placeholder, string consumer, string? observed)
    {
        try
        {
            if (KeyringStore.Broker is not { } broker)
                return new(null, "this PC isn't enrolled with a broker");
            if (KeyringStore.Tenant is { Solo: true } && !await SoloBroker.ReachableAsync())
                return new(null, "the solo broker isn't running");
            using var client = BrokerClient.For(broker);
            var response = await client.PostAsync("/placeholder", Approvals.Mint(hello,
                new AccessRequest(consumer, observed, placeholder.Service, null, $"{placeholder.Variable} in the environment", Consent.MaxDuration)));
            if (response is not { Ok: true, Body: { } body } || !body.TryGetProperty("token", out var token) || token.GetString() is not { } value)
                return new(null, response.Describe());
            if (body.TryGetProperty("raven", out var raven) && raven.GetBoolean())
            {
                await client.PostAsync("/placeholder/revoke", new { token = value });
                return new(null, $"{placeholder.Service} uses a client certificate; use its RavenDB URL instead");
            }
            return new(value, ExpiresAt: body.TryGetProperty("expiresAt", out var expires) && expires.TryGetDateTimeOffset(out var at) ? at : null);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or TaskCanceledException)
        {
            return new(null, e.Message);
        }
    }

    /// <summary>Best effort: a placeholder that can't be revoked still expires, and dies with the broker's lease.</summary>
    public static async Task RevokeAsync(IEnumerable<string> tokens)
    {
        var list = tokens.ToArray();
        if (list.Length == 0 || KeyringStore.Broker is not { } broker)
            return;
        try
        {
            using var client = BrokerClient.For(broker);
            foreach (var token in list)
            {
                try
                {
                    await client.PostAsync("/placeholder/revoke", new { token });
                }
                catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException)
                {
                }
            }
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or TaskCanceledException)
        {
        }
    }
}
