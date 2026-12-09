using System.Net.Http.Headers;
using System.Text.Json;
using Tiresias.GitHub;

namespace Tiresias.Broker;

/// <param name="Repositories">The <c>full_name</c> of each repository GitHub listed; <c>null</c> when it listed none (the whole installation).</param>
/// <param name="Permissions">GitHub's <c>permissions</c> object: name to level.</param>
public sealed record InstallationToken(string Token, DateTimeOffset ExpiresAt, IReadOnlyList<string>? Repositories, IReadOnlyDictionary<string, string> Permissions);

/// <summary>The network calls of <c>/token</c>, behind a seam for tests.</summary>
public interface IGitHubInstallationTokens
{
    /// <summary>Exchanges a GitHub App JWT for an installation token, narrowed to <paramref name="scope"/> when one is given.</summary>
    /// <returns><c>null</c> when GitHub refused.</returns>
    Task<InstallationToken?> CreateAsync(Uri api, long installationId, string appJwt, GitHubTokenScope? scope, CancellationToken ct);

    /// <summary>Revokes an installation token (<c>DELETE /installation/token</c>, authenticated by the token itself).</summary>
    /// <returns>Whether GitHub confirmed it.</returns>
    Task<bool> RevokeAsync(Uri api, string token, CancellationToken ct);
}

sealed class GitHubInstallationTokens(IHttpClientFactory clients) : IGitHubInstallationTokens
{
    public async Task<InstallationToken?> CreateAsync(Uri api, long installationId, string appJwt, GitHubTokenScope? scope, CancellationToken ct)
    {
        using var message = Request(HttpMethod.Post, new Uri(api, $"/app/installations/{installationId}/access_tokens"), appJwt);
        if (scope is not null)
            message.Content = JsonContent.Create(Body(scope));
        using var response = await clients.CreateClient(SvcProxy.ClientName).SendAsync(message, ct);
        if (!response.IsSuccessStatusCode)
            return null;
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var root = body.RootElement;
        IReadOnlyList<string>? repositories = root.TryGetProperty("repositories", out var repos) && repos.ValueKind == JsonValueKind.Array
            ? [.. repos.EnumerateArray().Select(r => r.GetProperty("full_name").GetString()!)]
            : null;
        var permissions = root.TryGetProperty("permissions", out var perms) && perms.ValueKind == JsonValueKind.Object
            ? perms.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString() ?? "", StringComparer.Ordinal)
            : new Dictionary<string, string>(StringComparer.Ordinal);
        return new(root.GetProperty("token").GetString()!, root.GetProperty("expires_at").GetDateTimeOffset(), repositories, permissions);
    }

    public async Task<bool> RevokeAsync(Uri api, string token, CancellationToken ct)
    {
        using var message = Request(HttpMethod.Delete, new Uri(api, "/installation/token"), token);
        using var response = await clients.CreateClient(SvcProxy.ClientName).SendAsync(message, ct);
        return response.IsSuccessStatusCode;
    }

    /// <summary>The token request's body: <c>{ "repositories": ["app"], "permissions": { "contents": "read" } }</c>, each only when narrowed.</summary>
    internal static Dictionary<string, object> Body(GitHubTokenScope scope)
    {
        var body = new Dictionary<string, object>(StringComparer.Ordinal);
        if (scope.Repositories.Count > 0)
            body["repositories"] = scope.RepositoryNames;
        if (scope.Permissions.Count > 0)
            body["permissions"] = scope.Permissions.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        return body;
    }

    static HttpRequestMessage Request(HttpMethod method, Uri uri, string bearer)
    {
        var message = new HttpRequestMessage(method, uri);
        message.Headers.Authorization = new("Bearer", bearer);
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        message.Headers.UserAgent.Add(new ProductInfoHeaderValue("Tiresias", "1"));
        message.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        return message;
    }
}

/// <summary>
/// <c>POST /token/{service}</c>, device-signed and carrying the user's approval: an installation token for a GitHub App service.
/// The app's private key signs a JWT here and is zeroed; only the token, scoped to the installation
/// and dead within the hour, goes back to the device. With an approved scope, GitHub is asked for
/// those repositories and permissions only, and a token wider than that is revoked, not handed out.
/// </summary>
sealed class TokenEndpoint(BrokerState state, IGitHubInstallationTokens github, TimeProvider time)
{
    public async Task<IResult> HandleAsync(HttpContext context, string service, Tiresias.Access.SignedApproval? approval)
    {
        var (allowed, refusal) = state.AuthorizeToken(service, (string)context.Items[DeviceSignatureMiddleware.DeviceItem]!, approval);
        if (refusal is not null)
            return Results.Json(new { refusal.Reason, refusal.ElevationNeeded }, statusCode: refusal.Status);

        using (allowed)
        {
            if (GitHubAppSecret.Parse(System.Text.Encoding.UTF8.GetBytes(allowed!.TakeSecret())) is not { } app)
            {
                allowed.Complete(StatusCodes.Status500InternalServerError, "secret-not-github-app");
                return Results.Json(new { reason = "secret-not-github-app" }, statusCode: StatusCodes.Status500InternalServerError);
            }

            // AuthorizeToken took the scope from a verified approval, which Approval.Parse refuses if it doesn't parse.
            var scope = allowed.Scope is { } canonical ? GitHubTokenScope.Parse(canonical) : null;
            var jwt = GitHubAppJwt.Create(app.AppId, app.PrivateKeyPem, time.GetUtcNow());
            InstallationToken? token;
            try
            {
                token = await github.CreateAsync(allowed.Service.Upstream, app.InstallationId, jwt, scope, context.RequestAborted);
            }
            catch (HttpRequestException)
            {
                token = null;
            }
            if (token is null)
            {
                allowed.Complete(StatusCodes.Status502BadGateway, "github-refused");
                return Results.Json(new { reason = "github-refused" }, statusCode: StatusCodes.Status502BadGateway);
            }
            if (scope?.Check(token.Repositories, token.Permissions) is { } wider)
            {
                var revoked = false;
                try
                {
                    revoked = await github.RevokeAsync(allowed.Service.Upstream, token.Token, CancellationToken.None);
                }
                catch (HttpRequestException)
                {
                }
                allowed.Complete(StatusCodes.Status502BadGateway, $"github-scope-wider: {wider}; {(revoked ? "revoked" : "revoke failed")}");
                return Results.Json(new { reason = "github-scope-wider" }, statusCode: StatusCodes.Status502BadGateway);
            }
            allowed.Complete(StatusCodes.Status200OK, scope is null ? $"until {token.ExpiresAt:O}" : $"until {token.ExpiresAt:O} for {scope.Canonical()}");
            return Results.Ok(new { token = token.Token, expiresAt = token.ExpiresAt });
        }
    }
}
