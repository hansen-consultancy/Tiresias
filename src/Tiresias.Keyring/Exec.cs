using System.Diagnostics;
using Tiresias.Access;
using Tiresias.Client;
using Tiresias.Agent;
using Tiresias.GitHub;
using Tiresias.Vault;

namespace Tiresias.Keyring;

/// <summary>
/// <c>tir exec</c>: one consent for a set of services, then a child process whose environment holds
/// placeholders (and, for a GitHub App, an installation token) per <see cref="ExecPlan"/>. The
/// placeholders and the installation token are revoked when the child exits, so nothing it leaked
/// outlives it. <c>--repo</c> and <c>--permission</c> narrow the installation token.
/// </summary>
static class Exec
{
    public static async Task<int> RunAsync(CommandLine args)
    {
        var slugs = args.Require(1, "service").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (args.Rest.Count == 0)
            throw new UsageException("Nothing to run. Put the command after --.");
        var settings = KeyringStore.Settings;
        var vault = VaultFile.Load(settings.VaultPath);
        var services = slugs.Select(s => vault.FindService(s) ?? throw new UsageException($"No service '{s}' in {settings.VaultPath}.")).ToArray();
        var consumer = $"exec:{Path.GetFileName(args.Rest[0])}";
        var purpose = args.Require("--purpose");
        var duration = Terminal.ParseDuration(args.Option("--for") ?? "1h");
        var ceiling = args.Option("--ceiling");
        var (scope, scopeProblems) = GitHubTokenScope.Create(List(args, "--repo"), List(args, "--permission"));
        if (scopeProblems.Count > 0)
            return Fail(string.Join(Environment.NewLine, scopeProblems));
        if (scope is not null && !services.Any(ExecPlan.IsGitHubApp))
            throw new UsageException("--repo and --permission narrow a GitHub App token, and none of these services is a GitHub App.");

        var requests = services.Where(s => !ExecPlan.IsGitHubApp(s))
            .Select(s => (Service: s, Request: new AccessRequest(consumer, null, s.Slug, ceiling, purpose, duration)))
            .ToArray();
        var problems = requests.SelectMany(r => Consent.Validate(r.Request, r.Service)).ToArray();
        if (problems.Length > 0)
            return Fail(string.Join(Environment.NewLine, problems));

        var lines = new List<string> { $"Run: {string.Join(' ', args.Rest)}" };
        foreach (var (service, request) in requests)
            lines.AddRange(Consent.Describe(request, service).Select(line => "  " + line).Append(""));
        foreach (var service in services.Where(ExecPlan.IsGitHubApp))
        {
            lines.Add($"  {service.Slug}: a GitHub App installation token in GH_TOKEN, revoked when the command exits (valid up to 1 h)");
            lines.AddRange(GitHubTokenScope.Describe(scope).Select(line => "    " + line));
        }
        foreach (var service in services)
            if (ExecPlan.LoginGrant(service, ceiling) is { } login)
                lines.Add($"  {service.Slug}: a temporary SQL login ({login.Name}) in {ExecPlan.EnvName(service.Slug)}_CONNECTION_STRING, dropped when the lease ends");
        foreach (var line in lines)
            Console.WriteLine(line);
        if (!await AppLink.ApproveAsync($"tir exec {Path.GetFileName(args.Rest[0])}", lines))
            return Fail("Not approved.");
        using var client = BrokerClient.For(await Commands.ReachableBrokerAsync());
        // One Hello prompt signs an approval per service, each exactly as shown above.
        var approvals = new Dictionary<Tiresias.Policy.Service, SignedApproval>();
        using (var hello = HelloKeyWrapper.Open(create: false))
            foreach (var service in services)
                approvals[service] = ExecPlan.IsGitHubApp(service)
                    ? Approvals.Sign(hello, (lease, now) => Approval.ForToken(lease, service.Slug, consumer, purpose, now, scope))
                    : Approvals.Mint(hello, requests.Single(r => r.Service == service).Request);
        var credentials = new List<ExecCredential>();
        var minted = new List<string>();
        var installationTokens = new List<(Uri Api, string Token)>();
        try
        {
            foreach (var service in services)
            {
                var response = ExecPlan.IsGitHubApp(service)
                    ? await client.PostAsync($"/token/{service.Slug}", approvals[service])
                    : await client.PostAsync("/placeholder", approvals[service]);
                if (!response.Ok || response.Body is not { } body)
                    return Fail($"{service.Slug}: {response.Describe()}");
                var token = body.GetProperty("token").GetString()!;
                if (!ExecPlan.IsGitHubApp(service))
                    minted.Add(token);
                else
                    installationTokens.Add((service.Upstream, token));
                var connectionString = ExecPlan.LoginGrant(service, ceiling) is { } login
                    ? (await SqlLogin.RequestAsync(service.Slug, login.Name, token)).ConnectionString
                    : null;
                credentials.Add(new(service, token, connectionString) { Raven = body.TryGetProperty("raven", out var raven) && raven.GetBoolean() });
            }

            var start = new ProcessStartInfo(args.Rest[0]) { UseShellExecute = false };
            foreach (var arg in args.Rest.Skip(1))
                start.ArgumentList.Add(arg);
            foreach (var (name, value) in ExecPlan.Environment(credentials, PlaceholderMinter.Endpoint))
                start.Environment[name] = value;
            using var child = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {args.Rest[0]}.");
            ConsoleCancelEventHandler ignoreCancel = (_, e) => e.Cancel = true;
            Console.CancelKeyPress += ignoreCancel;
            try
            {
                await child.WaitForExitAsync();
            }
            finally
            {
                Console.CancelKeyPress -= ignoreCancel;
            }
            return child.ExitCode;
        }
        finally
        {
            foreach (var token in minted)
            {
                try
                {
                    await client.PostAsync("/placeholder/revoke", new { token });
                }
                catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException)
                {
                }
            }
            foreach (var (api, token) in installationTokens)
                await RevokeInstallationTokenAsync(api, token);
        }
    }

    /// <summary>Each value of a repeatable option, commas splitting one value into several: <c>--repo a/b,a/c</c>.</summary>
    static IEnumerable<string> List(CommandLine args, string name) =>
        args.Options(name).SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    /// <summary>
    /// <c>DELETE /installation/token</c>, authenticated by the token itself, so a token the child
    /// leaked dies with it rather than within the hour. Best effort: GitHub expires it anyway.
    /// </summary>
    static async Task RevokeInstallationTokenAsync(Uri api, string token)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            using var message = new HttpRequestMessage(HttpMethod.Delete, new Uri(api, "/installation/token"));
            message.Headers.Authorization = new("Bearer", token);
            message.Headers.Accept.ParseAdd("application/vnd.github+json");
            message.Headers.UserAgent.ParseAdd("Tiresias/1");
            message.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            using var response = await http.SendAsync(message);
            if (!response.IsSuccessStatusCode)
                Console.Error.WriteLine($"GitHub did not revoke the installation token ({(int)response.StatusCode}); it expires within the hour.");
        }
        catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException)
        {
            Console.Error.WriteLine("Could not reach GitHub to revoke the installation token; it expires within the hour.");
        }
    }

    static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
