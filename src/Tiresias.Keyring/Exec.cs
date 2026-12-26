using System.Diagnostics;
using Tiresias.Access;
using Tiresias.Client;
using Tiresias.Agent;
using Tiresias.Vault;

namespace Tiresias.Keyring;

/// <summary>
/// <c>tir exec</c>: one consent for a set of services, then a child process whose environment holds
/// placeholders (and, for a GitHub App, an installation token) per <see cref="ExecPlan"/>. The
/// placeholders are revoked when the child exits, so nothing it leaked outlives it.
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
            lines.Add($"  {service.Slug}: a GitHub App installation token in GH_TOKEN (valid up to 1 h)");
        foreach (var service in services)
            if (ExecPlan.LoginGrant(service, ceiling) is { } login)
                lines.Add($"  {service.Slug}: a temporary SQL login ({login.Name}) in {ExecPlan.EnvName(service.Slug)}_CONNECTION_STRING, dropped when the lease ends");
        foreach (var line in lines)
            Console.Error.WriteLine(line);
        var specs = services.Select(service => ExecPlan.IsGitHubApp(service)
            ? new ControlApprovalSpec(Approval.TokenOp, service.Slug, consumer, purpose)
            : new ControlApprovalSpec(Approval.MintOp, service.Slug, consumer, purpose, ceiling, (long)duration.TotalSeconds)).ToArray();
        var consent = await AppLink.ApproveAndSignAsync($"tir exec {Path.GetFileName(args.Rest[0])}", lines, specs,
            Directory.GetCurrentDirectory(), args.Rest);
        if (consent.HandledByApp)
        {
            if (!consent.Approved)
                return Fail("Not approved.");
        }
        else if (!Terminal.Confirm("Approve?"))
        {
            return Fail("Not approved.");
        }

        using var client = BrokerClient.For(await Commands.ReachableBrokerAsync());
        var approvals = new Dictionary<Tiresias.Policy.Service, SignedApproval>();
        if (consent.SignedApprovals is { Count: var signedCount } && signedCount == services.Length)
        {
            for (var i = 0; i < services.Length; i++)
                approvals[services[i]] = consent.SignedApprovals[i];
        }
        else
        {
            // Standalone (app not running): one Hello prompt signs an approval per service.
            using var hello = HelloKeyWrapper.Open(create: false);
            foreach (var service in services)
                approvals[service] = ExecPlan.IsGitHubApp(service)
                    ? Approvals.Sign(hello, (lease, now) => Approval.ForToken(lease, service.Slug, consumer, purpose, now))
                    : Approvals.Mint(hello, requests.Single(r => r.Service == service).Request);
        }
        var credentials = new List<ExecCredential>();
        var minted = new List<string>();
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
        }
    }

    static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
