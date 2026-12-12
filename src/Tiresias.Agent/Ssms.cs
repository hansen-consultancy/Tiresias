using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Tiresias.Access;
using Tiresias.Client;
using Tiresias.Policy;

namespace Tiresias.Agent;

/// <summary>
/// The only part that differs between <c>tir</c> and the app: shows the consent lines and, on yes,
/// returns the Hello-signed approval for <paramref name="request"/>. Returns <c>null</c> on no (Hello
/// cancel included). <see cref="Ssms"/> refuses an approval that is not a mint of exactly the request.
/// </summary>
public delegate Task<SignedApproval?> SsmsApprover(AccessRequest request, IReadOnlyList<string> lines, CancellationToken ct);

public enum SsmsStatus { Opened, Demo, NotApproved, NotInstalled, NotSql, NoLoginGrant, UnknownGrant, Locked, BrokerFailed, LaunchFailed }

/// <summary>
/// What opening SSMS did, for the fronts to word. Never holds the password. <see cref="Cleared"/>
/// completes once the clipboard has been compare-and-cleared, or at once when nothing was copied.
/// </summary>
/// <param name="Detail">A reason for a failure that names no secret: the broker's refusal, a missing file.</param>
public sealed record SsmsOutcome(SsmsStatus Status, string Service, string? Grant, string? Login,
    string? Server, string? Database, IReadOnlyList<SsmsNote> Notes, string? Detail, Task Cleared)
{
    public bool Ok => Status is SsmsStatus.Opened or SsmsStatus.Demo;
}

/// <summary>
/// Opens SSMS on a SQL service, signed in as far as SSMS allows, with the workday lease's temporary
/// login. The login is shared with apps until the workday lease ends; this never drops it. The
/// password goes only to the clipboard (excluded from history and cloud sync), after SSMS has
/// started, and is cleared after <see cref="SsmsPlan.ClipboardHold"/> if the clipboard still holds
/// it, or at once when the token is cancelled. Never throws for an expected failure.
/// </summary>
public static class Ssms
{
    public static Task<SsmsOutcome> OpenAsync(string service, SsmsApprover approve,
        string? ceiling = null, string? purpose = null, CancellationToken ct = default) =>
        OpenAsync(DemoMode.On ? SsmsMachine.Demo : SsmsMachine.Real, service, approve, ceiling, purpose, ct);

    /// <summary>
    /// Clears a password still on the clipboard from the last open, before returning. For a lock,
    /// suspend, quit or console close, where the hold's own clear might not get to run.
    /// </summary>
    public static void ClearClipboardNow()
    {
        if (!DemoMode.On)
            SsmsClipboard.ClearNow();
    }

    internal static async Task<SsmsOutcome> OpenAsync(SsmsMachine machine, string slug, SsmsApprover approve,
        string? ceiling, string? purpose, CancellationToken ct)
    {
        SsmsOutcome Fail(SsmsStatus status, string? grant = null, string? detail = null) =>
            new(status, slug, grant, null, null, null, [], detail, Task.CompletedTask);

        Service? service;
        try
        {
            service = machine.LoadService(slug);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            return Fail(SsmsStatus.NotSql, detail: "vault unreadable");
        }
        if (service is null || service.Upstream.Scheme != "mssql")
            return Fail(SsmsStatus.NotSql);
        var pick = SsmsPlan.PickGrant(service, ceiling);
        if (pick.UnknownCeiling)
            return Fail(SsmsStatus.UnknownGrant, ceiling);
        if (pick.Grant is not { } grant)
            return Fail(SsmsStatus.NoLoginGrant);

        string? exe = null;
        if (!machine.IsDemo)
        {
            exe = await Task.Run(machine.Find, CancellationToken.None);
            if (exe is null)
                return Fail(SsmsStatus.NotInstalled, grant.Name);
        }

        var (leaseId, brokerProblem) = await machine.Readiness();
        if (leaseId is null)
            return Fail(SsmsStatus.Locked, grant.Name);
        if (brokerProblem is not null)
            return Fail(SsmsStatus.BrokerFailed, grant.Name, brokerProblem);

        var request = SsmsPlan.Request(service, grant, purpose);
        if (Consent.Validate(request, service) is [var problem, ..])
            return Fail(SsmsStatus.NotApproved, grant.Name, problem);

        SignedApproval? signed;
        string? signProblem = null;
        try
        {
            signed = await approve(request, SsmsPlan.ConsentLines(service, grant, request, pick.Downgraded), ct);
        }
        catch (OperationCanceledException)
        {
            (signed, signProblem) = (null, "cancelled");
        }
        catch (Exception e) when (e is InvalidOperationException or CryptographicException or IOException)
        {
            // Windows Hello's or the lease's reason (HelloException is an InvalidOperationException);
            // these name no secret, and a silent "not approved" after a yes leaves the user guessing.
            (signed, signProblem) = (null, e.Message.TrimEnd('.'));
        }
        if (signed is null || ct.IsCancellationRequested)
            return Fail(SsmsStatus.NotApproved, grant.Name, signProblem ?? (ct.IsCancellationRequested ? "cancelled" : null));
        if (signed.Approval is null || Approval.Parse(signed.Approval) is not { Op: Approval.MintOp } approval || approval.LeaseId != leaseId || approval.ToAccessRequest() != request)
            return Fail(SsmsStatus.NotApproved, grant.Name, "the approval is not for this request");

        string? connectionString;
        string? leaseProblem;
        try
        {
            (connectionString, leaseProblem) = await machine.Lease(request, signed, grant, ct);
        }
        catch (InvalidOperationException e)
        {
            // SqlLogin's refusal: the broker's status and reason, never the credential.
            (connectionString, leaseProblem) = (null, e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or KeyNotFoundException or OperationCanceledException
            or CryptographicException or UnauthorizedAccessException or FormatException)
        {
            (connectionString, leaseProblem) = (null, ct.IsCancellationRequested ? "cancelled" : "the broker didn't answer");
        }
        if (connectionString is null)
            return Fail(SsmsStatus.BrokerFailed, grant.Name, leaseProblem);
        if (SsmsPlan.Target(connectionString) is not { } target)
            return Fail(SsmsStatus.BrokerFailed, grant.Name, "the broker's connection string couldn't be read");
        if (SsmsPlan.Arguments(target) is not { } arguments)
            return Fail(SsmsStatus.BrokerFailed, grant.Name, "the broker's connection string can't go on a command line");

        List<SsmsNote> notes = [.. pick.Downgraded ? [SsmsNote.GrantDowngraded] : Array.Empty<SsmsNote>(), .. target.Notes, SsmsNote.LoginSharedForWorkday];
        SsmsOutcome Done(SsmsStatus status, string? detail, Task cleared) =>
            new(status, slug, grant.Name, target.User, target.Server, target.Database, notes, detail, cleared);
        if (machine.IsDemo)
            return Done(SsmsStatus.Demo, null, Task.CompletedTask);
        // Cancelled (lock, Ctrl+C) while the login was fetched: don't start SSMS or copy anything.
        if (ct.IsCancellationRequested)
            return Fail(SsmsStatus.NotApproved, grant.Name, "cancelled");

        try
        {
            machine.Start(exe!, arguments);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException or IOException)
        {
            return Done(SsmsStatus.LaunchFailed, $"could not start {exe}", Task.CompletedTask);
        }
        try
        {
            return Done(SsmsStatus.Opened, null, machine.Copy(target.Password, ct));
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            return Done(SsmsStatus.Opened, "the clipboard was busy: the password was not copied", Task.CompletedTask);
        }
    }
}

/// <summary>
/// The edges <see cref="Ssms"/> touches, so its order of steps can be tested whole without the vault,
/// the lease, the broker, SSMS or the clipboard. Six delegates, each a real edge; nothing else.
/// </summary>
/// <param name="LoadService">The service by slug, <c>null</c> when there is none.</param>
/// <param name="Readiness">The open lease's id (<c>null</c> when locked), and why the broker can't be used, if it can't.</param>
/// <param name="Lease">Mint the approved placeholder, trade it for the login's connection string, revoke it; or the broker's refusal.</param>
/// <param name="Find">The SSMS executable to start, or <c>null</c>. Runs off the caller's thread.</param>
/// <param name="Start">Starts SSMS with these arguments.</param>
/// <param name="Copy">Puts the password on the clipboard; the task completes once it is compare-and-cleared.</param>
internal sealed record SsmsMachine(
    Func<string, Service?> LoadService,
    Func<Task<(string? LeaseId, string? BrokerProblem)>> Readiness,
    Func<AccessRequest, SignedApproval, Grant, CancellationToken, Task<(string? ConnectionString, string? Problem)>> Lease,
    Func<string?> Find,
    Action<string, IReadOnlyList<string>> Start,
    Func<string, CancellationToken, Task> Copy)
{
    /// <summary>Plans everything but never finds, starts or copies: the outcome is <see cref="SsmsStatus.Demo"/>.</summary>
    public bool IsDemo { get; init; }

    public static SsmsMachine Real { get; } = new(
        slug => VaultEditor.Load().FindService(slug),
        async () =>
        {
            if (KeyringStore.Lease is not { } lease || lease.HardCapAt <= DateTimeOffset.UtcNow)
                return (null, null);
            if (KeyringStore.Broker is null)
                return (lease.LeaseId, "this PC isn't enrolled with a broker");
            if (KeyringStore.Tenant is { Solo: true } && !await SoloBroker.ReachableAsync())
                return (lease.LeaseId, "the solo broker isn't running");
            return (lease.LeaseId, null);
        },
        LeaseAsync,
        SsmsDiscovery.Find,
        (exe, arguments) =>
        {
            var start = new ProcessStartInfo(exe) { UseShellExecute = false };
            foreach (var argument in arguments)
                start.ArgumentList.Add(argument);
            using var _ = Process.Start(start) ?? throw new InvalidOperationException("SSMS did not start.");
        },
        (password, ct) => SsmsClipboard.Copy(password, SsmsPlan.ClipboardHold, ct));

    /// <summary>The demo's made-up machine: no broker, no lease, a made-up login.</summary>
    public static SsmsMachine Demo { get; } = new(
        slug => VaultEditor.Load().FindService(slug),
        () => Task.FromResult<(string?, string?)>(("demo", null)),
        (request, _, grant, _) => Task.FromResult<(string?, string?)>(
            ($"Data Source=sql.example.com;Initial Catalog={request.ServiceSlug};User ID=tir_demo_{grant.Name};Password=demo-only;Encrypt=True", null)),
        () => null,
        (_, _) => { },
        (_, _) => Task.CompletedTask)
    { IsDemo = true };

    static async Task<(string?, string?)> LeaseAsync(AccessRequest request, SignedApproval approval, Grant grant, CancellationToken ct)
    {
        using var client = BrokerClient.For(KeyringStore.RequireBroker());
        var response = await client.PostAsync("/placeholder", approval);
        if (response is not { Ok: true, Body: { } body } || !body.TryGetProperty("token", out var t) || t.GetString() is not { } token)
            return (null, response.Describe());
        try
        {
            return ((await SqlLogin.RequestAsync(request.ServiceSlug, grant.Name, token, ct)).ConnectionString, null);
        }
        finally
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
