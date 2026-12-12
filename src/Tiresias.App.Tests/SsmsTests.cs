using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using NUnit.Framework;
using Tiresias.Access;
using Tiresias.Agent;
using Tiresias.Client;
using Tiresias.Policy;

namespace Tiresias.App.Tests;

public partial class SsmsTests
{
    const string LeaseId = "lease-1";
    const string Password = "s3cr;et=pw";
    const string ConnectionString = $"Data Source=sql.example.com;Initial Catalog=shop;User ID=tir_shop_read;Password='{Password}';TrustServerCertificate=True";
    const string Exe = @"C:\Program Files\Microsoft SQL Server Management Studio 21\Release\Common7\IDE\SSMS.exe";

    static Grant SqlGrant(string name, bool logins = true, bool elevation = false) =>
        new(name, name, new(new HashSet<string>(), []), RequiresElevation: elevation, IssuesLogins: logins);

    static readonly Service Db = new("shop-db", new Uri("mssql://sql.example.com/shop"),
        [SqlGrant("read"), SqlGrant("write"), SqlGrant("admin", elevation: true)]);

    /// <summary>A machine that records every edge it is asked to touch.</summary>
    sealed class Fake
    {
        public Service? Service = Db;
        public string? Exe = SsmsTests.Exe;
        public (string?, string?) Readiness = (LeaseId, null);
        public Func<AccessRequest, (string?, string?)> Lease = _ => (ConnectionString, null);
        public Action? StartThrows;
        public List<string> Steps = [];
        public IReadOnlyList<string>? StartedWith;
        public string? Copied;
        public CancellationToken CopyToken;
        public bool IsDemo;

        public SsmsMachine Machine => new(
            slug => { Steps.Add("load"); return Service is { } s && s.Slug == slug ? s : null; },
            () => { Steps.Add("ready"); return Task.FromResult(Readiness); },
            (request, _, _, _) => { Steps.Add("lease"); return Task.FromResult(Lease(request)); },
            () => { Steps.Add("find"); return Exe; },
            (exe, args) => { Steps.Add("start"); StartThrows?.Invoke(); StartedWith = [exe, .. args]; },
            (password, ct) => { Steps.Add("copy"); Copied = password; CopyToken = ct; return Task.CompletedTask; })
        { IsDemo = IsDemo };
    }

    static SsmsApprover Approve(Func<AccessRequest, SignedApproval?> sign, List<AccessRequest>? asked = null, List<IReadOnlyList<string>>? shown = null) =>
        (request, lines, _) =>
        {
            asked?.Add(request);
            shown?.Add(lines);
            return Task.FromResult(sign(request));
        };

    static SignedApproval Mint(AccessRequest request, string leaseId = LeaseId) =>
        new(Approval.ForMint(leaseId, request, DateTimeOffset.UtcNow).Canonical(), []);

    static readonly SsmsApprover Yes = Approve(r => Mint(r));

    static SsmsApprover Never => (_, _, _) => throw new AssertionException("The approver must not be called.");

    static Task<SsmsOutcome> Open(Fake fake, SsmsApprover approve, string? ceiling = null, string slug = "shop-db", CancellationToken ct = default) =>
        Ssms.OpenAsync(fake.Machine, slug, approve, ceiling, null, ct);

    static void AssertNoSecret(SsmsOutcome outcome) =>
        Assert.That(outcome.ToString() + outcome.Detail + string.Join(",", outcome.Notes), Does.Not.Contain("s3cr"));

    [Test]
    public async Task Opening_starts_ssms_then_copies_only_the_password()
    {
        var fake = new Fake();
        var asked = new List<AccessRequest>();
        var outcome = await Open(fake, Approve(r => Mint(r), asked));

        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.Opened));
        Assert.That(outcome.Ok, Is.True);
        Assert.That((outcome.Service, outcome.Grant, outcome.Login, outcome.Server, outcome.Database),
            Is.EqualTo(("shop-db", "read", "tir_shop_read", "sql.example.com", "shop")));
        Assert.That(outcome.Notes, Is.EqualTo(new[] { SsmsNote.TickTrustServerCertificate, SsmsNote.LoginSharedForWorkday }));
        Assert.That(outcome.Detail, Is.Null);
        Assert.That(fake.Steps, Is.EqualTo(new[] { "load", "find", "ready", "lease", "start", "copy" }));
        Assert.That(fake.StartedWith, Is.EqualTo(new[] { Exe, "-S", "sql.example.com", "-d", "shop", "-U", "tir_shop_read" }));
        Assert.That(fake.Copied, Is.EqualTo(Password));
        Assert.That(asked.Single(), Is.EqualTo(new AccessRequest("ssms", null, "shop-db", "read", "open in SSMS", TimeSpan.FromMinutes(5))));
        AssertNoSecret(outcome);
    }

    [Test]
    public async Task A_ceiling_needing_elevation_asks_for_the_grant_below_and_says_so()
    {
        var fake = new Fake();
        var asked = new List<AccessRequest>();
        var shown = new List<IReadOnlyList<string>>();
        var outcome = await Open(fake, Approve(r => Mint(r), asked, shown), ceiling: "admin");

        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.Opened));
        Assert.That(outcome.Grant, Is.EqualTo("write"));
        Assert.That(asked.Single().Ceiling, Is.EqualTo("write"));
        Assert.That(outcome.Notes[0], Is.EqualTo(SsmsNote.GrantDowngraded));
        Assert.That(shown.Single(), Has.Some.Contains("this uses write"));
        Assert.That(shown.Single(), Has.None.Contains("s3cr"));
    }

    [Test]
    public async Task Not_installed_never_asks()
    {
        var fake = new Fake { Exe = null };
        var outcome = await Open(fake, Never);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotInstalled));
        Assert.That(outcome.Cleared.IsCompleted, Is.True);
        Assert.That(fake.Steps, Is.EqualTo(new[] { "load", "find" }));
    }

    [Test]
    public async Task Locked_never_asks()
    {
        var fake = new Fake { Readiness = (null, null) };
        var outcome = await Open(fake, Never);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.Locked));
        Assert.That(fake.Steps, Does.Not.Contain("lease").And.Not.Contain("start"));
    }

    [Test]
    public async Task An_unusable_broker_fails_before_asking()
    {
        var fake = new Fake { Readiness = (LeaseId, "the solo broker isn't running") };
        var outcome = await Open(fake, Never);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.BrokerFailed));
        Assert.That(outcome.Detail, Is.EqualTo("the solo broker isn't running"));
        Assert.That(fake.Steps, Does.Not.Contain("lease"));
    }

    [Test]
    public async Task Services_that_are_missing_or_not_sql_server_are_refused_before_anything_else()
    {
        var missing = new Fake();
        Assert.That((await Open(missing, Never, slug: "nope")).Status, Is.EqualTo(SsmsStatus.NotSql));

        var http = new Fake { Service = Db with { Upstream = new Uri("https://api.example.com/") } };
        Assert.That((await Open(http, Never)).Status, Is.EqualTo(SsmsStatus.NotSql));
        Assert.That(http.Steps, Is.EqualTo(new[] { "load" }));
    }

    [Test]
    public async Task An_unreadable_vault_is_reported_without_throwing()
    {
        var fake = new Fake();
        var machine = fake.Machine with { LoadService = _ => throw new IOException("locked") };
        var outcome = await Ssms.OpenAsync(machine, "shop-db", Never, null, null, default);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotSql));
        Assert.That(outcome.Detail, Is.EqualTo("vault unreadable"));
    }

    [Test]
    public async Task An_unknown_ceiling_and_a_service_without_login_grants_never_ask()
    {
        var fake = new Fake();
        var unknown = await Open(fake, Never, ceiling: "owner");
        Assert.That((unknown.Status, unknown.Grant), Is.EqualTo((SsmsStatus.UnknownGrant, "owner")));

        var noLogins = new Fake { Service = Db with { Grants = [SqlGrant("read", logins: false)] } };
        Assert.That((await Open(noLogins, Never)).Status, Is.EqualTo(SsmsStatus.NoLoginGrant));
        Assert.That(fake.Steps.Concat(noLogins.Steps), Does.Not.Contain("find"));
    }

    [Test]
    public async Task No_means_no_lease_and_no_launch()
    {
        var fake = new Fake();
        var outcome = await Open(fake, Approve(_ => null));
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotApproved));
        Assert.That(fake.Steps, Does.Not.Contain("lease").And.Not.Contain("start").And.Not.Contain("copy"));
    }

    [Test]
    public async Task A_cancelled_prompt_is_a_no()
    {
        var fake = new Fake();
        var outcome = await Open(fake, (_, _, _) => throw new OperationCanceledException());
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotApproved));
        Assert.That(fake.Steps, Does.Not.Contain("lease"));
    }

    static IEnumerable<TestCaseData> WrongApprovals()
    {
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r => Mint(r with { ServiceSlug = "other-db" }))).SetName("{m}(other service)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r => Mint(r with { Ceiling = "write" }))).SetName("{m}(wider ceiling)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r => Mint(r with { Ceiling = null }))).SetName("{m}(every grant)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r => Mint(r with { Duration = TimeSpan.FromHours(10) }))).SetName("{m}(longer)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r => Mint(r, "other-lease"))).SetName("{m}(other lease)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(r =>
            new(Approval.ForElevate(LeaseId, r.ServiceSlug, r.Ceiling!, r.Duration, r.Consumer, DateTimeOffset.UtcNow).Canonical(), []))).SetName("{m}(elevate op)");
        yield return new TestCaseData((Func<AccessRequest, SignedApproval>)(_ => new("not an approval"u8.ToArray(), []))).SetName("{m}(garbage)");
    }

    [TestCaseSource(nameof(WrongApprovals))]
    public async Task An_approval_for_anything_but_the_request_is_refused(Func<AccessRequest, SignedApproval> sign)
    {
        var fake = new Fake();
        var outcome = await Open(fake, Approve(sign));
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotApproved));
        Assert.That(outcome.Detail, Is.Not.Null);
        Assert.That(fake.Steps, Does.Not.Contain("lease"));
    }

    [Test]
    public async Task A_broker_refusal_is_reported_with_its_reason_and_nothing_starts()
    {
        var fake = new Fake { Lease = _ => (null, "403 Forbidden: lease expired") };
        var outcome = await Open(fake, Yes);
        Assert.That((outcome.Status, outcome.Detail), Is.EqualTo((SsmsStatus.BrokerFailed, "403 Forbidden: lease expired")));
        Assert.That(fake.Steps, Does.Not.Contain("start").And.Not.Contain("copy"));
        AssertNoSecret(outcome);
    }

    [Test]
    public async Task Broker_exceptions_become_broker_failures()
    {
        var refused = new Fake { Lease = _ => throw new InvalidOperationException("SQL login refused (409): login_disabled") };
        var a = await Open(refused, Yes);
        Assert.That((a.Status, a.Detail), Is.EqualTo((SsmsStatus.BrokerFailed, "SQL login refused (409): login_disabled")));

        var down = new Fake { Lease = _ => throw new HttpRequestException("connection refused") };
        var b = await Open(down, Yes);
        Assert.That((b.Status, b.Detail), Is.EqualTo((SsmsStatus.BrokerFailed, "the broker didn't answer")));
        Assert.That(down.Steps, Does.Not.Contain("start"));
    }

    [TestCase("Data Source=sql.example.com;User ID=u;Password='s3cr")]
    [TestCase("Data Source=sql.example.com;Password=s3cr")]
    [TestCase("Data Source=-E;User ID=u;Password=s3cr")]
    public async Task An_unusable_connection_string_is_never_echoed(string connectionString)
    {
        var fake = new Fake { Lease = _ => (connectionString, null) };
        var outcome = await Open(fake, Yes);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.BrokerFailed));
        Assert.That(fake.Steps, Does.Not.Contain("start"));
        AssertNoSecret(outcome);
    }

    [Test]
    public async Task Cancelled_while_the_login_is_fetched_never_starts_or_copies()
    {
        using var cts = new CancellationTokenSource();
        var fake = new Fake();
        var lease = fake.Lease;
        fake.Lease = r => { cts.Cancel(); return lease(r); };
        var outcome = await Open(fake, Yes, ct: cts.Token);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.NotApproved));
        Assert.That(fake.Steps, Does.Not.Contain("start").And.Not.Contain("copy"));
        AssertNoSecret(outcome);
    }

    [Test]
    public async Task A_failed_launch_never_copies()
    {
        var fake = new Fake { StartThrows = () => throw new Win32Exception(2) };
        var outcome = await Open(fake, Yes);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.LaunchFailed));
        Assert.That(outcome.Detail, Does.Contain(Exe));
        Assert.That(outcome.Cleared.IsCompleted, Is.True);
        Assert.That(fake.Steps, Does.Not.Contain("copy"));
        AssertNoSecret(outcome);
    }

    [Test]
    public async Task A_busy_clipboard_still_opens_and_says_the_password_was_not_copied()
    {
        var fake = new Fake();
        var machine = fake.Machine with { Copy = (_, _) => throw new Win32Exception(5) };
        var outcome = await Ssms.OpenAsync(machine, "shop-db", Yes, null, null, default);
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.Opened));
        Assert.That(outcome.Detail, Does.Contain("not copied"));
        Assert.That(outcome.Cleared.IsCompleted, Is.True);
    }

    [Test]
    public async Task The_clear_is_handed_the_callers_token_and_its_task()
    {
        using var cts = new CancellationTokenSource();
        var cleared = new TaskCompletionSource();
        CancellationToken seen = default;
        var machine = new Fake().Machine with
        {
            Copy = (_, ct) =>
            {
                seen = ct;
                ct.Register(cleared.SetResult);
                return cleared.Task;
            },
        };
        var outcome = await Ssms.OpenAsync(machine, "shop-db", Yes, null, null, cts.Token);
        Assert.That(seen, Is.EqualTo(cts.Token));
        Assert.That(outcome.Cleared.IsCompleted, Is.False);
        cts.Cancel();
        await outcome.Cleared.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Test]
    public async Task Demo_mode_never_finds_starts_or_copies()
    {
        var fake = new Fake { IsDemo = true, Readiness = ("demo", null) };
        var outcome = await Open(fake, Approve(r => Mint(r, "demo")));
        Assert.That(outcome.Status, Is.EqualTo(SsmsStatus.Demo));
        Assert.That(outcome.Ok, Is.True);
        Assert.That(outcome.Cleared.IsCompleted, Is.True);
        Assert.That(fake.Steps, Is.EqualTo(new[] { "load", "ready", "lease" }));
    }

    [Test]
    public async Task The_demo_login_is_a_readable_made_up_one()
    {
        var request = SsmsPlan.Request(Db, Db.Grants[1], null);
        var (connectionString, problem) = await SsmsMachine.Demo.Lease(request, Mint(request, "demo"), Db.Grants[1], default);
        Assert.That(problem, Is.Null);
        var target = SsmsPlan.Target(connectionString!)!;
        Assert.That((target.Server, target.Database, target.User), Is.EqualTo(("sql.example.com", "shop-db", "tir_demo_write")));
        Assert.That(SsmsMachine.Demo.IsDemo, Is.True);
    }

    [Test]
    public void The_clipboard_is_cleared_only_while_it_still_holds_what_was_put()
    {
        Assert.That(SsmsClipboard.ShouldClear(7, 7), Is.True);
        Assert.That(SsmsClipboard.ShouldClear(7, 8), Is.False);
    }

    [Test, Platform("Win"), NonParallelizable]
    public void The_password_is_kept_out_of_history_and_sync_and_a_changed_clipboard_is_left_alone()
    {
        var first = SsmsClipboard.Put("tiresias-test-one");
        Assert.That(IsClipboardFormatAvailable(13), Is.True);
        foreach (var name in new[] { "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" })
            Assert.That(IsClipboardFormatAvailable(RegisterClipboardFormatW(name)), Is.True, name);

        var second = SsmsClipboard.Put("tiresias-test-two");
        Assert.That(second, Is.Not.EqualTo(first));
        SsmsClipboard.ClearIfUnchanged(first);
        Assert.That(IsClipboardFormatAvailable(13), Is.True, "a clipboard changed since the put must be left alone");

        SsmsClipboard.ClearIfUnchanged(second);
        Assert.That(IsClipboardFormatAvailable(13), Is.False);
    }

    [Test, Platform("Win"), NonParallelizable]
    public async Task Cancelling_the_hold_clears_at_once()
    {
        using var cts = new CancellationTokenSource();
        var cleared = SsmsClipboard.Copy("tiresias-test-three", TimeSpan.FromMinutes(10), cts.Token);
        Assert.That(IsClipboardFormatAvailable(13), Is.True);
        Assert.That(cleared.IsCompleted, Is.False);
        cts.Cancel();
        await cleared.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.That(IsClipboardFormatAvailable(13), Is.False);
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string name);
}
