using System.Text.Json;
using Tiresias.Audit;
using Tiresias.EnvironmentVariables;
using Tiresias.UserSecrets;

namespace Tiresias.Tests;

/// <summary><c>tir env get</c>: which variables it hands a placeholder for, session approvals, what it prints and records.</summary>
public class PlaceholderRequestTests
{
    static readonly Uri Forwarder = new("http://127.0.0.1:7781");
    const string Program = @"C:\Users\alice\AppData\Local\Example\desktop.exe";

    static readonly SealedEnvironment Sealed = SealedEnvironment.Empty
        .WithGlobal([new("LLM_KEY", "sk-real"), new("DB_PASSWORD", "hunter2")])
        .WithPlaceholder(new("LLM_KEY", "llm", "LLM_BASE_URL"))
        .WithFolder(@"C:\work\shop", [new("SHOP_TOKEN", "shop-real")]);

    [Test]
    public void A_variable_delivered_as_a_placeholder_resolves_with_the_delivery_consent_shows()
    {
        var (variable, access, refused) = PlaceholderRequest.Resolve(Sealed, @"C:\anywhere", "llm_key", Forwarder);

        Assert.That(refused, Is.Null);
        Assert.That(variable!.Name, Is.EqualTo("LLM_KEY"));
        Assert.That(access!.Describe(), Is.EqualTo("LLM_KEY (global, placeholder for llm, LLM_BASE_URL = http://127.0.0.1:7781/svc/llm)"));
    }

    [TestCase("DB_PASSWORD", PlaceholderOutcome.NotPlaceholder)]
    [TestCase("SHOP_TOKEN", PlaceholderOutcome.NotPlaceholder)]
    [TestCase("MISSING", PlaceholderOutcome.NotSealed)]
    public void A_value_or_an_unknown_name_is_refused_and_never_resolved(string name, PlaceholderOutcome expected)
    {
        var (variable, access, refused) = PlaceholderRequest.Resolve(Sealed, @"C:\work\shop\src", name, Forwarder);

        Assert.That(refused, Is.EqualTo(expected));
        Assert.That(variable, Is.Null);
        Assert.That(access, Is.Null);
    }

    [Test]
    public void A_folder_s_variable_is_not_sealed_outside_it()
    {
        var withFolderPlaceholder = Sealed.WithPlaceholder(new("SHOP_TOKEN", "shop", "SHOP_BASE_URL"));

        Assert.That(PlaceholderRequest.Resolve(withFolderPlaceholder, @"C:\elsewhere", "SHOP_TOKEN", Forwarder).Refused, Is.EqualTo(PlaceholderOutcome.NotSealed));
        Assert.That(PlaceholderRequest.Resolve(withFolderPlaceholder, null, "SHOP_TOKEN", Forwarder).Refused, Is.EqualTo(PlaceholderOutcome.NotSealed));
        var (_, access, refused) = PlaceholderRequest.Resolve(withFolderPlaceholder, @"C:\work\shop", "SHOP_TOKEN", Forwarder);
        Assert.That(refused, Is.Null);
        Assert.That(access!.Folder, Is.EqualTo(@"C:\work\shop"));
    }

    [Test]
    public void Prints_name_value_lines_or_json_with_the_expiry()
    {
        var given = new Dictionary<string, string> { ["LLM_KEY"] = "tirph_example", ["LLM_BASE_URL"] = "http://127.0.0.1:7781/svc/llm" };
        var expires = new DateTimeOffset(2026, 12, 2, 18, 0, 0, TimeSpan.FromHours(1));

        Assert.That(PlaceholderRequest.Format(given, expires, json: false),
            Is.EqualTo("LLM_BASE_URL=http://127.0.0.1:7781/svc/llm\nLLM_KEY=tirph_example\n"));
        using var document = JsonDocument.Parse(PlaceholderRequest.Format(given, expires, json: true));
        Assert.That(document.RootElement.GetProperty("variables").GetProperty("LLM_KEY").GetString(), Is.EqualTo("tirph_example"));
        Assert.That(document.RootElement.GetProperty("variables").GetProperty("LLM_BASE_URL").GetString(), Is.EqualTo("http://127.0.0.1:7781/svc/llm"));
        Assert.That(document.RootElement.GetProperty("expiresAt").GetDateTimeOffset(), Is.EqualTo(expires));
    }

    [Test]
    public void Json_without_an_expiry_says_null()
    {
        using var document = JsonDocument.Parse(PlaceholderRequest.Format(new Dictionary<string, string> { ["A"] = "b" }, null, json: true));
        Assert.That(document.RootElement.GetProperty("expiresAt").ValueKind, Is.EqualTo(JsonValueKind.Null));
    }

    static EnvironmentVariableAccess Access(SealedEnvironment environment, string name = "LLM_KEY") =>
        PlaceholderRequest.Resolve(environment, null, name, Forwarder).Access!;

    [Test]
    public async Task A_session_approval_covers_only_its_program_and_the_delivery_it_showed()
    {
        var consent = new PlaceholderConsent();
        var prompts = 0;
        async Task<PlaceholderOutcome> Request(string program, EnvironmentVariableAccess access, ConsentAnswer answer)
        {
            var (outcome, _) = await consent.DecideAsync(program, access, default, () =>
            {
                prompts++;
                return Task.FromResult(answer);
            }, () => Task.FromResult(default(ReleasePolicy)), () => { });
            return outcome;
        }

        var access = Access(Sealed);
        var moved = Access(Sealed.WithPlaceholder(new("LLM_KEY", "other", "LLM_BASE_URL")));
        Assert.That(await Request(Program, access, ConsentAnswer.AllowForSession), Is.EqualTo(PlaceholderOutcome.AllowedForSession));
        Assert.That(await Request(Program, access, ConsentAnswer.Deny), Is.EqualTo(PlaceholderOutcome.CoveredBySession));
        Assert.That(await Request(Program.ToUpperInvariant(), access, ConsentAnswer.Deny),
            Is.EqualTo(OperatingSystem.IsWindows() ? PlaceholderOutcome.CoveredBySession : PlaceholderOutcome.Denied));
        Assert.That(await Request(Program, moved, ConsentAnswer.Deny), Is.EqualTo(PlaceholderOutcome.Denied));
        Assert.That(await Request(@"C:\Windows\System32\cmd.exe", access, ConsentAnswer.AllowOnce), Is.EqualTo(PlaceholderOutcome.AllowedOnce));
        Assert.That(await Request(@"C:\Windows\System32\cmd.exe", access, ConsentAnswer.Deny), Is.EqualTo(PlaceholderOutcome.Denied));
        Assert.That(prompts, Is.EqualTo(OperatingSystem.IsWindows() ? 4 : 5));
    }

    [Test]
    public async Task Locking_forgets_session_approvals_even_one_given_while_the_dialog_was_open()
    {
        var consent = new PlaceholderConsent();
        var access = Access(Sealed);
        var (outcome, refusal) = await consent.DecideAsync(Program, access, default, () =>
        {
            consent.Clear();
            return Task.FromResult(ConsentAnswer.AllowForSession);
        }, () => Task.FromResult(default(ReleasePolicy)), () => { });
        Assert.That(outcome, Is.EqualTo(PlaceholderOutcome.Denied));
        Assert.That(refusal, Is.Not.Null);

        await consent.DecideAsync(Program, access, default, () => Task.FromResult(ConsentAnswer.AllowForSession),
            () => Task.FromResult(default(ReleasePolicy)), () => { });
        consent.Clear();
        var next = await consent.DecideAsync(Program, access, default, () => Task.FromResult(ConsentAnswer.Deny),
            () => Task.FromResult(default(ReleasePolicy)), () => { });
        Assert.That(next.Outcome, Is.EqualTo(PlaceholderOutcome.Denied));
    }

    [Test]
    public async Task A_blocked_program_or_a_block_during_the_question_gets_nothing()
    {
        var consent = new PlaceholderConsent();
        var access = Access(Sealed);
        var asked = false;
        var blocked = await consent.DecideAsync(Program, access, new ReleasePolicy(default, "Blocked."), () =>
        {
            asked = true;
            return Task.FromResult(ConsentAnswer.AllowOnce);
        }, () => Task.FromResult(default(ReleasePolicy)), () => { });
        Assert.That(blocked, Is.EqualTo((PlaceholderOutcome.Denied, (string?)"Blocked.")));
        Assert.That(asked, Is.False);

        var changed = await consent.DecideAsync(Program, access, default, () => Task.FromResult(ConsentAnswer.AllowForSession),
            () => Task.FromResult(new ReleasePolicy(new ReleaseScope(1))), () => { });
        Assert.That(changed, Is.EqualTo((PlaceholderOutcome.Denied, (string?)ReleasePolicy.Changed)));
    }

    [Test]
    public void The_environment_changing_before_delivery_stops_it()
    {
        var consent = new PlaceholderConsent();
        Assert.ThrowsAsync<InvalidDataException>(async () => await consent.DecideAsync(Program, Access(Sealed), default,
            () => Task.FromResult(ConsentAnswer.AllowOnce), () => Task.FromResult(default(ReleasePolicy)),
            () => throw new InvalidDataException("Environment changed.")));
    }

    [TestCase(PlaceholderOutcome.AllowedOnce, AuditKind.Allow, "placeholder allowed once")]
    [TestCase(PlaceholderOutcome.AllowedForSession, AuditKind.Allow, "placeholder allowed for this session")]
    [TestCase(PlaceholderOutcome.CoveredBySession, AuditKind.Allow, "placeholder allowed earlier for this session")]
    [TestCase(PlaceholderOutcome.Denied, AuditKind.Deny, "denied")]
    [TestCase(PlaceholderOutcome.NotPlaceholder, AuditKind.Deny, "handed out as its value, so not printed")]
    [TestCase(PlaceholderOutcome.NotSealed, AuditKind.Deny, "not sealed")]
    public void Each_outcome_is_recorded_with_the_program_and_variable(PlaceholderOutcome outcome, AuditKind kind, string said) =>
        Assert.That(PlaceholderActivity.Record(outcome, Program, 4242, "LLM_KEY"), Is.EqualTo(new AuditRecord(kind,
            Consumer: "environment", Service: "tir env get", Process: $"{Program} (pid 4242)", Reason: $"LLM_KEY: {said}")));

    [Test]
    public void Held_placeholders_are_released_once_and_refused_after_the_session_ended()
    {
        var held = new HeldPlaceholders();
        Assert.That(held.Hold(["tirph_a"], () => true), Is.True);
        Assert.That(held.Hold(["tirph_b"], () => false), Is.False);
        Assert.That(held.Release(), Is.EqualTo(new[] { "tirph_a" }));
        Assert.That(held.Release(), Is.Empty);
    }
}
