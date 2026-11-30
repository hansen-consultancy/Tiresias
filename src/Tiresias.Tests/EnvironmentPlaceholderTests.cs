using Tiresias.EnvironmentVariables;

namespace Tiresias.Tests;

/// <summary>Variables handed out as a broker placeholder instead of their value.</summary>
public class EnvironmentPlaceholderTests
{
    static readonly Uri Forwarder = new("http://127.0.0.1:7781");

    static readonly SealedEnvironment Sealed = SealedEnvironment.Empty
        .WithGlobal([new("OPENAI_API_KEY", "sk-real"), new("DB_PASSWORD", "hunter2")])
        .WithPlaceholder(new("OPENAI_API_KEY", "openai", "OPENAI_BASE_URL"));

    [TestCase("OPENAI_API_KEY", "OPENAI_BASE_URL")]
    [TestCase("anthropic_key", "ANTHROPIC_BASE_URL")]
    [TestCase("HF_TOKEN", "HF_BASE_URL")]
    [TestCase("_KEY", null)]
    [TestCase("PASSWORD", null)]
    public void The_base_url_variable_follows_the_key_s_name(string variable, string? expected) =>
        Assert.That(SealedEnvironment.BaseUrlVariableFor(variable), Is.EqualTo(expected));

    [Test]
    public void Deliveries_survive_the_document_and_replace_one_for_the_same_variable()
    {
        var replaced = Sealed.WithPlaceholder(new("openai_api_key", "llm", "LLM_URL"));

        var back = SealedEnvironment.FromDocument(replaced.ToDocument());

        Assert.That(back.Placeholders, Is.EqualTo(new[] { new EnvironmentPlaceholder("openai_api_key", "llm", "LLM_URL") }));
        Assert.That(back.PlaceholderFor("OPENAI_API_KEY")?.Service, Is.EqualTo("llm"));
        Assert.That(back.WithoutPlaceholder("OPENAI_API_KEY").Placeholders, Is.Empty);
    }

    [Test]
    public void A_document_without_deliveries_reads_as_values_only() =>
        Assert.That(SealedEnvironment.FromDocument(SealedEnvironment.Empty.WithGlobal([new("A", "1")]).ToDocument()).Placeholders, Is.Empty);

    [Test]
    public async Task A_placeholder_variable_gets_a_placeholder_and_the_forwarder_never_the_value()
    {
        var delivery = await EnvironmentDelivery.DeliverAsync(Sealed, Sealed.Global, Forwarder,
            (placeholder, _) => Task.FromResult(new MintedPlaceholder($"tirph_{placeholder.Service}_x")), CancellationToken.None);

        Assert.That(delivery.Variables, Is.EqualTo(new Dictionary<string, string>
        {
            ["OPENAI_API_KEY"] = "tirph_openai_x",
            ["OPENAI_BASE_URL"] = "http://127.0.0.1:7781/svc/openai",
            ["DB_PASSWORD"] = "hunter2",
        }));
        Assert.That(delivery.Problems, Is.Empty);
        Assert.That(EnvironmentDelivery.Placeholders(delivery.Variables.Values), Is.EqualTo(new[] { "tirph_openai_x" }));
    }

    [Test]
    public async Task A_placeholder_that_can_t_be_minted_leaves_the_variable_out_and_says_why()
    {
        var delivery = await EnvironmentDelivery.DeliverAsync(Sealed, Sealed.Global, Forwarder,
            (_, _) => Task.FromResult(new MintedPlaceholder(null, "the solo broker isn't running")), CancellationToken.None);

        Assert.That(delivery.Variables.Keys, Is.EqualTo(new[] { "DB_PASSWORD" }));
        Assert.That(delivery.Problems.Single(), Does.Contain("OPENAI_API_KEY").And.Contain("solo broker").And.Not.Contain("sk-real"));
    }

    [Test]
    public void Tir_run_only_picks_the_names_it_was_given_and_reports_the_rest()
    {
        var (picked, missing) = SealedVariables.Pick(Sealed.Global, ["db_password", "NOPE"]);
        Assert.That(picked.Select(v => v.Name), Is.EqualTo(new[] { "DB_PASSWORD" }));
        Assert.That(missing, Is.EqualTo(new[] { "NOPE" }));
        Assert.That(SealedVariables.Pick(Sealed.Global, null).Picked, Has.Count.EqualTo(2));
    }

    [TestCase(new[] { "DB_PASSWORD", "NOPE" }, false, TestName = "A name that isn't sealed beside one that is is skipped")]
    [TestCase(new[] { "NOPE" }, true, TestName = "A request where no name is sealed is refused")]
    [TestCase(new[] { "DB_PASSWORD" }, false, TestName = "A request where every name is sealed goes ahead")]
    [TestCase(null, false, TestName = "A request naming nothing goes ahead")]
    public void Tir_run_only_refuses_only_when_no_name_is_sealed(string[]? names, bool refused)
    {
        var (picked, missing) = SealedVariables.Pick(Sealed.Global, names);
        Assert.That(SealedVariables.Refuses(picked, missing), Is.EqualTo(refused));
    }

    [Test]
    public void Consent_lists_a_placeholder_as_one()
    {
        Assert.That(EnvironmentDelivery.Describe(Sealed, "OPENAI_API_KEY"), Is.EqualTo("OPENAI_API_KEY (a placeholder for openai)"));
        Assert.That(EnvironmentDelivery.Describe(Sealed, "DB_PASSWORD"), Is.EqualTo("DB_PASSWORD"));
    }

    [Test]
    public async Task A_terminal_keeps_its_placeholder_until_it_nears_expiry_or_exits()
    {
        var time = new ManualTime(new DateTimeOffset(2026, 11, 18, 8, 0, 0, TimeSpan.Zero));
        var cache = new ShellPlaceholders(time);
        var shell = new ShellIdentity(42, new DateTime(2026, 11, 18, 7, 0, 0, DateTimeKind.Utc), @"C:\pwsh.exe");
        var placeholder = Sealed.Placeholders[0];
        var minted = 0;
        Task<MintedPlaceholder> Mint() => Task.FromResult(new MintedPlaceholder($"tirph_openai_{++minted}"));

        Assert.That((await cache.GetAsync(shell, placeholder, Mint)).Token, Is.EqualTo("tirph_openai_1"));
        time.Now += TimeSpan.FromHours(9);
        Assert.That((await cache.GetAsync(shell, placeholder, Mint)).Token, Is.EqualTo("tirph_openai_1"), "a folder change reuses it");
        time.Now += TimeSpan.FromMinutes(40);
        Assert.That((await cache.GetAsync(shell, placeholder, Mint)).Token, Is.EqualTo("tirph_openai_2"), "close to the 10 h limit it is minted again");

        Assert.That(cache.Release((_, _) => true), Is.EqualTo(new[] { "tirph_openai_1" }), "the replaced one is revoked");
        Assert.That(cache.Release((_, _) => true), Is.Empty);
        Assert.That(cache.Release((id, _) => id != 42), Is.EqualTo(new[] { "tirph_openai_2" }));
        Assert.That(cache.Release((_, _) => false), Is.Empty);
    }

    [Test]
    public async Task A_placeholder_capped_at_the_lease_s_end_is_minted_again_before_then()
    {
        var time = new ManualTime(new DateTimeOffset(2026, 11, 18, 15, 0, 0, TimeSpan.Zero));
        var cache = new ShellPlaceholders(time);
        var shell = new ShellIdentity(7, new DateTime(2026, 11, 18, 14, 0, 0, DateTimeKind.Utc), @"C:\pwsh.exe");
        var minted = 0;
        Task<MintedPlaceholder> Mint() => Task.FromResult(new MintedPlaceholder($"tirph_openai_{++minted}", ExpiresAt: time.Now.AddHours(5)));

        await cache.GetAsync(shell, Sealed.Placeholders[0], Mint);
        time.Now += TimeSpan.FromMinutes(4 * 60 + 40);

        Assert.That((await cache.GetAsync(shell, Sealed.Placeholders[0], Mint)).Token, Is.EqualTo("tirph_openai_2"), "the broker's 20:00, not 01:00");
    }

    [Test]
    public async Task A_terminal_revokes_a_previous_placeholder_when_its_destination_or_delivery_changes()
    {
        var cache = new ShellPlaceholders(TimeProvider.System);
        var shell = new ShellIdentity(42, DateTime.UnixEpoch, @"C:\pwsh.exe");
        var placeholder = Sealed.Placeholders[0];
        var access = EnvironmentVariableAccess.For(Sealed, placeholder.Variable, null, Forwarder);
        var remapped = EnvironmentVariableAccess.For(Sealed.WithPlaceholder(placeholder with { Service = "another" }), placeholder.Variable, null, Forwarder);
        var minted = 0;
        Task<MintedPlaceholder> Mint() => Task.FromResult(new MintedPlaceholder($"fixture-{++minted}"));
        var first = await cache.GetAsync(shell, access, Mint);
        Assert.That((await cache.GetAsync(shell, access, Mint)).Token, Is.EqualTo(first.Token));
        Assert.That((await cache.GetAsync(shell, remapped, Mint)).Token, Is.Not.EqualTo(first.Token));
        Assert.That(cache.Release((_, _) => true), Is.EqualTo(new[] { first.Token }));

        var raw = new EnvironmentVariableAccess(placeholder.Variable);
        var current = new Dictionary<string, EnvironmentVariableAccess>(StringComparer.OrdinalIgnoreCase) { [raw.Name] = raw };
        Assert.That(cache.ReleaseChanged(shell, current), Is.EqualTo(new[] { "fixture-2" }));
        Assert.That(cache.ReleaseChanged(shell, current), Is.Empty);
        Assert.That((await cache.GetAsync(shell, remapped, Mint)).Token, Is.EqualTo("fixture-3"));
    }
}
