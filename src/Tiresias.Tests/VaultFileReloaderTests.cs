using NSec.Cryptography;
using Tiresias.Audit;
using Tiresias.Broker;
using Tiresias.Leases;
using Tiresias.Policy;
using Tiresias.Vault;

namespace Tiresias.Tests;

public class VaultFileReloaderTests
{
    static readonly DateTimeOffset T0 = new(2026, 11, 17, 8, 0, 0, TimeSpan.Zero);
    static readonly DateTime Stamp0 = new(2026, 11, 17, 8, 0, 0, DateTimeKind.Utc);

    TestVault vault = null!;
    Key identity = null!;
    ManualTime time = null!;
    string folder = "";
    string vaultPath = "";
    string auditPath = "";
    BrokerState state = null!;
    VaultFileReloader reloader = null!;
    int writes;

    [SetUp]
    public void SetUp()
    {
        vault = TestVault.Create();
        identity = Key.Create(SignatureAlgorithm.Ed25519);
        time = new ManualTime(T0);
        folder = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"tir-reload-{Guid.NewGuid():N}")).FullName;
        vaultPath = Path.Combine(folder, "vault.json");
        auditPath = Path.Combine(folder, "audit.jsonl");
        writes = 0;
        Write(vault.Document);
        state = new BrokerState(vault.Document, LeaseTerms.Workday(TimeZoneInfo.FindSystemTimeZoneById("Europe/Brussels")),
            new AuditLog(auditPath, time), identity, time);
        reloader = new VaultFileReloader(state, vaultPath);
    }

    [TearDown]
    public void TearDown()
    {
        state.Dispose();
        identity.Dispose();
        vault.Dispose();
        Directory.Delete(folder, recursive: true);
    }

    /// <summary>Each write gets a timestamp of its own, as a save some seconds later would.</summary>
    void Write(VaultDocument document)
    {
        VaultFile.Save(vaultPath, document);
        File.SetLastWriteTimeUtc(vaultPath, Stamp0.AddSeconds(++writes));
    }

    void WriteText(string text)
    {
        File.WriteAllText(vaultPath, text);
        File.SetLastWriteTimeUtc(vaultPath, Stamp0.AddSeconds(++writes));
    }

    string[] AuditLines() => File.ReadAllLines(auditPath);

    VaultDocument WithNewerRead(out SealedSecret newer)
    {
        newer = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        var n = newer;
        return vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read"), n] };
    }

    [Test]
    public void An_unchanged_file_is_not_reloaded() =>
        Assert.That(reloader.ReloadIfChanged(), Is.Null);

    [Test]
    public void A_changed_file_is_reloaded_and_reports_what_the_lease_lacks()
    {
        state.BeginLease("laptop");
        Write(WithNewerRead(out _));

        var reload = reloader.ReloadIfChanged();

        Assert.That(reload!.Refused, Is.False);
        Assert.That(reload.Unleased, Does.Contain("llm-read"));
        Assert.That(reloader.ReloadIfChanged(), Is.Null, "once");
    }

    [Test]
    public void An_unreadable_file_is_audited_once_and_loaded_once_fixed()
    {
        WriteText("not json");

        var first = reloader.ReloadIfChanged();
        Assert.That(first!.Refused, Is.True);
        Assert.That(first.Message, Does.Contain("can't be read"));
        Assert.That(reloader.ReloadIfChanged(), Is.Null, "the same file is not retried at every request");
        Assert.That(AuditLines(), Has.Exactly(1).Contains("vault-unreadable: "));

        Write(WithNewerRead(out _));
        Assert.That(reloader.ReloadIfChanged()!.Refused, Is.False);
    }

    [Test]
    public void A_refused_file_is_tried_again_at_the_next_lease()
    {
        var offer = state.BeginLease("laptop").Offer;
        Write(WithNewerRead(out var newer));
        Assert.That(reloader.ReloadIfChanged()!.Refused, Is.False);
        var boxes = new Dictionary<string, byte[]> { ["llm-read"] = vault.SealDek(offer, "llm-read", SecretEnvelope.UnwrapDek(newer, vault.Tpm)!) };
        Assert.That(state.Seal(offer.LeaseId, boxes, vault.ApprovalKey(offer.LeaseId)).Result!.Accepted, Is.EqualTo(new[] { "llm-read" }));

        Write(vault.Document);
        var refused = reloader.ReloadIfChanged();
        Assert.That(refused!.Refused, Is.True);
        Assert.That(refused.Message, Does.Contain("llm-read"));
        Assert.That(reloader.ReloadIfChanged(), Is.Null, "not again during the same lease");
        Assert.That(AuditLines(), Has.Exactly(1).Contains("secret-rolled-back: llm-read; vault reload refused"));

        state.End();
        Assert.That(reloader.ReloadIfChanged()!.Refused, Is.False, "a new lease starts its own high-water mark");
    }
}
