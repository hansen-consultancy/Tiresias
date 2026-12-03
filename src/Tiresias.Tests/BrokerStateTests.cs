using Tiresias.Access;
using Tiresias.Audit;
using Tiresias.Broker;
using Tiresias.Leases;
using Tiresias.Policy;
using Tiresias.Transport;
using Tiresias.Crypto;
using Tiresias.Vault;
using NSec.Cryptography;

namespace Tiresias.Tests;

public class BrokerStateTests
{
    // 09:00 in Brussels (UTC+1 in November): the hard cap is 19:00, ten hours on.
    static readonly DateTimeOffset T0 = new(2026, 11, 17, 8, 0, 0, TimeSpan.Zero);

    TestVault vault = null!;
    Key identity = null!;
    ManualTime time = null!;
    string auditPath = "";
    BrokerState state = null!;

    [SetUp]
    public void SetUp()
    {
        vault = TestVault.Create();
        identity = Key.Create(SignatureAlgorithm.Ed25519);
        time = new ManualTime(T0);
        auditPath = Path.Combine(Path.GetTempPath(), $"tir-state-{Guid.NewGuid():N}.jsonl");
        state = new BrokerState(vault.Document, LeaseTerms.Workday(TimeZoneInfo.FindSystemTimeZoneById("Europe/Brussels")),
            new AuditLog(auditPath, time), identity, time);
    }

    [TearDown]
    public void TearDown()
    {
        state.Dispose();
        identity.Dispose();
        vault.Dispose();
        File.Delete(auditPath);
        File.Delete(auditPath + ".marks");
    }

    LeaseOffer OpenLease()
    {
        var (offer, _) = state.BeginLease("laptop");
        var (result, refusal) = state.Seal(offer.LeaseId, vault.SealTo(offer), vault.ApprovalKey(offer.LeaseId));
        Assert.That(refusal, Is.Null);
        Assert.That(result!.Rejected, Is.Empty);
        return offer;
    }

    string Mint(string? ceiling = null)
    {
        var (minted, refusal) = state.Mint(vault.MintApproval(new AccessRequest("claude:test", null, "llm", ceiling, "testing", TimeSpan.FromHours(1)), time.GetUtcNow()));
        Assert.That(refusal, Is.Null);
        return minted!.Token;
    }

    static BrokeredRequest Get(string path) => new("GET", path, 0);

    string[] AuditLines() => File.ReadAllLines(auditPath);

    [Test]
    public void Without_a_lease_every_request_is_refused_as_no_lease()
    {
        var (allowed, refusal) = state.Authorize("Bearer tirph_llm_x", "llm", Get("/v1/models"));
        Assert.That(allowed, Is.Null);
        Assert.That(refusal, Is.EqualTo(new Refusal(503, "no-lease")));
        Assert.That(AuditLines(), Has.Exactly(1).Contains("\"kind\":\"Deny\""));
    }

    [Test]
    public void The_lease_offer_is_signed_by_the_broker_identity()
    {
        var (offer, signature) = state.BeginLease("laptop");
        Assert.That(offer.Verify(identity.PublicKey, signature), Is.True);
        Assert.That(offer.HardCapAt, Is.EqualTo(T0.AddHours(10)));
    }

    [Test]
    public void An_allowed_request_gets_the_least_privileged_secret_once()
    {
        OpenLease();
        var token = Mint();

        var (allowed, refusal) = state.Authorize($"Bearer {token}", "llm", Get("/v1/models?page=2"));
        Assert.That(refusal, Is.Null);
        using (allowed)
        {
            Assert.That(allowed!.Grant.Name, Is.EqualTo("read"));
            Assert.That(allowed.TakeSecret(), Is.EqualTo("Bearer sk-read"));
            Assert.That(allowed.TakeSecret(), Is.EqualTo(new string('\0', "Bearer sk-read".Length)), "zeroed after first use");
            allowed.Complete(200);
        }

        var lines = AuditLines();
        Assert.That(lines, Has.Exactly(1).Contains("\"kind\":\"Allow\""));
        Assert.That(lines.Single(l => l.Contains("\"kind\":\"Allow\"", StringComparison.Ordinal)), Does.Contain("\"path\":\"/v1/models\"").And.Contain("\"status\":200"));
        Assert.That(string.Join("\n", lines), Does.Not.Contain("sk-read").And.Not.Contain(token));
        Assert.That(AuditLog.Verify(auditPath), Is.Null);
    }

    [Test]
    public void Disposing_without_completing_still_writes_exactly_one_allow_record()
    {
        OpenLease();
        var token = Mint();
        state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Allowed!.Dispose();
        Assert.That(AuditLines(), Has.Exactly(1).Contains("\"kind\":\"Allow\"").And.Contains("aborted"));
    }

    [Test]
    public void The_ceiling_refuses_a_write_even_though_a_write_grant_exists()
    {
        OpenLease();
        var token = Mint(ceiling: "read");
        var (_, refusal) = state.Authorize($"Bearer {token}", "llm", new("POST", "/v1/chat", 10));
        Assert.That(refusal, Is.EqualTo(new Refusal(403, "not-covered")));
    }

    [Test]
    public void An_elevated_grant_is_refused_by_name_until_elevated()
    {
        OpenLease();
        var token = Mint();
        var delete = new BrokeredRequest("DELETE", "/v1/models/x", 0);

        Assert.That(state.Authorize($"Bearer {token}", "llm", delete).Refusal, Is.EqualTo(new Refusal(403, "elevation-required", "admin")));

        var (expires, refusal) = state.Elevate(vault.ElevateApproval("llm", "admin", TimeSpan.FromMinutes(15), time.GetUtcNow()));
        Assert.That(refusal, Is.Null);
        Assert.That(expires, Is.EqualTo(T0.AddMinutes(15)));
        using var allowed = state.Authorize($"Bearer {token}", "llm", delete).Allowed;
        Assert.That(allowed!.Grant.Name, Is.EqualTo("admin"));
    }

    [Test]
    public void Only_elevation_grants_can_be_elevated()
    {
        OpenLease();
        Assert.That(state.Elevate(vault.ElevateApproval("llm", "read", TimeSpan.FromMinutes(5), time.GetUtcNow())).Refusal?.Reason, Is.EqualTo("not-elevatable"));
    }

    [Test]
    public void A_placeholder_works_only_for_its_own_service()
    {
        OpenLease();
        var token = Mint();
        Assert.That(state.Authorize($"Bearer {token}", "github", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("wrong-service"));
    }

    [Test]
    public void A_suspicious_path_is_refused()
    {
        OpenLease();
        var token = Mint();
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models/%2e%2e/admin")).Refusal?.Reason, Is.EqualTo("suspicious-path"));
    }

    [Test]
    public void A_dek_sealed_for_another_lease_or_unknown_secret_is_rejected()
    {
        var (first, _) = state.BeginLease("laptop");
        var stale = vault.SealTo(first);
        var (second, _) = state.BeginLease("laptop");

        var (result, _) = state.Seal(second.LeaseId, new Dictionary<string, byte[]>(stale) { ["nope"] = [1, 2, 3] }, vault.ApprovalKey(second.LeaseId));
        Assert.That(result!.Accepted, Is.Empty);
        Assert.That(result.Rejected, Is.EquivalentTo(new[] { "llm-read", "llm-write", "llm-admin", "nope" }));
    }

    [Test]
    public void Sealing_to_a_lease_that_is_not_current_is_a_conflict()
    {
        OpenLease();
        Assert.That(state.Seal("other", new Dictionary<string, byte[]>(), vault.ApprovalKey("other")).Refusal?.Status, Is.EqualTo(409));
    }

    [Test]
    public void An_invalid_access_request_is_refused_with_its_problems()
    {
        OpenLease();
        var (_, refusal) = state.Mint(vault.MintApproval(new AccessRequest("claude:test", null, "llm", null, "", TimeSpan.FromHours(1)), time.GetUtcNow()));
        Assert.That(refusal!.Status, Is.EqualTo(400));
        Assert.That(refusal.Problems, Has.Some.Contains("purpose"));
    }

    [Test]
    public void The_hard_cap_zeroes_the_deks_and_revokes_placeholders()
    {
        OpenLease();
        var token = Mint();
        var deks = state.LeasedDeks();
        Assert.That(deks, Has.Count.EqualTo(3));

        time.Now = T0.AddHours(10);
        state.Tick();

        Assert.That(deks.All(d => d.All(b => b == 0)), Is.True);
        Assert.That(state.LeasedDeks(), Is.Empty);
        Assert.That(AuditLines(), Has.Exactly(1).Contains("\"kind\":\"LeaseEnd\"").And.Contains("HardCap"));
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("no-lease"));
    }

    [Test]
    public void A_lost_heartbeat_ends_the_lease_and_a_heartbeat_in_time_keeps_it()
    {
        var offer = OpenLease();
        time.Now = T0.AddMinutes(14);
        Assert.That(state.Heartbeat(offer.LeaseId), Is.Null);
        time.Now = T0.AddMinutes(30);
        Assert.That(state.Heartbeat(offer.LeaseId)?.Reason, Is.EqualTo("no-lease"));
    }

    [Test]
    public void A_lease_ends_when_the_device_that_opened_it_is_no_longer_trusted()
    {
        OpenLease();
        var token = Mint();

        Assert.That(state.EndLeaseOfUntrustedDevice(device => device != "laptop"), Is.True);

        Assert.That(state.LeasedDeks(), Is.Empty);
        Assert.That(AuditLines(), Has.Exactly(1).Contains("\"kind\":\"LeaseEnd\"").And.Contains("device-revoked"));
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("no-lease"));
    }

    [Test]
    public void A_lease_of_a_still_trusted_device_survives_a_trust_change()
    {
        OpenLease();
        Assert.That(state.EndLeaseOfUntrustedDevice(device => device == "laptop"), Is.False);
        Assert.That(state.LeasedDeks(), Has.Count.EqualTo(3));
    }

    [Test]
    public void Ending_a_lease_kills_its_placeholders_for_good()
    {
        OpenLease();
        var token = Mint();
        state.End();
        OpenLease();
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("unknown-placeholder"));
    }

    [Test]
    public void A_reloaded_vault_keeps_the_lease_its_placeholders_and_the_deks_that_still_open()
    {
        OpenLease();
        var token = Mint();
        var dropped = state.LeasedDeks().ToArray();
        var added = SecretEnvelope.Seal("httpbin", 1, "Bearer hb"u8, [vault.Tpm]);
        var reloaded = vault.Document with
        {
            Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-admin"), added],
            Services = [.. vault.Document.Services, new Service("httpbin", new Uri("https://httpbin.example/"), [])],
        };

        var reload = state.ReplaceVault(reloaded);

        Assert.That(reload.Unleased, Is.EqualTo(new[] { "httpbin" }));
        Assert.That(state.LeasedDeks(), Has.Count.EqualTo(2), "the removed secret's DEK is gone");
        Assert.That(dropped.Count(d => d.All(b => b == 0)), Is.EqualTo(1), "and zeroed");
        using var allowed = state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Allowed;
        Assert.That(allowed!.TakeSecret(), Is.EqualTo("Bearer sk-read"));
    }

    [Test]
    public void Restoring_an_older_vault_mid_lease_is_refused_and_the_newer_one_kept()
    {
        OpenLease();
        var token = Mint();
        var newer = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        state.ReplaceVault(vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read"), newer] });

        var reload = state.ReplaceVault(vault.Document);

        Assert.That(reload.Refused, Is.True);
        Assert.That(reload.RolledBack, Is.EqualTo(new[] { "llm-read" }));
        Assert.That(AuditLines(), Has.Exactly(1).Contains("secret-rolled-back: llm-read"));
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("secret-not-leased"),
            "still the newer vault, waiting for its DEK");
    }

    [Test]
    public void A_new_lease_starts_its_own_high_water_mark()
    {
        OpenLease();
        var newer = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        state.ReplaceVault(vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read"), newer] });
        state.End();

        Assert.That(state.ReplaceVault(vault.Document).Refused, Is.False, "without a lease there is nothing to compare with");
    }

    [Test]
    public void Persisted_marks_refuse_an_older_vault_without_a_lease_and_after_a_restart()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var marks = new HighWaterMarks(auditPath + ".marks", signingKey.PublicKey);
        var newer = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        var newerVault = vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read"), newer] };

        using (var first = StartWithMarks(vault.Document, marks))
        {
            Assert.That(first.ReplaceVault(newerVault).Refused, Is.False);
            var offer = first.BeginLease("laptop").Offer;
            var approval = vault.ApprovalKey(offer.LeaseId);
            var boxes = new Dictionary<string, byte[]> { [newer.Slug] = vault.SealDek(offer, newer.Slug, SecretEnvelope.UnwrapDek(newer, vault.Tpm)!) };
            Assert.That(first.Seal(offer.LeaseId, boxes, approval, LeaseSeal.Sign(signingKey, offer.LeaseId, approval, boxes)).Result!.Accepted,
                Is.EqualTo(new[] { newer.Slug }));
            first.End();
            Assert.That(first.ReplaceVault(vault.Document).RolledBack, Is.EqualTo(new[] { newer.Slug }));
        }

        using var restarted = StartWithMarks(vault.Document, marks);
        Assert.That(AuditLines(), Has.Some.Contains("secret-rolled-back: llm-read; left out"));
        var next = restarted.BeginLease("laptop").Offer;
        var keys = vault.SealTo(next);
        var nextApproval = vault.ApprovalKey(next.LeaseId);
        var sealedResult = restarted.Seal(next.LeaseId, keys, nextApproval, LeaseSeal.Sign(signingKey, next.LeaseId, nextApproval, keys)).Result!;
        Assert.That(sealedResult.Rejected, Is.EqualTo(new[] { newer.Slug }));
        Assert.That(restarted.ReplaceVault(newerVault).Refused, Is.False, "the authenticated revision can be restored");
    }

    [Test]
    public void Only_a_new_revision_store_starts_empty()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var path = auditPath + ".marks";
        var marks = new HighWaterMarks(path, signingKey.PublicKey);
        Assert.That(marks.Load(), Is.Empty);
        File.WriteAllText(path, "null");
        Assert.That(() => marks.Load(), Throws.TypeOf<InvalidDataException>());
    }

    BrokerState StartWithMarks(VaultDocument document, HighWaterMarks marks) => new(document,
        LeaseTerms.Workday(TimeZoneInfo.FindSystemTimeZoneById("Europe/Brussels")), new AuditLog(auditPath, time),
        Key.Create(SignatureAlgorithm.Ed25519), time, marks);

    [Test]
    public void Startup_and_reload_leave_each_revision_pending_until_its_signed_data_key_opens_it()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var marks = new HighWaterMarks(auditPath + ".marks", signingKey.PublicKey);
        var pending = SecretEnvelope.Seal("llm-read", 2, "updated"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        var candidate = vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != pending.Slug), pending] };
        using (var first = StartWithMarks(candidate, marks))
        {
            var lease = first.BeginLease("laptop").Offer;
            var boxes = vault.SealTo(lease);
            var approval = vault.ApprovalKey(lease.LeaseId);
            var signature = LeaseSeal.Sign(signingKey, lease.LeaseId, approval, boxes);
            Assert.That(first.Seal(lease.LeaseId, boxes, approval).Refusal?.Status, Is.EqualTo(401));
            Assert.That(first.LeasedDeks(), Is.Empty);
            Assert.That(marks.Load(), Is.Empty);
            Assert.That(first.Seal(lease.LeaseId, boxes, approval, signature).Result!.Rejected, Is.EqualTo(new[] { pending.Slug }));
            Assert.That(marks.Load().Keys, Is.EquivalentTo(new[] { "llm-write", "llm-admin" }));
            Assert.That(first.ReplaceVault(vault.Document).Refused, Is.False);
            Assert.That(first.Seal(lease.LeaseId, boxes, approval, signature).Result!.Rejected, Is.Empty);
            first.End();
            Assert.That(first.ReplaceVault(candidate).Refused, Is.False);
            Assert.That(marks.Load()[pending.Slug], Is.EqualTo(1), "a reload while locked is still pending");
        }
        using var restarted = StartWithMarks(candidate, marks);
        Assert.That(restarted.ReplaceVault(vault.Document).Refused, Is.False);
        Assert.That(marks.Load()[pending.Slug], Is.EqualTo(1));
    }

    [Test]
    public void A_revision_authenticated_by_a_retained_data_key_advances_the_durable_mark()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var marks = new HighWaterMarks(auditPath + ".marks", signingKey.PublicKey);
        using var broker = StartWithMarks(vault.Document, marks);
        var offer = broker.BeginLease("laptop").Offer;
        var boxes = vault.SealTo(offer);
        var approval = vault.ApprovalKey(offer.LeaseId);
        Assert.That(broker.Seal(offer.LeaseId, boxes, approval, LeaseSeal.Sign(signingKey, offer.LeaseId, approval, boxes)).Result!.Rejected, Is.Empty);
        var read = vault.Document.FindSecret("llm-read")!;
        var newer = SecretEnvelope.Rebind(read, SecretEnvelope.UnwrapDek(read, vault.Tpm)!, PolicyBinding.Hash(vault.Document, read.Slug), [vault.Tpm])!;
        var updated = vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != read.Slug), newer] };
        Assert.That(broker.ReplaceVault(updated).Unleased, Is.Empty);
        Assert.That(marks.Load()[read.Slug], Is.EqualTo(newer.Version));
    }

    [Test]
    public void A_revision_signature_binds_the_lease_approval_key_and_complete_key_batch()
    {
        using var key = Key.Create(SignatureAlgorithm.Ed25519);
        using var other = Key.Create(SignatureAlgorithm.Ed25519);
        var boxes = new Dictionary<string, byte[]> { ["b"] = [2], ["a"] = [1] };
        var signature = LeaseSeal.Sign(key, "lease", [3], boxes);
        Assert.That(LeaseSeal.Verify(key.PublicKey, "lease", [3], new Dictionary<string, byte[]> { ["a"] = [1], ["b"] = [2] }, signature), Is.True);
        Assert.That(LeaseSeal.Verify(other.PublicKey, "lease", [3], boxes, signature), Is.False);
        Assert.That(LeaseSeal.Verify(key.PublicKey, "next", [3], boxes, signature), Is.False);
        Assert.That(LeaseSeal.Verify(key.PublicKey, "lease", [4], boxes, signature), Is.False);
        boxes["a"] = [5];
        Assert.That(LeaseSeal.Verify(key.PublicKey, "lease", [3], boxes, signature), Is.False);
    }

    [Test]
    public void A_secret_left_out_below_its_mark_does_not_block_reloading_the_rest()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var marks = new HighWaterMarks(auditPath + ".marks", signingKey.PublicKey);
        marks.Save(new Dictionary<string, int> { ["llm-read"] = 2 });
        using var restarted = StartWithMarks(vault.Document, marks);
        var edited = vault.Document with { Services = [.. vault.Document.Services, new Service("httpbin", new Uri("https://httpbin.example/"), [])] };
        Assert.That(restarted.ReplaceVault(edited).Refused, Is.False, "the unrelated change loads");
        var offer = restarted.BeginLease("laptop").Offer;
        var boxes = vault.SealTo(offer);
        var approval = vault.ApprovalKey(offer.LeaseId);
        var result = restarted.Seal(offer.LeaseId, boxes, approval, LeaseSeal.Sign(signingKey, offer.LeaseId, approval, boxes)).Result!;
        Assert.That(result.Rejected, Is.EqualTo(new[] { "llm-read" }), "the older secret stays out");
        Assert.That(result.Reasons!["llm-read"], Is.EqualTo(new SealRejection("rolled-back", 2)));
    }

    [Test]
    public void A_secret_left_out_at_a_reload_is_audited_once()
    {
        using var signingKey = Key.Create(SignatureAlgorithm.Ed25519);
        var marks = new HighWaterMarks(auditPath + ".marks", signingKey.PublicKey);
        marks.Save(new Dictionary<string, int> { ["llm-read"] = 2 });
        var without = vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read")] };
        using var broker = StartWithMarks(without, marks);

        Assert.That(broker.ReplaceVault(vault.Document).Refused, Is.False);
        Assert.That(broker.ReplaceVault(vault.Document).Refused, Is.False);

        Assert.That(AuditLines(), Has.Exactly(1).Contains("secret-rolled-back: llm-read; left out"));
    }

    [Test]
    public void A_seal_says_why_each_secret_was_rejected_and_audits_it()
    {
        var offer = state.BeginLease("laptop").Offer;
        var newer = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        var boxes = new Dictionary<string, byte[]>
        {
            ["llm-read"] = vault.SealDek(offer, "llm-read", SecretEnvelope.UnwrapDek(newer, vault.Tpm)!),
            ["httpbin"] = vault.SealDek(offer, "httpbin", new byte[32]),
            ["llm-write"] = [1, 2, 3],
        };

        var result = state.Seal(offer.LeaseId, boxes, vault.ApprovalKey(offer.LeaseId)).Result!;

        Assert.That(result.Rejected, Is.EquivalentTo(new[] { "llm-read", "httpbin", "llm-write" }));
        Assert.That(result.Reasons, Is.EquivalentTo(new Dictionary<string, SealRejection>
        {
            ["llm-read"] = new("does-not-open", 1),
            ["httpbin"] = new("not-in-vault"),
            ["llm-write"] = new("dek-unreadable"),
        }));
        Assert.That(AuditLines(), Has.Exactly(1).Contains("seal-rejected: llm-read; does-not-open, broker has version 1"));
        Assert.That(AuditLines(), Has.Exactly(1).Contains("seal-rejected: httpbin; not-in-vault"));
    }

    [Test]
    public void An_unreadable_vault_is_audited()
    {
        var offer = OpenLease();
        state.VaultUnreadable("x is an invalid start of a value");
        Assert.That(AuditLines(), Has.Exactly(1).Contains("vault-unreadable: x is an invalid start of a value; vault reload refused")
            .And.Contains(offer.LeaseId));
    }

    [Test]
    public void A_re_sealed_secret_loses_its_old_dek_until_the_new_one_is_sealed()
    {
        var offer = OpenLease();
        var token = Mint();
        var resealed = SecretEnvelope.Seal("llm-read", 2, "Bearer sk-read-2"u8, [vault.Tpm], PolicyBinding.Hash(vault.Document, "llm-read"));
        var reloaded = vault.Document with { Secrets = [.. vault.Document.Secrets.Where(s => s.Slug != "llm-read"), resealed] };

        Assert.That(state.ReplaceVault(reloaded).Unleased, Is.EqualTo(new[] { "llm-read" }));
        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("secret-not-leased"));

        var dek = SecretEnvelope.UnwrapDek(resealed, vault.Tpm)!;
        var (result, _) = state.Seal(offer.LeaseId, new Dictionary<string, byte[]>
            { ["llm-read"] = vault.SealDek(offer, "llm-read", dek) }, vault.ApprovalKey(offer.LeaseId));
        Assert.That(result!.Accepted, Is.EqualTo(new[] { "llm-read" }));
        using var allowed = state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Allowed;
        Assert.That(allowed!.TakeSecret(), Is.EqualTo("Bearer sk-read-2"));
    }

    [Test]
    public void A_removed_service_revokes_its_placeholders()
    {
        OpenLease();
        var token = Mint();

        // Removed as the app removes it: each secret rebound to what is left (no service).
        var removed = vault.Document with { Services = [] };
        state.ReplaceVault(removed with { Secrets = [.. removed.Secrets.Select(s =>
            SecretEnvelope.Rebind(s, SecretEnvelope.UnwrapDek(s, vault.Tpm)!, PolicyBinding.Hash(removed, s.Slug), [vault.Tpm])!)] });

        Assert.That(state.Authorize($"Bearer {token}", "llm", Get("/v1/models")).Refusal?.Reason, Is.EqualTo("unknown-placeholder"));
        Assert.That(AuditLines(), Has.Exactly(1).Contains("\"kind\":\"PlaceholderRevoked\"").And.Contains("policy-changed"));
    }

    [Test]
    public void Without_a_lease_a_reload_has_nothing_to_seal() =>
        Assert.That(state.ReplaceVault(vault.Document).Unleased, Is.Empty);
}
