using NUnit.Framework;
using Tiresias.Agent;
using Tiresias.Broker;

namespace Tiresias.App.Tests;

public class SealRejectionTests
{
    [Test]
    public void A_broker_behind_the_vault_file_is_named_as_the_cause() =>
        Assert.That(LeaseControl.Rejection("example", new("does-not-open", 3), 4),
            Does.Contain("still has version 3 and this vault 4").And.Contain("hasn't loaded the latest vault.json"));

    [Test]
    public void The_same_version_that_does_not_open_points_at_the_policy() =>
        Assert.That(LeaseControl.Rejection("example", new("does-not-open", 4), 4), Does.Contain("without your approval"));

    [TestCase("not-in-vault", null, "doesn't have it")]
    [TestCase("rolled-back", 5, "older than version 5")]
    [TestCase("dek-unreadable", null, "couldn't open the key")]
    public void Each_reason_reads_as_a_sentence(string reason, int? version, string expected) =>
        Assert.That(LeaseControl.Rejection("example", new(reason, version), 4), Does.StartWith("example: rejected").And.Contain(expected));

    [Test]
    public void A_broker_that_gives_no_reason_still_names_the_secret() =>
        Assert.That(LeaseControl.Rejection("example", null, 4), Is.EqualTo("example: rejected by the broker."));
}
