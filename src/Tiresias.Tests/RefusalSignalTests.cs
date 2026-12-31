using System.Runtime.Versioning;
using Tiresias.App;
using Tiresias.UserSecrets;

namespace Tiresias.Tests;

[Platform("Win")]
[SupportedOSPlatform("windows")]
public class RefusalSignalTests
{
    readonly NamedWaitHandleOptions options = new() { CurrentUserOnly = true, CurrentSessionOnly = true };

    [Test]
    public void OnlyAnEnabledUncancelledRefusalReachesTheDisplay()
    {
        var name = $"test.{Guid.NewGuid():N}";
        using var display = new Semaphore(0, 3, name, options);
        var sender = new RefusalSignal(name);
        sender.Pulse(default);
        sender.Enabled = true;
        sender.Policy(new(default), default);
        sender.Policy(new(default, ReleasePolicy.Unavailable), default);
        sender.Pulse(new CancellationToken(canceled: true));
        Assert.That(display.WaitOne(0), Is.False);

        sender.Policy(new(default, "blocked"), default);
        sender.Pulse(default);
        sender.Enabled = false;
        sender.Pulse(default);
        Assert.That(display.WaitOne(0), Is.True);
        Assert.That(display.WaitOne(0), Is.True);
        Assert.That(display.WaitOne(0), Is.False);
    }

    [Test]
    public void NoBacklogOrFailureWhenTheDisplayIsAbsentFullOrTheWrongKind()
    {
        var name = $"test.{Guid.NewGuid():N}";
        var sender = new RefusalSignal(name) { Enabled = true };
        sender.Pulse(default);
        using (var display = new Semaphore(0, 3, name, options))
        {
            Assert.That(display.WaitOne(0), Is.False);
            for (var i = 0; i < 10; i++)
                sender.Pulse(default);
            for (var i = 0; i < 3; i++)
                Assert.That(display.WaitOne(0), Is.True);
            Assert.That(display.WaitOne(0), Is.False);
        }
        using var collision = new Mutex(false, name, options);
        Assert.DoesNotThrow(() => sender.Pulse(default));
    }
}
