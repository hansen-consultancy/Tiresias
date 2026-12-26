using System.Net;
using Microsoft.Win32;

namespace Tiresias.Agent;

/// <summary>
/// Keeps the open lease alive with a heartbeat every five minutes, and ends it the moment the
/// workstation locks, logs off or suspends. <c>tir agent</c> runs it in a terminal; the tray app runs
/// it in the background. If it dies, the broker still ends the lease once the heartbeat has been
/// missing for its timeout.
/// </summary>
public sealed class LeaseKeeper : IDisposable
{
    static readonly TimeSpan HeartbeatPeriod = TimeSpan.FromMinutes(5);
    static readonly TimeSpan RenewalLeadTime = TimeSpan.FromMinutes(30);

    readonly SemaphoreSlim gate = new(1, 1);

    /// <summary>One line per event worth telling the user about. Never carries a secret.</summary>
    public event Action<string>? Log;

    /// <summary>
    /// Whether background mode keeps Tiresias unlocked and its lease open across <c>Win+L</c>
    /// (<see cref="SessionSwitchReason.SessionLock"/>) and sleep. Sign-off always ends the lease.
    /// </summary>
    public Func<bool>? KeepOnSessionLock { get; set; }

    /// <summary>
    /// Renews a background lease before its hard cap (or after waking from sleep) using the agent's
    /// already-held Windows Hello wrapper, so unattended runs never hit a lease cliff.
    /// </summary>
    public Func<Task<bool>>? RenewLease { get; set; }

    /// <summary>
    /// The workstation locked, slept or logged off, or the broker says the lease is gone. Raised
    /// before the broker is told, on the thread that noticed; handlers lock whatever they hold.
    /// </summary>
    public event Action<string>? Locked;

    /// <summary>Runs until <paramref name="stop"/> is cancelled.</summary>
    public async Task RunAsync(CancellationToken stop)
    {
        SessionSwitchEventHandler onSwitch = (_, e) =>
        {
            if (e.Reason == SessionSwitchReason.SessionLogoff)
                EndBeforeReturning(e.Reason.ToString());
            else if (e.Reason == SessionSwitchReason.SessionLock)
            {
                if (KeepOnSessionLock?.Invoke() == true)
                    Say("Workstation locked: background mode kept Tiresias unlocked and the lease open.");
                else
                    EndBeforeReturning(e.Reason.ToString());
            }
        };
        PowerModeChangedEventHandler onPower = (_, e) =>
        {
            if (e.Mode == PowerModes.Suspend)
            {
                if (KeepOnSessionLock?.Invoke() != true)
                    EndBeforeReturning("Suspend");
            }
            else if (e.Mode == PowerModes.Resume && KeepOnSessionLock?.Invoke() == true)
            {
                _ = Task.Run(HeartbeatAsync, CancellationToken.None);
            }
        };
        SystemEvents.SessionSwitch += onSwitch;
        SystemEvents.PowerModeChanged += onPower;

        try
        {
            using var timer = new PeriodicTimer(HeartbeatPeriod);
            do
                await HeartbeatAsync();
            while (await timer.WaitForNextTickAsync(stop));
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            SystemEvents.SessionSwitch -= onSwitch;
            SystemEvents.PowerModeChanged -= onPower;
        }
    }

    async Task HeartbeatAsync()
    {
        await gate.WaitAsync();
        try
        {
            if (KeyringStore.Lease is not { } lease || KeyringStore.Broker is not { } broker)
                return;
            if (KeepOnSessionLock?.Invoke() == true && RenewLease is { } renewSoon
                && lease.HardCapAt - DateTimeOffset.UtcNow <= RenewalLeadTime)
            {
                if (await renewSoon())
                    return;
            }
            using var client = BrokerClient.For(broker);
            var response = await client.PostAsync("/lease/heartbeat", new { lease.LeaseId });
            if (response.Ok)
                return;
            if (response.Status is HttpStatusCode.ServiceUnavailable or HttpStatusCode.Conflict)
            {
                if (KeepOnSessionLock?.Invoke() == true && RenewLease is { } renewEnded && await renewEnded())
                    return;
                KeyringStore.Lease = null;
                Say($"Lease {lease.LeaseId} has ended ({response.Describe()}). Unlock again for a new one.");
                Locked?.Invoke("lease ended");
            }
            else
                Say($"Heartbeat refused: {response.Describe()}");
        }
        catch (HttpRequestException ex)
        {
            Say($"Heartbeat failed: {ex.Message}");
        }
        finally
        {
            gate.Release();
        }
    }

    static readonly TimeSpan RevokeWait = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Holds the event up until the broker has heard, so a suspend doesn't outrun the revoke, for at
    /// most <see cref="RevokeWait"/>: past that the heartbeat timeout ends the lease anyway.
    /// </summary>
    /// <remarks>
    /// SystemEvents raises the event on the thread that subscribed when it has a synchronization
    /// context: the UI thread in the app. Blocking there on work whose continuations want that same
    /// thread deadlocked the app on Win+L, so the work runs on the thread pool.
    /// </remarks>
    void EndBeforeReturning(string reason)
    {
        try
        {
            Task.Run(() => EndAsync(reason)).Wait(RevokeWait);
        }
        catch (AggregateException e)
        {
            Say($"{reason}: ending the lease failed ({e.InnerException?.Message}); it ends when its heartbeat times out.");
        }
    }

    async Task EndAsync(string reason)
    {
        await gate.WaitAsync();
        try
        {
            Locked?.Invoke(reason);
            if (KeyringStore.Lease is not { } lease || KeyringStore.Broker is not { } broker)
                return;
            using var client = BrokerClient.For(broker);
            var response = await client.PostAsync("/lease/end");
            KeyringStore.Lease = null;
            Say(response.Ok ? $"{reason}: lease {lease.LeaseId} ended." : $"{reason}: broker refused the revoke ({response.Describe()}).");
        }
        catch (HttpRequestException ex)
        {
            Say($"{reason}: could not reach the broker ({ex.Message}); the lease ends when its heartbeat times out.");
        }
        finally
        {
            gate.Release();
        }
    }

    void Say(string message) => Log?.Invoke(message);

    public void Dispose() => gate.Dispose();
}
