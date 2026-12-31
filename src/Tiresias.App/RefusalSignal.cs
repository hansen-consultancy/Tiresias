using System.Runtime.Versioning;
using Tiresias.UserSecrets;

namespace Tiresias.App;

/// <summary>
/// A best-effort tap for a local display, off until the user opts in for this
/// run. No payload, wait, queue or retry in the consent path. Anyone in this
/// user's Windows session can consume or imitate a tap.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class RefusalSignal(string name)
{
    public volatile bool Enabled;

    public void Policy(ReleasePolicy policy, CancellationToken ct)
    {
        if (policy.Refusal is not null and not ReleasePolicy.Unavailable)
            Pulse(ct);
    }

    public void Pulse(CancellationToken ct)
    {
        if (!Enabled || ct.IsCancellationRequested)
            return;
        try
        {
            var options = new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = true };
            if (Semaphore.TryOpenExisting(name, options, out var signal))
            {
                using (signal)
                    signal.Release();
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or WaitHandleCannotBeOpenedException or SemaphoreFullException)
        {
            // A missing, busy or inaccessible display cannot change a decision.
        }
    }
}
