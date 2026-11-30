using System.ComponentModel;
using System.Diagnostics;
using Tiresias.AdminTier;
using Tiresias.Agent;
using Tiresias.App.Logic;
using Tiresias.App.Views;

namespace Tiresias.App;

/// <summary>
/// Starts the verified NativeAOT admin-tier helper (<c>tiresias-admin-helper.exe --admin-tier ...</c>)
/// elevated through the UAC prompt, holding locked directory and image handles across the launch so
/// nothing in the per-user folder can be swapped in between.
/// </summary>
static class AdminTierElevation
{
    public const string Argument = "--admin-tier";

    /// <returns>The step's result, or <c>null</c> when the UAC prompt was declined.</returns>
    public static async Task<AdminSetupResult?> RunAsync(string verb, string? argument = null)
    {
        if (Tiresias.Agent.DemoMode.On)
        {
            AppLog.Info($"admin tier: {verb} left alone in demo mode");
            // No UAC prompt, but its reason card shows as it would.
            using (PromptCardWindow.Show(PromptWhy.ForAdminStep(verb, argument), PromptKind.Uac))
                await Task.Delay(Tiresias.Agent.DemoMode.PromptPause);
            return null;
        }
        AppLog.Info($"admin tier: {verb} asked for (UAC)");
        var result = await Task.Run(() => Run(verb, TimeSpan.FromMinutes(5), argument));
        AppLog.Info($"admin tier: {verb} {(result is null ? "declined at the UAC prompt" : result.ToString())}");
        return result;
    }

    /// <summary>Waits at most <paramref name="wait"/>; a step still running then counts as failed.</summary>
    public static AdminSetupResult? Run(string verb, TimeSpan wait, string? argument = null)
    {
        try
        {
            using var executable = RecoveryHelperImage.OpenAdminHelper();
            var start = new ProcessStartInfo(executable.Path, [Argument, verb])
            {
                UseShellExecute = true,
                Verb = "runas",
            };
            if (argument is not null)
                start.ArgumentList.Add(argument);
            // UAC shows only the program's name; the card says which step it is for, until UAC is answered.
            Process? started;
            using (PromptCardWindow.Show(PromptWhy.ForAdminStep(verb, argument), PromptKind.Uac))
                started = Process.Start(start);
            using var process = started;
            if (process is null)
                return AdminSetupResult.Failed;
            if (!process.WaitForExit(wait))
                return AdminSetupResult.Failed;
            return Enum.IsDefined((AdminSetupResult)process.ExitCode) ? (AdminSetupResult)process.ExitCode : AdminSetupResult.Failed;
        }
        catch (InvalidOperationException)
        {
            return AdminSetupResult.FilesMissing;
        }
        catch (Win32Exception e)
        {
            return e.NativeErrorCode == ErrorCancelled ? null : AdminSetupResult.Failed;
        }
    }

    const int ErrorCancelled = 1223;
}
