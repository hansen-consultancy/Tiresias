using System.IO.Compression;
using System.Net.Http;
using System.Reflection;
using System.Windows;
using System.Windows.Threading;
using Tiresias.Agent;
using Tiresias.App.Logic;
using Tiresias.App.Views;
using Velopack;
using Velopack.Sources;

namespace Tiresias.App;

/// <summary>
/// Updates from this repository's GitHub Releases (the <c>app-v*</c> tags), through Velopack. The
/// app checks at start and daily, downloads in the background, then offers "restart to apply" in
/// the tray. Restarting shows the release notes first, waits while a consent dialog, the editor or
/// the wizard is open, and quits the normal way (ending the lease) before Velopack swaps the
/// files. If applying fails, Velopack keeps the version that was running; it says nothing, so
/// the app checks for what would block it before quitting and says so at the next start (#149).
/// About and the tray can also ask now (<see cref="CheckNowAsync"/>), whatever the daily limit says.
/// </summary>
sealed class AppUpdates(App app, TrayController tray) : IDisposable
{
    readonly DispatcherTimer timer = new() { Interval = UpdatePlan.Tick };
    UpdateManager? manager;
    /// <summary>Downloaded, or already staged by Velopack at start: what "restart to apply" applies.</summary>
    VelopackAsset? ready;
    bool checking;

    public static string CurrentVersion =>
        typeof(AppUpdates).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    public void Start()
    {
        // A stable build reads the Latest release's feed and packages straight off github.com, which
        // GitHub's API rate limit (60 requests an hour per address, shared with everything else on the
        // network) doesn't count. Latest is always the newest app release: release.yml never marks a
        // package release Latest. Preview builds need the API to see pre-releases.
        IUpdateSource source = UpdatePlan.FollowsPrereleases(CurrentVersion)
            ? new GithubSource(AppBuild.Repository, accessToken: null, prerelease: true)
            : new SimpleWebSource($"{AppBuild.Repository}/releases/latest/download/");
        manager = new UpdateManager(source);
        if (!manager.IsInstalled)
        {
            // Run from a build folder (dotnet run, dotnet publish): there is nothing to update in place.
            AppLog.Info("not installed with the installer; updates are off");
            return;
        }
        ReportFailedApply();
        if (manager.UpdatePendingRestart is { } pending)
        {
            if (VerifyStagedPackage(pending))
            {
                ready = pending;
                tray.OfferUpdate(pending.Version.ToString(), () => Offer(pending));
            }
            else
                AppLog.Info($"ignored unverified staged update {pending.Version}");
        }
        timer.Tick += async (_, _) => await CheckAsync();
        timer.Start();
        _ = CheckAsync();
    }

    async Task CheckAsync()
    {
        if (manager is null || checking || ready is not null || !UpdatePlan.IsDue(AppSettings.Load().LastUpdateCheck, DateTimeOffset.UtcNow))
            return;
        await CheckCoreAsync();
    }

    /// <summary>
    /// "Check for updates": asks GitHub now, then offers the update or says there is none. An update
    /// already downloaded is offered without asking again.
    /// </summary>
    public async Task CheckNowAsync()
    {
        if (manager is not { IsInstalled: true })
        {
            // A demo, or a build folder: nothing updates in place.
            AskWindow.Tell(null, null, Text.Get("Update_Off"));
            return;
        }
        if (ready is { } staged)
        {
            Offer(staged);
            return;
        }
        if (checking)
        {
            AskWindow.Tell(null, null, Text.Get("Update_Checking"));
            return;
        }
        switch (await CheckCoreAsync())
        {
            case true:
                Offer(ready!);
                break;
            case false:
                AskWindow.Tell(null, null, Text.Format("Update_Latest", CurrentVersion));
                break;
            default:
                AskWindow.Tell(null, null, Text.Get("Update_CheckFailed"));
                break;
        }
    }

    /// <summary>Checks and downloads; <c>true</c> when an update is ready, <c>false</c> when there is none, <c>null</c> when the check failed.</summary>
    async Task<bool?> CheckCoreAsync()
    {
        checking = true;
        try
        {
            var info = await manager!.CheckForUpdatesAsync();
            if (info is not null)
            {
                await manager.DownloadUpdatesAsync(info);
                var release = info.TargetFullRelease;
                if (!VerifyStagedPackage(release))
                {
                    AppLog.Info($"refused update {release.Version}: Authenticode signature verification failed");
                    return null;
                }
                ready = release;
                AppLog.Info($"update {release.Version} downloaded and verified");
                tray.OfferUpdate(release.Version.ToString(), () => Offer(release));
            }
            (AppSettings.Load() with { LastUpdateCheck = DateTimeOffset.UtcNow }).Save();
            return info is not null;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException or InvalidOperationException
            or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            // No network, GitHub unavailable, a rate limit: the next tick tries again.
            AppLog.Error(e, "update check");
            return null;
        }
        finally
        {
            checking = false;
        }
    }

    /// <summary>The tray item: release notes, then restart, unless something must not be interrupted.</summary>
    void Offer(VelopackAsset release)
    {
        if (app.Busy)
        {
            AskWindow.Tell(null, null, Text.Get("Update_Busy"));
            return;
        }
        var window = new UpdateWindow(release.Version.ToString(), release.NotesMarkdown);
        if (window.ShowDialog() != true)
            return;
        // Something may have opened while the notes were read.
        if (app.Busy)
        {
            AskWindow.Tell(null, null, Text.Get("Update_Busy"));
            return;
        }
        var version = release.Version.ToString();
        var users = InstallFolderUsers.Find(InstallRoot);
        if (users.Count > 0)
        {
            AppLog.Info($"update {version} waits: the install folder is in use by {string.Join(", ", users)}");
            AskWindow.Tell(null, null, Text.Format("Update_FolderInUse", string.Join('\n', users)));
            return;
        }
        if (!VerifyStagedPackage(release))
        {
            AppLog.Info($"refused to apply update {version}: Authenticode signature verification failed");
            AskWindow.Tell(null, null, Text.Get("Update_CheckFailed"));
            return;
        }
        AppLog.Info($"applying update {version}");
        (AppSettings.Load() with { ApplyingUpdate = version }).Save();
        manager!.WaitExitThenApplyUpdates(release, silent: true, restart: true);
        app.Quit();
    }

    static readonly string[] RequiredSignedBinaries =
    [
        "Tiresias.exe",
        "tir.exe",
        "tiresias-recovery.exe",
        "tiresias-admin-helper.exe",
        "tir-shim.exe",
        "nuget-plugin-tiresias.exe",
        "tiresias-admin.exe",
    ];

    /// <summary>
    /// Verifies that each of Tiresias's executables inside the staged Velopack <c>.nupkg</c> is present
    /// and carries a machine-trusted Authenticode signature from the same publisher as the running signed app.
    /// </summary>
    static bool VerifyStagedPackage(VelopackAsset release)
    {
        if (RecoveryHelperImage.CurrentProcessSigner is not { } current)
            return RecoveryHelperImage.UnsignedBuild;
        var packagePath = Path.Combine(InstallRoot, "packages", release.FileName);
        if (!File.Exists(packagePath))
            return false;
        var staging = Directory.CreateTempSubdirectory("tiresias-update-verify-").FullName;
        try
        {
            using var archive = ZipFile.OpenRead(packagePath);
            var verified = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in archive.Entries)
            {
                // Only Tiresias's own executables: the package also ships the runtime's and Velopack's,
                // signed by their own publishers, and none of those is run as Tiresias.
                if (!RequiredSignedBinaries.Contains(entry.Name, StringComparer.OrdinalIgnoreCase))
                    continue;
                var tempFile = Path.Combine(staging, $"{Guid.NewGuid():N}-{entry.Name}");
                entry.ExtractToFile(tempFile, overwrite: true);
                if (RecoveryHelperImage.TryVerifiedIdentity(tempFile) is not { } identity
                    || !string.Equals(identity.Subject, current.Subject, StringComparison.Ordinal))
                    return false;
                verified.Add(entry.Name);
            }
            return RequiredSignedBinaries.All(verified.Contains);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            AppLog.Error(e, "update signature verification");
            return false;
        }
        finally
        {
            try { Directory.Delete(staging, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>Velopack's root: the folder above the running version's.</summary>
    static string InstallRoot => Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory))!;

    void ReportFailedApply()
    {
        var settings = AppSettings.Load();
        if (settings.ApplyingUpdate is not { } applying)
            return;
        (settings with { ApplyingUpdate = null }).Save();
        if (!UpdatePlan.ApplyFailed(applying, CurrentVersion))
            return;
        var users = InstallFolderUsers.Find(InstallRoot);
        AppLog.Info($"update {applying} wasn't applied; still {CurrentVersion}" + (users.Count > 0 ? $"; folder in use by {string.Join(", ", users)}" : ""));
        AskWindow.Tell(null, null, users.Count > 0
            ? Text.Format("Update_NotApplied_Users", applying, string.Join('\n', users))
            : Text.Format("Update_NotApplied", applying));
    }

    public void Dispose() => timer.Stop();
}
