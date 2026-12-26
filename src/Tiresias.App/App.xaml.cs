using System.Net.Http;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using Tiresias.Access;
using Tiresias.Agent;
using Tiresias.App.Logic;
using Tiresias.App.Views;
using Tiresias.AutoMode;
using Tiresias.Decoys;
using Tiresias.EnvironmentVariables;
using Tiresias.Protocol;
using Tiresias.UserSecrets;

namespace Tiresias.App;

/// <summary>
/// The tray app: one per user session. It is the agent (<see cref="AgentHost"/>: unlocked keys,
/// user-secrets pipe, lease keeper, solo broker), shows every consent question, and answers
/// <c>tir</c> on the control pipe. A second start of the same copy brings the first forward and
/// exits; a different copy (a development build, the installed app) offers to take over.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "WPF never disposes the Application; Quit disposes these in order (the lease ends before the pipes close).")]
public partial class App : Application
{
    readonly CancellationTokenSource stop = new();
    Mutex? instance;
    ConsentPresenter? consent;
    ProgramGuard? guard;
    readonly ShellConsent shells = new();
    readonly ShellPlaceholders shellPlaceholders = new(TimeProvider.System);
    AgentHost? host;
    TrayController? tray;
    AppUpdates? updates;
    AppAlerts? alerts;
    AppAutoMode? autoMode;
    readonly AzureCliSignOut azureCli = new();
    /// <summary>Whether the Windows session is locked or disconnected, as the last session switch said; assumed not at start.</summary>
    volatile bool sessionLocked;
    readonly Dictionary<Type, Window> windows = [];
    /// <summary>tir, a terminal, NuGet and the tray asking at once share one Windows Hello prompt.</summary>
    readonly SingleFlight<UnlockResult?> unlocking = new();

    internal AgentHost Host => host!;

    /// <summary>Out-of-band alerts (docs/alerts.md): opened at unlock, kept while locked.</summary>
    internal AppAlerts Alerts => alerts!;

    /// <summary>Autonomous mode: background-on-lock continuous leases, session-tree memory, and the LLM Guardian.</summary>
    internal AppAutoMode AutoMode => autoMode!;

    internal ConsentPresenter Consent => consent!;

    CancellationTokenSource lifetime = new();

    /// <summary>Cancelled when Tiresias or Windows locks, the PC sleeps, or the app quits: work tied to an unlocked user (an SSMS password on the clipboard) ends at once.</summary>
    internal CancellationToken Lifetime => lifetime.Token;

    void EndLifetime()
    {
        // Not disposed: a caller may be reading its token right now.
        Interlocked.Exchange(ref lifetime, new CancellationTokenSource()).Cancel();
        // Here and now, not on the hold's continuation: a suspend or quit may not wait for it.
        Ssms.ClearClipboardNow();
    }

    /// <summary>Velopack updates; <c>null</c> until startup creates them.</summary>
    internal AppUpdates? Updates => updates;

    /// <summary>About's Azure CLI sign-out: as Tiresias locks, or after idle time.</summary>
    internal AzureCliSignOut AzureCli => azureCli;

    /// <summary>The "This wasn't me" lockdown and blocklist.</summary>
    internal ProgramGuard Guard => guard!;

    /// <summary>A window that must not be interrupted (consent, secrets editor, services, first run, recovery) is open.</summary>
    internal bool Busy => consent?.Busy == true || (windows.TryGetValue(typeof(StatusWindow), out var status) && ((StatusWindow)status).Editing)
        || windows.ContainsKey(typeof(FirstRunWindow)) || windows.ContainsKey(typeof(RecoveryWindow)) || windows.ContainsKey(typeof(AutoModeWindow));

    internal static new App Current => (App)Application.Current;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnUnhandled;
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            AppLog.Error(args.Exception, "unobserved task");
            args.SetObserved();
        };

        string? demo = null;
#if DEBUG
        demo = Demo.Requested(e.Args);
#endif
        // Demo mode runs beside the real app, one demo at a time.
        instance = new Mutex(initiallyOwned: true, demo is null ? $@"Local\Tiresias.App.{Environment.UserName}" : $@"Local\Tiresias.Demo.{Environment.UserName}", out var first);
        if (!first && (demo is not null || !await TakeOverAsync()))
        {
            if (demo is not null)
                AskWindow.Tell(null, null, Text.Get("Startup_AlreadyRunning"));
            Shutdown();
            return;
        }
        var unlockAtStart = false;
#if DEBUG
        if (demo is not null)
        {
            unlockAtStart = Demo.Start(demo);
            // Screenshots of both themes without changing the PC's own setting.
            if (Demo.RequestedTheme(e.Args) is { } theme)
                ThemeMode = theme;
        }
#endif
        // After the demo seals its made-up secrets, which is no prompt the user should see a reason for.
        HelloPrompts.Announce = why => PromptCardWindow.Show(why as PromptReason ?? PromptReason.Unnamed, PromptKind.Hello);

        consent = new ConsentPresenter(Dispatcher);
        // Before the agent starts: the solo broker audits a trust chain it rejects at startup.
        alerts = new AppAlerts();
        autoMode = new AppAutoMode();
        autoMode.Changed += () => Dispatcher.BeginInvoke(Refresh);
        var alertCenter = alerts.Center;
        guard = new ProgramGuard();
        host = new AgentHost(consent, guard.CheckAsync)
        {
            KeepOnSessionLock = () => autoMode.KeepOnSessionLock,
        };
        consent.Unlock = async program => (await UnlockAsync(PromptReason.ProgramAsked(program), interactive: true)).Ok;
        consent.Gate = guard.Decide;
        consent.SessionLocked = () => sessionLocked;
        consent.AutoDecide = async (req, ct) =>
        {
            var policy = await guard.CheckAsync(req.Executable, ct);
            if (policy.Refusal is not null)
                return new(true, ConsentAnswer.Deny, policy.Refusal);
            var caller = ProcessTree.ResolveCaller(req.ProcessId, req.Executable);
            var domain = req.IsEnvironment ? "dotnet-config" : "usersecrets";
            var kind = req.IsEnvironment ? AutoRequestKind.DotNetConfiguration : AutoRequestKind.UserSecrets;
            var targets = req.IsEnvironment ? req.Keys : [$"secrets:{req.UserSecretsId} ({string.Join(", ", req.Keys)})"];
            return await autoMode.AdjudicateAsync(caller, domain, kind, CredentialDeliveryKind.RawValue, targets,
                req.Folder, policy.Scope, sessionLocked, host, alertCenter, req.Keys, ct: ct);
        };
        consent.RememberSession = req => _ = Task.Run(async () =>
        {
            var policy = await guard.CheckAsync(req.Executable, CancellationToken.None);
            if (policy.Refusal is not null)
                return;
            var caller = ProcessTree.ResolveCaller(req.ProcessId, req.Executable);
            var domain = req.IsEnvironment ? "dotnet-config" : "usersecrets";
            var targets = req.IsEnvironment ? req.Keys : [$"secrets:{req.UserSecretsId} ({string.Join(", ", req.Keys)})"];
            autoMode.RememberHumanSession(caller, domain, targets, req.Folder, policy.Scope);
        });
        consent.Alert = (kind, asker, names) => _ = Task.Run(() => alertCenter.Raise(
            Tiresias.Alerts.AlertSources.Asked(kind, asker.Image, asker.ProcessId, names, ParentsOf(asker.ProcessId), DateTimeOffset.UtcNow)));
        consent.NotMe = (asker, asked, names) =>
        {
            // Before the next waiting request is looked at: from here on everything is refused.
            guard.LockDown();
            _ = Dispatcher.InvokeAsync(() => NotMeAsync(asker, asked, names)).Task.Unwrap();
        };
        host.Log += AppLog.Info;
        // Before the agent starts: its lease keeper hears a workstation lock from then on, and that lock signs out too.
        azureCli.Start();
        host.LockRequested += azureCli.OnLock;
        host.LockRequested += _ => EndLifetime();
        // Before the broker starts: a trust chain it rejects at startup is audited, and so alerts, then.
        host.BrokerAudited += (record, at) =>
        {
            if (Tiresias.Alerts.AlertSources.Audited(record, at) is { } alert)
                alertCenter.Raise(alert);
        };
        host.ServiceIncidentsReceived += incidents =>
        {
            // A routine opener's read is evidence only, as in AgentHost.
            foreach (var incident in incidents.Where(i => i.Routine is null))
                if (AlertFor(new DecoyTouch(incident.Hit, incident.Parents, null, incident.Frozen)) is { } alert)
                    alertCenter.Raise(alert);
            Dispatcher.BeginInvoke(() => tray?.Notify(Text.Get("Notify_Decoy_Title"), Text.Get("Notify_AdminIncidents")));
        };
        // A demo serves nothing: no user-secrets pipe, broker or control pipe for tir, whose names the real app's use.
        if (!DemoMode.On)
        {
            try
            {
                await host.StartAsync();
            }
            catch (IOException)
            {
                AskWindow.Tell(null, null, Text.Get("Startup_OtherAgent"));
                Shutdown();
                return;
            }
            StartControlPipe();
        }
        // A development build leaves PATH alone: it would put its own tir ahead of the installed one's.
        if (AppBuild.Current.Installed)
            // Copies a few hundred MB on the first start of a version: off the UI thread.
            _ = Task.Run(() => TirInstall.Ensure(AppUpdates.CurrentVersion));
        AppLog.Info($"started {Text.Of(AppBuild.Current.Label)} from {AppBuild.Current.Folder}");

        tray = new TrayController(this);
        host.StateChanged += () =>
        {
            // The first unlock opens alerts.json and automode.json; alerts keep working while locked, and background mode upgrades the lease.
            if (host.Keys.Hello is { } hello)
            {
                _ = Task.Run(() => alerts.Unlocked(hello));
                _ = Task.Run(async () =>
                {
                    var wasOpen = autoMode.Opened;
                    autoMode.Unlocked(hello);
                    if (!wasOpen && autoMode.KeepOnSessionLock && KeyringStore.Lease is { } openLease
                        && openLease.HardCapAt - DateTimeOffset.UtcNow < TimeSpan.FromHours(12))
                        await host.EnsureContinuousLeaseAsync();
                });
            }
            // Locked: every terminal and session grant asks again, as it would after a restart.
            if (!host.Keys.IsUnlocked)
            {
                ClearEnvironmentConsent();
                autoMode.Locked();
            }
            Dispatcher.BeginInvoke(Refresh);
        };
        host.DecoyTouched += OnDecoyTouched;
        host.UserSecrets.FirstSealed += id => Dispatcher.BeginInvoke(() =>
            tray?.Notify(Text.Get("Notify_FirstSealed_Title"), Text.Format("Notify_FirstSealed_Body", id)));
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
        Refresh();

        updates = new AppUpdates(this, tray);
        if (!DemoMode.On)
            updates.Start();
        FindingWatch.Start();
        if (unlockAtStart)
            _ = UnlockAsync(PromptReason.UnlockAtStart, interactive: true);

#if DEBUG
        // --page Secrets: the demo opens on that place, for screenshots.
        if (DemoMode.On && Array.IndexOf(e.Args, "--page") is var page and >= 0 && page + 1 < e.Args.Length)
            ShowWindow<StatusWindow>().Go(e.Args[page + 1]);
        else
#endif
        if (FirstRunPlan.Needed(SetupFacts()))
            ShowWindow<FirstRunWindow>();
        else if (host.SoloBrokerProblem is not null)
            ProblemWindow.Show(ProblemKind.SoloBrokerDown, host.SoloBrokerProblem, retry: () => _ = UnlockAsync(PromptReason.Unlock, interactive: true));
    }

    /// <summary>
    /// Another copy holds the session. The same copy is brought forward; a different one (say the
    /// installed app while this is a development build) is asked to quit, after the user agrees.
    /// </summary>
    /// <returns>Whether this copy now owns the session.</returns>
    async Task<bool> TakeOverAsync()
    {
        var running = await TryControlAsync(new(ControlRequest.Ping));
        if (running is null)
        {
            AskWindow.Tell(null, null, Text.Get("Startup_AlreadyRunning"));
            return false;
        }
        if (running.Folder is null)
        {
            AskWindow.Tell(null, Text.Get("Startup_SwitchHeading"), Text.Get("Startup_SwitchOld"));
            return false;
        }
        if (AppBuild.Current.SameCopyAs(running.Folder))
        {
            await TryControlAsync(new(ControlRequest.Show));
            return false;
        }
        var body = Text.Format("Startup_SwitchBody", running.Build, running.Folder, Text.Of(AppBuild.Current.Label), AppBuild.Current.Folder);
        if (AskWindow.Show(null, Text.Get("Startup_SwitchHeading"), body, Text.Get("Startup_Switch"), cancel: Text.Get("Common_Cancel")) != true)
            return false;
        var reply = await TryControlAsync(new(ControlRequest.Quit));
        if (reply is not { Ok: true })
        {
            AskWindow.Tell(null, Text.Get("Startup_SwitchHeading"), reply?.Message ?? Text.Get("Startup_SwitchFailed"));
            return false;
        }
        // The other copy releases the mutex last, after its agent pipes are closed.
        for (var waited = TimeSpan.Zero; waited < TimeSpan.FromSeconds(15); waited += TimeSpan.FromMilliseconds(200))
        {
            if (OwnsInstance())
            {
                AppLog.Info($"took over from {running.Build} in {running.Folder}");
                return true;
            }
            await Task.Delay(200);
        }
        AskWindow.Tell(null, Text.Get("Startup_SwitchHeading"), Text.Get("Startup_SwitchFailed"));
        return false;
    }

    bool OwnsInstance()
    {
        try
        {
            return instance!.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            // The other copy ended without releasing it; it is ours now all the same.
            return true;
        }
    }

    static async Task<ControlReply?> TryControlAsync(ControlRequest request)
    {
        try
        {
            return await ControlClient.TryAsync(request, TimeSpan.FromSeconds(10));
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            return null;
        }
    }

    internal static SetupFacts SetupFacts()
    {
        var facts = new SetupFacts(HelloKeyWrapper.Exists(), RecoverySet: false, KeyringStore.Broker is not null, AppSettings.Load().SetupSkipped,
            AdminTierInstalled: AdminClient.Installed);
        try
        {
            if (RecoveryKey.IsEnrolled)
                return facts with { RecoverySet = true };
            return RecoveryKey.NeedsVerification
                ? facts with { RecoveryNeedsVerification = true }
                : facts with { SealedWithoutKey = RecoveryRestore.AnythingSealed() };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidDataException
            or InvalidOperationException or System.Security.Cryptography.CryptographicException or System.Security.SecurityException)
        {
            return facts with { RecoveryError = e.Message };
        }
    }

    internal AgentSnapshot Snapshot() =>
        new(!FirstRunPlan.Needed(SetupFacts()), host!.Keys.IsUnlocked, KeyringStore.Broker is not null, KeyringStore.Tenant is { Solo: true },
            KeyringStore.Lease?.HardCapAt, host.SoloBrokerProblem, autoMode?.KeepOnSessionLock == true,
            autoMode?.Effective.Mode ?? AutoModeLevel.Off);

    internal void Refresh() => tray?.Refresh(Snapshot());

    internal bool IsOpen<T>() where T : Window => windows.ContainsKey(typeof(T));

    /// <summary>Opens one window of a kind, or brings the open one forward.</summary>
    internal T ShowWindow<T>() where T : Window, new()
    {
        if (windows.TryGetValue(typeof(T), out var open))
        {
            if (open.WindowState == WindowState.Minimized)
                open.WindowState = WindowState.Normal;
            open.Activate();
            return (T)open;
        }
        var window = new T();
        windows[typeof(T)] = window;
        window.Closed += (_, _) =>
        {
            windows.Remove(typeof(T));
            Refresh();
        };
        window.Show();
        window.Activate();
        return window;
    }

    /// <summary>Opens Home's window on page <typeparamref name="T"/>; <c>null</c> when the page open there keeps it (unsaved secrets).</summary>
    internal T? ShowPage<T>() where T : System.Windows.Controls.UserControl, new() => ShowWindow<StatusWindow>().Navigate<T>();

    /// <summary>The app's front door: setup while it is unfinished, the status page after.</summary>
    internal void ShowHome()
    {
        if (FirstRunPlan.Needed(SetupFacts()))
            ShowWindow<FirstRunWindow>();
        else
            ShowWindow<StatusWindow>().ShowHome();
    }

    /// <summary>Secrets saved before policy binding are refused by the broker until the user approves binding them.</summary>
    static async Task OfferMigrationAsync()
    {
        try
        {
            if (!await PolicyApproval.MigrateAsync(null))
                AppLog.Info("policy migration declined");
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException
            or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
        {
            AppLog.Info($"policy migration failed: {e.Message}");
        }
    }

    /// <summary>The Windows Hello prompt, then the lease. Interactive: problems get a window with a way forward.</summary>
    /// <returns>Whether the agent ended up unlocked, and what to tell <c>tir</c>.</returns>
    internal async Task<(bool Ok, string Message)> UnlockAsync(PromptReason why, bool interactive, bool background = false)
    {
        // After "This wasn't me" only the user, from the app, unlocks: tir, a terminal or NuGet asking can't.
        if (!interactive && guard!.Current.LockedDown)
            return (false, Text.Get("Lockdown_UnlockFromApp"));
        if (!interactive && sessionLocked)
            return (false, Text.Get("AutoMode_LockedWhileAway"));
        if (background)
            autoMode!.EnableBackgroundForSession();
        // A caller joining an unlock under way sees the first caller's reason: there is one prompt.
        using var because = HelloPrompts.Because(why);
        try
        {
            var continuous = background || autoMode!.KeepOnSessionLock;
            var result = await unlocking.RunAsync(() => host!.UnlockAsync(continuous));
            Refresh();
            if (result is { Ok: false })
            {
                AppLog.Info($"unlocked, lease not opened: {result.Message}");
                if (interactive)
                    ProblemWindow.Show(host!.SoloBrokerProblem is not null ? ProblemKind.SoloBrokerDown : ProblemKind.BrokerRefused, result.Message,
                        retry: () => _ = UnlockAsync(why, true, background), openStatus: () => ShowWindow<StatusWindow>());
                return (true, Text.Format("Unlock_NoLease", result.Message));
            }
            if (interactive)
                await OfferMigrationAsync();
            return (true, result is null ? Text.Get("Unlock_Done") : Text.Format("Unlock_DoneLease", result.Message));
        }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or TaskCanceledException or IOException
            or System.Text.Json.JsonException or InvalidDataException or System.Security.Cryptography.CryptographicException)
        {
            Refresh();
            if (interactive)
                ProblemWindow.Show(e, "unlock", retry: () => _ = UnlockAsync(why, true, background), finishSetup: ShowHome);
            else
                AppLog.Error(e, "unlock from tir");
            return (false, e.Message);
        }
        finally
        {
            // Windows Hello passing from the app is what lifts "This wasn't me", even if the lease then failed.
            if (interactive && host!.Keys.IsUnlocked)
                guard!.Unlocked();
        }
    }

    internal async Task LockAsync()
    {
        consent?.DenyAll();
        EndLifetime();
        await host!.LockAsync();
        Refresh();
    }

    /// <summary>
    /// "This wasn't me", after the lockdown is already in place: lock (which forgets every session
    /// consent, terminal and NuGet allowance, revokes the terminals' placeholders and ends the lease),
    /// find the process and what started it, block the program, have the admin tier (when installed)
    /// freeze the process and block its network, record it and show what to do next.
    /// </summary>
    async Task NotMeAsync(Asker asker, string asked, IReadOnlyList<string>? names)
    {
        AppLog.Info($"this wasn't me: {asker.Image ?? "unknown program"} asked for {asked}");
        autoMode?.SetPaused(paused: true, pauseBackground: true);
        await LockAsync();
        var (process, chain, sha) = await Task.Run(() =>
        {
            var found = asker.ProcessId is { } pid ? (ProcessTree.Ancestry(pid, 0) is [var self] ? self : null)
                : asker.Image is { } path && System.IO.Path.IsPathFullyQualified(path) ? ProcessTree.Newest(path) : null;
            var parents = ParentsOf(found?.ProcessId);
            return (found, parents, asker.Image is { } program ? guard!.Sha256(program) : null);
        });
        guard!.Block(asker.Image, sha);
        var blocked = asker.Image is { } image && guard.Current.Programs.Any(p => string.Equals(p.Path, image, StringComparison.OrdinalIgnoreCase));
        var frozen = process is not null && await AdminDecoys.FreezeAsync(process.ProcessId) is { Processes: > 0 } or { NetworkBlocked: true };
        if (frozen)
            AppLog.Info($"this wasn't me: the admin tier froze {process!.Program} ({process.ProcessId})");
        host!.RecordIncident(asked, process is null ? asker.Image : $"{process.Program} ({process.ProcessId})", chain, blocked, frozen);
        alerts!.Center.Raise(Tiresias.Alerts.AlertSources.Asked(Tiresias.Alerts.AlertKind.IncidentReported,
            process?.Program ?? asker.Image, process?.ProcessId ?? asker.ProcessId, names, chain, DateTimeOffset.UtcNow));
        IncidentView view = new(asked, asker.Image, process, chain, blocked, frozen);
        IncidentWindow.Show(view);
    }

    static Tiresias.Alerts.AlertEvent? AlertFor(DecoyTouch touch) =>
        Tiresias.Alerts.AlertSources.DecoyUsed(touch.Hit, touch.Parents, touch.What)
            ?? Tiresias.Alerts.AlertSources.DecoyRead(touch.Hit, touch.Parents, touch.What, touch.Routine);

    /// <summary>
    /// A decoy credential was used (docs/decoys.md): block the program, say so, and let Home raise
    /// the finding where the user says whether it was them. A decoy file opened blocks nothing: an
    /// open may be harmless, so only a program that isn't a routine opener is notified of, and Home
    /// raises the finding. Runs on the listener's or the tripwire's thread.
    /// </summary>
    void OnDecoyTouched(DecoyTouch touch)
    {
        if (AlertFor(touch) is { } alert)
            alerts?.Center.Raise(alert);
        var program = touch.Hit.Program;
        if (touch.Hit.Use == DecoyUse.Read)
        {
            if (program is not null && touch.Routine is null)
                Dispatcher.BeginInvoke(() => tray?.Notify(Text.Get("Notify_DecoyRead_Title"),
                    Text.Format("Notify_DecoyRead_Body", System.IO.Path.GetFileName(program), System.IO.Path.GetFileName(touch.Hit.Endpoint))));
            return;
        }
        guard!.BlockForDecoy(program, program is null ? null : guard.Sha256(program));
        Dispatcher.BeginInvoke(() =>
            tray?.Notify(Text.Get("Notify_Decoy_Title"), program is null
                ? Text.Format("Notify_Decoy_Unknown", touch.What)
                : Text.Format("Notify_Decoy_Body", System.IO.Path.GetFileName(program), touch.What)));
    }

    /// <summary>The processes that started <paramref name="processId"/>, nearest first, as the incident record names them.</summary>
    static string[] ParentsOf(int? processId) =>
        processId is { } pid ? [.. ProcessTree.Ancestry(pid).Skip(1).Select(p => $"{p.Program} ({p.ProcessId})")] : [];

    /// <summary>A request that came through <c>tir</c>: only when the pipe peer is actually a trusted <c>tir.exe</c> do we attribute to its parent.</summary>
    static Asker TirCaller(PipeClient caller) =>
        IsExpectedHelper(caller, "tir.exe") && caller.ProcessId is { } pid && ProgramBehind(pid, "tir.exe") is { } parent
            ? new(parent.Program, parent.ProcessId)
            : new(caller.Image, caller.ProcessId);

    /// <summary>
    /// The program that started helper <paramref name="pid"/>. PATH reaches a helper through its
    /// shim in <c>bin</c> (#177), so a trusted shim of the same name is looked past to its own parent.
    /// </summary>
    static ShellIdentity? ProgramBehind(int pid, string helper) =>
        ProcessTree.ParentOf(pid) is not { } parent ? null
        : new StableTir(KeyringStore.Directory).IsShim(parent.Program, helper) && RecoveryHelperImage.IsTrustedOwnBinary(parent.Program)
            ? ProcessTree.ParentOf(parent.ProcessId)
            : parent;

    static bool IsExpectedHelper(PipeClient caller, string expectedFileName) =>
        caller.Image is { Length: > 0 } image
        && Path.GetFileName(image).Equals(expectedFileName, StringComparison.OrdinalIgnoreCase)
        && RecoveryHelperImage.IsTrustedOwnBinary(image);

    void StartControlPipe()
    {
        var server = new AgentPipeServer<ControlRequest, ControlReply, PipeClient>(ControlClient.PipeName, HandleControlAsync, PipeCaller.Client);
        server.ConnectionFailed += e => AppLog.Error(e, "control pipe");
        var serving = server.RunAsync(stop.Token);
        serving.ContinueWith(t => AppLog.Error(t.Exception!, "control pipe stopped"), TaskContinuationOptions.OnlyOnFaulted);
    }

    /// <summary><c>tir</c>'s requests. Runs off the UI thread; anything visual is marshalled.</summary>
    async Task<ControlReply> HandleControlAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        try
        {
            return await DispatchControlAsync(request, caller, ct);
        }
        catch (EnvironmentIntegrityException e)
        {
            ClearEnvironmentConsent();
            var consumer = request.Op == ControlRequest.NuGetCredential ? "nuget" : "environment";
            Host.RecordPolicyRefusal(consumer, request.Op, caller.Image, caller.Image, e.Message);
            return new(false, e.Message);
        }
    }

    void ClearEnvironmentConsent()
    {
        shells.Clear();
        nugetAllowed.Clear();
        placeholdersAllowed.Clear();
        _ = PlaceholderMinter.RevokeAsync(heldPlaceholders.Release());
        _ = PlaceholderMinter.RevokeAsync(shellPlaceholders.Release((_, _) => false));
        _ = PlaceholderMinter.RevokeAsync(devcontainerTickets.Clear());
    }

    /// <summary>Tickets for devcontainers that ask (docs/devcontainers.md); all end when Tiresias locks.</summary>
    readonly DevcontainerTickets devcontainerTickets = new(TimeProvider.System);
    DevcontainerEndpoint? devcontainerEndpoint;

    DevcontainerEndpoint Devcontainers => devcontainerEndpoint ??= new(devcontainerTickets, DevcontainerAskAsync, DevcontainerGitAsync,
        why => AppLog.Info($"devcontainer endpoint refused {why}"));

    /// <summary>
    /// A devcontainer asking with its ticket for the variables sealed for its folder. Consent names
    /// the folder, never a program: the host sees only Docker Desktop's backend.
    /// </summary>
    async Task<DevcontainerReply> DevcontainerAskAsync(string ticket, DevcontainerTicket devcontainer, DevcontainerRequest request, CancellationToken ct)
    {
        _ = PlaceholderMinter.RevokeAsync(devcontainerTickets.Prune());
        if (host!.Keys.Hello is not { } hello)
            return new(false, Message: Text.Get("Environment_Locked"));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        var endpoint = DevcontainerTickets.ForContainer(PlaceholderMinter.Endpoint);
        var (variables, missing, terms) = snapshot.SelectForCommand(devcontainer.Folder, request.Names, endpoint);
        if (SealedVariables.Refuses(variables, missing))
            return new(false, Message: Text.Format("Environment_NotSealed", string.Join(", ", missing)));
        if (variables.Count == 0)
            return new(true, new Dictionary<string, string>(), Text.Get("Environment_NoneSealed"));
        var program = $"devcontainer {devcontainer.Folder}";
        var accesses = variables.Select(v => EnvironmentVariableAccess.For(snapshot.Environment, v.Name, devcontainer.Folder, endpoint)).ToArray();
        if (!devcontainerTickets.AllAllowed(ticket, accesses, scope: "env"))
        {
            var devCaller = SessionPrincipal.Resolve([], program);
            var allPlaceholders = variables.All(v => snapshot.Environment.PlaceholderFor(v.Name) is not null);
            var auto = await autoMode!.AdjudicateAsync(devCaller, "devcontainer-env", AutoRequestKind.Devcontainer,
                allPlaceholders ? CredentialDeliveryKind.Placeholder : CredentialDeliveryKind.RawValue,
                terms, devcontainer.Folder, default, sessionLocked, host, alerts?.Center, terms, ct: ct);
            var answer = auto.Handled ? auto.Answer : await consent!.AskDevcontainerAsync(devcontainer.Folder, terms, ct);
            if (answer == ConsentAnswer.Deny)
            {
                if (!auto.Handled)
                    host.RecordEnvironment(false, program, terms, null);
                return new(false, Message: auto.Note ?? "Not approved.");
            }
            if (answer == ConsentAnswer.AllowForSession)
                devcontainerTickets.Allow(ticket, accesses, scope: "env");
        }
        snapshot.EnsureCurrent();
        var delivery = await snapshot.DeliverAsync(variables, endpoint,
            (placeholder, _) => PlaceholderMinter.MintAsync(hello, placeholder, $"devcontainer:{Path.GetFileName(devcontainer.Folder)}", "Docker Desktop (devcontainer)"),
            PlaceholderMinter.RevokeAsync, ct, () => host.Keys.Hello == hello);
        var placeholders = EnvironmentDelivery.Placeholders(delivery.Variables.Values).ToArray();
        if (!devcontainerTickets.Hold(ticket, placeholders))
        {
            await PlaceholderMinter.RevokeAsync(placeholders);
            return new(false, Message: Text.Get("Environment_Locked"));
        }
        host.RecordEnvironment(true, program, terms, null);
        return new(true, delivery.Variables, Note(delivery, missing));
    }

    /// <summary>
    /// <c>tir-remote git-credential</c> in a devcontainer asking for a git host's token: the sealed
    /// variable <c>tir env git add</c> mapped to that host, as resolved for the devcontainer's folder.
    /// Asked like a variable, with the host in the heading; a placeholder is no use to git, so a
    /// variable delivered as one is refused.
    /// </summary>
    async Task<DevcontainerGitReply> DevcontainerGitAsync(string ticket, DevcontainerTicket devcontainer, DevcontainerGitRequest request, CancellationToken ct)
    {
        _ = PlaceholderMinter.RevokeAsync(devcontainerTickets.Prune());
        if (host!.Keys.Hello is not { } hello)
            return new(false, Message: Text.Get("Environment_Locked"));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        if (snapshot.Environment.GitHostFor(request.Protocol, request.Host) is not { } git)
            return new(false, Message: Text.Format("Devcontainer_GitUnmapped", request.Protocol ?? "", request.Host ?? ""));
        if (snapshot.Environment.PlaceholderFor(git.Variable) is not null)
            return new(false, Message: Text.Format("Devcontainer_GitPlaceholder", git.Variable, git.Host));
        var endpoint = DevcontainerTickets.ForContainer(PlaceholderMinter.Endpoint);
        var (variables, missing, terms) = snapshot.SelectForCommand(devcontainer.Folder, [git.Variable], endpoint);
        if (missing.Count > 0)
            return new(false, Message: Text.Format("Environment_NotSealed", string.Join(", ", missing)));
        var program = $"devcontainer {devcontainer.Folder} (git {git.Host})";
        var access = EnvironmentVariableAccess.For(snapshot.Environment, git.Variable, devcontainer.Folder, endpoint);
        if (!devcontainerTickets.AllAllowed(ticket, [access], scope: "git"))
        {
            var devCaller = SessionPrincipal.Resolve([], program);
            var auto = await autoMode!.AdjudicateAsync(devCaller, "devcontainer-git", AutoRequestKind.Devcontainer,
                CredentialDeliveryKind.RawValue, terms, devcontainer.Folder, default, sessionLocked, host, alerts?.Center, terms, ct: ct);
            var answer = auto.Handled ? auto.Answer : await consent!.AskDevcontainerAsync(devcontainer.Folder, terms, ct, gitHost: git.Host);
            if (answer == ConsentAnswer.Deny)
            {
                if (!auto.Handled)
                    host.RecordEnvironment(false, program, terms, null);
                return new(false, Message: auto.Note ?? "Not approved.");
            }
            if (answer == ConsentAnswer.AllowForSession)
                devcontainerTickets.Allow(ticket, [access], scope: "git");
        }
        snapshot.EnsureCurrent();
        var delivery = await snapshot.DeliverAsync(variables, endpoint,
            (_, _) => throw new InvalidOperationException("A git token is never a placeholder."),
            PlaceholderMinter.RevokeAsync, ct, () => host.Keys.Hello == hello);
        if (devcontainerTickets.Find(ticket) is null)
            return new(false, Message: Text.Get("Environment_Locked"));
        host.RecordEnvironment(true, program, terms, null);
        return new(true, git.Username, delivery.Variables[git.Variable]);
    }

    async Task<ControlReply> DispatchControlAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        if (request.V > ControlRequest.Version)
            return new(false, Text.Get("Control_NewerTir"));
        switch (request.Op)
        {
            case ControlRequest.Ping:
                return new(true, State: await Dispatcher.InvokeAsync(() => Text.Of(TrayStatus.Describe(Snapshot()).Headline)),
                    Build: Text.Of(AppBuild.Current.Label), Folder: AppBuild.Current.Folder);
            case ControlRequest.Quit:
                if (!IsExpectedHelper(caller, "Tiresias.exe"))
                    return new(false, "Only Tiresias may ask this copy to quit.");
                if (await Dispatcher.InvokeAsync(() => Busy))
                    return new(false, Text.Get("Startup_SwitchBusy"));
                AppLog.Info("quitting: another copy is taking over");
                // After the reply is on its way: quitting closes this pipe.
                _ = Task.Delay(250, CancellationToken.None).ContinueWith(_ => Dispatcher.BeginInvoke(Quit), TaskScheduler.Default);
                return new(true);
            case ControlRequest.Show:
                await Dispatcher.InvokeAsync(ShowHome);
                return new(true);
            case ControlRequest.Consent:
                return await ConsentForAsync(request, caller, ct);
            case ControlRequest.Environment:
                return await EnvironmentForAsync(request, caller, ct);
            case ControlRequest.ShellEnvironment:
                return await ShellEnvironmentAsync(request, caller, ct);
            case ControlRequest.NuGetCredential:
                return await NuGetCredentialAsync(request, caller, ct);
            case ControlRequest.Placeholder:
                return await PlaceholderForAsync(request, caller, ct);
            case ControlRequest.Unlock:
                var (ok, message) = await Dispatcher.InvokeAsync(() =>
                    UnlockAsync(PromptReason.ProgramAsked(TirCaller(caller).Image), interactive: false, background: request.Background == true)).Task.Unwrap();
                return new(ok, message);
            case ControlRequest.Lock:
                await Dispatcher.InvokeAsync(LockAsync).Task.Unwrap();
                return new(true, Text.Get("Lock_Done"));
            case ControlRequest.AutoStatus:
            {
                if (request.AskAgain && host!.Keys.Hello is { } openHello)
                {
                    autoMode!.Unlocked(openHello, forceReload: true);
                    if (autoMode.KeepOnSessionLock && KeyringStore.Lease is { } openLease
                        && openLease.HardCapAt - DateTimeOffset.UtcNow < TimeSpan.FromHours(12))
                        _ = host.EnsureContinuousLeaseAsync();
                }
                var (headline, detail) = autoMode!.DescribeForCli();
                return new(true, Message: detail, State: headline);
            }
            case ControlRequest.AutoPause:
                autoMode!.SetPaused(request.AskAgain, request.Background == true);
                return new(true, request.AskAgain ? "Auto-mode paused." : "Auto-mode resumed.");
            default:
                return new(false, Text.Format("Control_Unknown", request.Op));
        }
    }

    /// <summary>
    /// Approves (and, for <c>tir exec</c> and <c>tir grant</c>, signs with the held Hello key) a broker
    /// operation. Policy edits (no <see cref="ControlRequest.Approvals"/>) always ask the human and never auto-approve.
    /// </summary>
    async Task<ControlReply> ConsentForAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        var asker = TirCaller(caller);
        var target = asker.Image ?? caller.Image ?? "";
        var policy = target.Length > 0 ? await Guard.CheckAsync(target, caller.Image, ct) : default;
        if (policy.Refusal is { } refused)
        {
            Host.RecordPolicyRefusal("consent", request.Title ?? "tir", asker.Image, caller.Image, refused);
            return new(true, refused, Approved: false);
        }

        // Legacy or policy-change approval (e.g. tir service add/remove): never delegated to auto-mode.
        if (request.Approvals is not { Count: > 0 } specs)
        {
            if (sessionLocked)
                return new(true, Text.Get("AutoMode_LockedWhileAway"), Approved: false);
            var manual = await consent!.AskPlaceholderAsync(request.Title ?? "tir", request.Lines ?? [], caller.Image, asker, ct, allowSession: false);
            return new(true, Approved: manual != ConsentAnswer.Deny);
        }

        if (!host!.Keys.IsUnlocked)
        {
            var (unlocked, message) = await Dispatcher.InvokeAsync(() => UnlockAsync(PromptReason.ProgramAsked(asker.Image), interactive: false)).Task.Unwrap();
            if (!unlocked)
                return new(false, message, Approved: false);
        }
        if (host.Keys.Hello is not { } hello)
            return new(false, Text.Get("Environment_Locked"), Approved: false);

        var sessionCaller = ProcessTree.ResolveCaller(caller.ProcessId, asker.Image ?? caller.Image);
        var delivery = specs.Any(s => s.Op == Approval.TokenOp) ? CredentialDeliveryKind.ScopedToken : CredentialDeliveryKind.Placeholder;
        var targets = specs.Select(s => $"{s.Op}:{s.Service}:{s.Ceiling ?? "*"}").ToArray();
        var kind = request.Command is { Count: > 0 } ? AutoRequestKind.Exec : AutoRequestKind.Grant;
        var auto = await autoMode!.AdjudicateAsync(sessionCaller, "exec", kind, delivery, targets, request.Directory,
            policy.Scope, sessionLocked, host, alerts?.Center, null, request.Command, specs[0].Purpose, ct);

        ConsentAnswer answer;
        string? note = auto.Note;
        if (auto.Handled)
        {
            answer = auto.Answer;
        }
        else
        {
            answer = await consent!.AskPlaceholderAsync(request.Title ?? "tir", request.Lines ?? [], caller.Image, asker, ct,
                allowSession: true, commandLine: request.Command);
            if (answer == ConsentAnswer.AllowForSession)
                autoMode.RememberHumanSession(sessionCaller, "exec", targets, request.Directory, policy.Scope);
        }
        if (answer == ConsentAnswer.Deny)
            return new(true, note, Approved: false);

        if (target.Length > 0 && (await Guard.CheckAsync(target, caller.Image, ct)).RefusalSince(policy) is { } postRefusal)
        {
            Host.RecordPolicyRefusal("consent", request.Title ?? "tir", asker.Image, caller.Image, postRefusal);
            return new(true, postRefusal, Approved: false);
        }
        if (host.Keys.Hello != hello)
            return new(false, Text.Get("Environment_Locked"), Approved: false);
        if (KeyringStore.Lease is null)
            return new(false, "No broker lease is open: unlock Tiresias first.", Approved: false);

        var observed = sessionCaller.Program ?? asker.Image ?? caller.Image;
        var signed = new List<SignedApproval>(specs.Count);
        foreach (var spec in specs)
        {
            signed.Add(spec.Op == Approval.TokenOp
                ? Approvals.Sign(hello, (lease, now) => new Approval(Approval.TokenOp, lease, spec.Service, null, 0, spec.Consumer, spec.Purpose, observed, now.ToUnixTimeSeconds(), Approval.ForToken(lease, spec.Service, spec.Consumer, spec.Purpose, now).Nonce))
                : Approvals.Mint(hello, new AccessRequest(spec.Consumer, observed, spec.Service, spec.Ceiling, spec.Purpose, TimeSpan.FromSeconds(Math.Max(1, spec.DurationSeconds)))));
        }
        return new(true, note, Approved: true, SignedApprovals: signed);
    }

    /// <summary><c>tir run</c>: unlocks if needed, then hands the sealed variables over only if the user allows this program.</summary>
    async Task<ControlReply> EnvironmentForAsync(ControlRequest request, PipeClient client, CancellationToken ct)
    {
        var caller = client.Image;
        var asker = TirCaller(client);
        var program = request.Title ?? "tir run";
        var target = asker.Image ?? caller ?? "";
        var policy = await Guard.CheckAsync(target, caller, ct);
        if (policy.Refusal is { } refused)
        {
            Host.RecordPolicyRefusal("environment", program, asker.Image, caller, refused);
            return new(true, refused, Approved: false);
        }
        if (!host!.Keys.IsUnlocked)
        {
            var (unlocked, message) = await Dispatcher.InvokeAsync(() => UnlockAsync(PromptReason.ProgramAsked(asker.Image), interactive: false)).Task.Unwrap();
            if (!unlocked)
                return new(false, message);
        }
        if (host.Keys.Hello is not { } hello)
            return new(false, Text.Get("Environment_Locked"));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        var endpoint = PlaceholderMinter.Endpoint;
        var (variables, missing, terms) = snapshot.SelectForCommand(request.Directory, request.Names, endpoint);
        if (SealedVariables.Refuses(variables, missing))
            return new(false, Text.Format("Environment_NotSealed", string.Join(", ", missing)));
        // tir said so, but the app reads the file itself before naming the folder in consent.
        var devcontainer = request.Devcontainer is { } folder && await Task.Run(() => DevcontainerFolders.AsksForTicket(folder), ct) ? folder : null;
        if (devcontainer is not null)
            terms = [.. terms, Text.Format("Environment_DevcontainerTicket", DevcontainerWire.TicketVariable, devcontainer)];
        else if (variables.Count == 0)
            return new(true, Text.Get("Environment_NoneSealed"), Approved: true, Variables: new Dictionary<string, string>());
        var sessionCaller = ProcessTree.ResolveCaller(client.ProcessId, asker.Image ?? caller);
        var allPlaceholders = devcontainer is null && variables.All(v => snapshot.Environment.PlaceholderFor(v.Name) is not null);
        var auto = await autoMode!.AdjudicateAsync(sessionCaller, "run-env", AutoRequestKind.RunEnvironment,
            allPlaceholders ? CredentialDeliveryKind.Placeholder : CredentialDeliveryKind.RawValue,
            terms, request.Directory, policy.Scope, sessionLocked, host, alerts?.Center, terms, request.Lines, ct: ct);

        ConsentAnswer answer;
        string? decisionNote = auto.Note;
        if (auto.Handled)
        {
            answer = auto.Answer;
        }
        else
        {
            answer = await consent!.AskEnvironmentAsync(program, request.Lines, terms, caller, asker, ct);
            if (answer == ConsentAnswer.AllowForSession)
                autoMode.RememberHumanSession(sessionCaller, "run-env", terms, request.Directory, policy.Scope);
        }
        if (answer == ConsentAnswer.Deny)
        {
            if (!auto.Handled)
                host.RecordEnvironment(false, program, terms, asker.Image ?? caller, request.Lines);
            return new(true, decisionNote, Approved: false);
        }
        var postPolicy = await Guard.CheckAsync(target, caller, ct);
        if (postPolicy.RefusalSince(policy) is { } postRefusal)
        {
            Host.RecordPolicyRefusal("environment", program, asker.Image, caller, postRefusal);
            return new(true, postRefusal, Approved: false);
        }
        if (host.Keys.Hello != hello)
            return new(false, Text.Get("Environment_Locked"));
        snapshot.EnsureCurrent();
        // tir revokes these placeholders when the command exits.
        var delivery = await snapshot.DeliverAsync(variables, endpoint,
            (placeholder, _) => PlaceholderMinter.MintAsync(hello, placeholder, $"run:{program}", caller), PlaceholderMinter.RevokeAsync, ct,
            () => host.Keys.Hello == hello);
        host.RecordEnvironment(true, program, terms, asker.Image ?? caller, request.Lines);
        if (devcontainer is null)
            return new(true, Note(delivery, missing), Approved: true, Variables: delivery.Variables);
        try
        {
            await Devcontainers.EnsureStartedAsync();
        }
        catch (IOException e)
        {
            return new(true, string.Join(Environment.NewLine, new[] { Note(delivery, missing), e.Message }.OfType<string>()), Approved: true, Variables: delivery.Variables);
        }
        var given = new Dictionary<string, string>(delivery.Variables, StringComparer.OrdinalIgnoreCase)
        {
            [DevcontainerWire.TicketVariable] = devcontainerTickets.Mint(devcontainer),
        };
        return new(true, Note(delivery, missing), Approved: true, Variables: given);
    }

    /// <summary>
    /// What to tell the caller beside the variables: delivery problems, and the names it asked for that
    /// aren't sealed here. Those are skipped, not refused: Tiresias holds nothing for them, so the
    /// program keeps its own value.
    /// </summary>
    static string? Note(Delivery delivery, IReadOnlyList<string> skipped)
    {
        var lines = delivery.Problems.ToList();
        if (skipped.Count > 0)
            lines.Add(Text.Format("Environment_Skipped", string.Join(", ", skipped)));
        return lines.Count > 0 ? string.Join(Environment.NewLine, lines) : null;
    }

    /// <summary>
    /// The terminal hook, on opening a terminal and on each change of folder. Asks again for new
    /// variables, folder overrides and changed deliveries, and after a no stays quiet in that terminal
    /// until the user asks again. Nothing sealed means no prompt at all, not even to unlock.
    /// </summary>
    async Task<ControlReply> ShellEnvironmentAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        if (caller.ProcessId is not { } pid || request.Shell is not { } shellId || request.Directory is not { } directory
            || ProcessTree.ShellOf(pid, shellId) is not { } shell)
            return new(false, Text.Get("Shell_Unrecognised"));
        if (!EnvironmentStore.Exists)
        {
            ClearEnvironmentConsent();
            return new(true, Approved: true, Variables: new Dictionary<string, string>());
        }
        var policy = await Guard.CheckAsync(shell.Program, caller.Image, ct);
        ControlReply Refuse(string why)
        {
            Host.RecordPolicyRefusal("environment", "terminal", shell.Program, caller.Image, why);
            return new(true, why, Approved: false);
        }
        if (policy.Refusal is { } refused)
            return Refuse(refused);

        shells.Prune(ProcessTree.IsRunning);
        if (!host!.Keys.IsUnlocked && shells.HasRefused(shell, policy.Scope) && !request.AskAgain)
            return new(true, Approved: false);
        if (!host.Keys.IsUnlocked)
        {
            var (unlocked, message) = await Dispatcher.InvokeAsync(() => UnlockAsync(PromptReason.ProgramAsked(shell.Program), interactive: false)).Task.Unwrap();
            if (!unlocked)
            {
                shells.Refuse(shell, policy.Scope);
                return new(true, Text.Format("Shell_NotUnlocked", message), Approved: false);
            }
        }
        if (host.Keys.Hello is not { } hello)
            return new(false, Text.Get("Environment_Locked"));
        _ = PlaceholderMinter.RevokeAsync(shellPlaceholders.Release(ProcessTree.IsRunning));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        var sealedNow = snapshot.Environment;
        var endpoint = PlaceholderMinter.Endpoint;
        var variables = sealedNow.ResolveWithFolders(directory);
        var access = variables.ToDictionary(v => v.Variable.Name, v => EnvironmentVariableAccess.For(sealedNow, v.Variable.Name, v.Folder, endpoint),
            StringComparer.OrdinalIgnoreCase);
        await PlaceholderMinter.RevokeAsync(shellPlaceholders.ReleaseChanged(shell, access));
        var (answer, fresh) = shells.Check(shell, access.Values, request.AskAgain, policy.Scope);
        IReadOnlyList<EnvironmentVariableAccess> approvedNow = [];
        string? note = null;
        if (answer == ShellAnswer.Ask)
        {
            var terms = fresh.Select(item => item.Describe()).ToArray();
            var sessionCaller = ProcessTree.ResolveCaller(shell.ProcessId, shell.Program);
            var allPlaceholders = fresh.All(item => sealedNow.PlaceholderFor(item.Name) is not null);
            var auto = await autoMode!.AdjudicateAsync(sessionCaller, "shell-env", AutoRequestKind.ShellEnvironment,
                allPlaceholders ? CredentialDeliveryKind.Placeholder : CredentialDeliveryKind.RawValue,
                terms, directory, policy.Scope, sessionLocked, host, alerts?.Center, terms, ct: ct);

            ConsentAnswer shellChoice;
            if (auto.Handled)
            {
                shellChoice = auto.Answer;
                if (auto.Note is not null && shellChoice == ConsentAnswer.Deny)
                    note = auto.Note;
            }
            else
            {
                shellChoice = await consent!.AskShellAsync(shell.Program, shell.ProcessId, directory, terms, ct);
                if (shellChoice == ConsentAnswer.AllowForSession)
                    autoMode.RememberHumanSession(sessionCaller, "shell-env", terms, directory, policy.Scope);
            }
            var approved = shellChoice != ConsentAnswer.Deny;
            AppLog.Info($"terminal {System.IO.Path.GetFileName(shell.Program)} ({shell.ProcessId}): {(approved ? "allowed" : "denied")} {fresh.Count} environment variable(s)");
            if (!approved && !auto.Handled)
                host.RecordEnvironment(false, "terminal", terms, shell.Program);
            snapshot.EnsureCurrent();
            if (host.Keys.Hello != hello)
                return Refuse(Text.Get("Environment_Locked"));
            if (approved)
            {
                shells.Allow(shell, fresh, policy.Scope);
                approvedNow = fresh;
                fresh = [];
            }
            else
            {
                shells.Refuse(shell, policy.Scope);
                note ??= Text.Get("Shell_Refused");
            }
        }
        var withheld = fresh.Select(a => a.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var given = variables.Select(v => v.Variable).Where(v => !withheld.Contains(v.Name));
        var observed = $"{shell.Program} ({shell.ProcessId})";
        var (delivery, refusal) = await ShellConsent.ReleaseAsync(policy, () => Guard.CheckAsync(shell.Program, caller.Image, ct),
            () => snapshot.DeliverAsync(given, endpoint,
                (placeholder, _) => shellPlaceholders.GetAsync(shell, access[placeholder.Variable],
                    () => PlaceholderMinter.MintAsync(hello, placeholder, $"terminal:{System.IO.Path.GetFileNameWithoutExtension(shell.Program)}", observed)),
                PlaceholderMinter.RevokeAsync, ct));
        if (delivery is null)
        {
            _ = PlaceholderMinter.RevokeAsync(shellPlaceholders.Release((id, started) => id != shell.ProcessId || started != shell.Started));
            return Refuse(refusal!);
        }
        snapshot.EnsureCurrent();
        if (host.Keys.Hello != hello)
        {
            ClearEnvironmentConsent();
            return Refuse(Text.Get("Environment_Locked"));
        }
        if (approvedNow.Count > 0)
            host.RecordEnvironment(true, "terminal", approvedNow.Select(a =>
                delivery.Variables.ContainsKey(a.Name) ? a.Describe() : $"{a.Describe()} (not delivered)"), shell.Program);
        return new(true, string.Join(Environment.NewLine, new[] { note, Note(delivery, []) }.OfType<string>()) is { Length: > 0 } text ? text : null,
            Approved: true, Variables: delivery.Variables);
    }

    /// <summary>Feed mappings approved for each program until the agent locks.</summary>
    readonly NuGetConsent nugetAllowed = new();

    /// <summary>
    /// The NuGet credential plugin, asked by <c>dotnet restore</c>, Visual Studio or Rider. The
    /// program asking is the plugin's parent, never anything the plugin says. Only a source mapped
    /// to a sealed variable gets an answer; any other is left to NuGet's other providers.
    /// </summary>
    async Task<ControlReply> NuGetCredentialAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        if (!Uri.TryCreate(request.Title, UriKind.Absolute, out var uri))
            return new(false, Text.Get("NuGet_BadSource"));
        if (!EnvironmentStore.Exists)
        {
            ClearEnvironmentConsent();
            return new(true, Approved: false);
        }
        if (!IsExpectedHelper(caller, "nuget-plugin-tiresias.exe") || caller.ProcessId is not { } pid || ProgramBehind(pid, "nuget-plugin-tiresias.exe") is not { } program)
            return new(false, Text.Get("Shell_Unrecognised"));
        var policy = await Guard.CheckAsync(program.Program, caller.Image, ct);
        ControlReply Refuse(string why)
        {
            Host.RecordPolicyRefusal("nuget", uri.Host, program.Program, caller.Image, why);
            return new(true, why, Approved: false);
        }
        if (policy.Refusal is { } refused)
            return Refuse(refused);
        if (!host!.Keys.IsUnlocked)
        {
            var (unlocked, message) = await Dispatcher.InvokeAsync(() => UnlockAsync(PromptReason.ProgramAsked(program.Program), interactive: false)).Task.Unwrap();
            if (!unlocked)
                return new(false, message);
        }
        if (host.Keys.Hello is not { } hello)
            return new(false, Text.Get("Environment_Locked"));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        var environment = snapshot.Environment;
        if (nugetAllowed.Match(environment, uri) is not { } source)
        {
            // NuGet carries on with its other providers, often to a bare 401: say why here.
            AppLog.Info($"nuget: no single mapped feed answers for {uri.GetLeftPart(UriPartial.Path)} (asked by {program.Program})");
            return new(true, Approved: false);
        }
        if (environment.Global.FirstOrDefault(v => string.Equals(v.Name, source.Variable, StringComparison.OrdinalIgnoreCase)) is not { } variable)
        {
            host.RecordNuGet(NuGetOutcome.NotSealed, program.Program, program.ProcessId, source.Source, source.Variable);
            return new(true, Text.Format("NuGet_VariableMissing", source.Variable, source.Source), Approved: false);
        }
        if (request.AskAgain)
        {
            host.RecordNuGet(NuGetOutcome.RetryRefused, program.Program, program.ProcessId, source.Source, variable.Name);
            return new(true, Text.Format("NuGet_Refused", source.Variable, source.Source), Approved: false);
        }

        var (outcome, why) = await nugetAllowed.DecideAsync(program.Program, source, policy,
            async () =>
            {
                var sessionCaller = ProcessTree.ResolveCaller(program.ProcessId, program.Program);
                var targetDesc = $"{source.Source} ({source.Variable})";
                var auto = await autoMode!.AdjudicateAsync(sessionCaller, "nuget", AutoRequestKind.NuGet,
                    CredentialDeliveryKind.RawValue, [targetDesc], null, policy.Scope, sessionLocked, host, alerts?.Center, [source.Variable], ct: ct);
                if (auto.Handled)
                    return auto.Answer;
                var human = await consent!.AskNuGetAsync(program.Program, program.ProcessId, source, ct);
                if (human == ConsentAnswer.AllowForSession)
                    autoMode.RememberHumanSession(sessionCaller, "nuget", [targetDesc], null, policy.Scope);
                return human;
            },
            async () =>
            {
                var current = await Guard.CheckAsync(program.Program, caller.Image, ct);
                return host.Keys.Hello == hello ? current : current with { Refusal = Text.Get("Environment_Locked") };
            },
            snapshot.EnsureCurrent);
        if (why is not null)
            return Refuse(why);
        host.RecordNuGet(outcome, program.Program, program.ProcessId, source.Source, variable.Name);
        if (outcome == NuGetOutcome.Denied)
            return new(true, Approved: false);
        return new(true, Approved: true, Username: source.Username, Password: variable.Value);
    }

    /// <summary><c>tir env get</c> approvals for each program and variable until Tiresias locks.</summary>
    readonly PlaceholderConsent placeholdersAllowed = new();

    /// <summary>Placeholders <c>tir env get</c> handed out, revoked when Tiresias locks.</summary>
    readonly HeldPlaceholders heldPlaceholders = new();

    /// <summary>
    /// <c>tir env get NAME</c>: a placeholder for a running program that keeps it (a desktop app's
    /// extension), for a variable delivered as one. The program asking is <c>tir</c>'s parent, never
    /// anything <c>tir</c> says. A variable handed out as its value is refused: this never prints one.
    /// </summary>
    async Task<ControlReply> PlaceholderForAsync(ControlRequest request, PipeClient caller, CancellationToken ct)
    {
        if (request.Names is not [var name])
            return new(false, Text.Get("Get_OneName"));
        if (!IsExpectedHelper(caller, "tir.exe") || caller.ProcessId is not { } pid || ProcessTree.ParentOf(pid) is not { } program)
            return new(false, Text.Get("Shell_Unrecognised"));
        var policy = await Guard.CheckAsync(program.Program, caller.Image, ct);
        ControlReply Refuse(string why)
        {
            Host.RecordPolicyRefusal(PlaceholderActivity.Consumer, PlaceholderActivity.Service, program.Program, caller.Image, why);
            return new(true, why, Approved: false);
        }
        if (policy.Refusal is { } refused)
            return Refuse(refused);
        if (!host!.Keys.IsUnlocked)
        {
            var (unlocked, message) = await Dispatcher.InvokeAsync(() => UnlockAsync(PromptReason.ProgramAsked(program.Program), interactive: false)).Task.Unwrap();
            if (!unlocked)
                return new(false, message);
        }
        if (host.Keys.Hello is not { } hello)
            return new(false, Text.Get("Environment_Locked"));
        var snapshot = await Task.Run(() => EnvironmentStore.ReadForDelivery(hello), ct);
        var endpoint = PlaceholderMinter.Endpoint;
        var (variable, access, notGiven) = PlaceholderRequest.Resolve(snapshot.Environment, request.Directory, name, endpoint);
        if (variable is null || access is null)
        {
            var outcome = notGiven ?? PlaceholderOutcome.NotSealed;
            host.RecordPlaceholder(outcome, program.Program, program.ProcessId, name);
            return new(true, Text.Format(outcome == PlaceholderOutcome.NotSealed ? "Get_NotSealed" : "Get_NotPlaceholder", name), Approved: false);
        }
        var (answer, why) = await placeholdersAllowed.DecideAsync(program.Program, access, policy,
            () => consent!.AskEnvironmentPlaceholderAsync(program.Program, program.ProcessId, access, ct),
            async () =>
            {
                var current = await Guard.CheckAsync(program.Program, caller.Image, ct);
                return host.Keys.Hello == hello ? current : current with { Refusal = Text.Get("Environment_Locked") };
            },
            snapshot.EnsureCurrent);
        if (why is not null)
            return Refuse(why);
        host.RecordPlaceholder(answer, program.Program, program.ProcessId, variable.Name);
        if (answer == PlaceholderOutcome.Denied)
            return new(true, Approved: false);
        DateTimeOffset? expiresAt = null;
        var delivery = await snapshot.DeliverAsync([variable], endpoint,
            async (placeholder, _) =>
            {
                var minted = await PlaceholderMinter.MintAsync(hello, placeholder,
                    $"get:{System.IO.Path.GetFileNameWithoutExtension(program.Program)}", $"{program.Program} ({program.ProcessId})");
                expiresAt = minted.ExpiresAt;
                return minted;
            },
            PlaceholderMinter.RevokeAsync, ct, () => host.Keys.Hello == hello);
        var tokens = EnvironmentDelivery.Placeholders(delivery.Variables.Values).ToArray();
        if (tokens.Length == 0)
            return new(false, Note(delivery, []) ?? Text.Format("Get_NotPlaceholder", name));
        if (!heldPlaceholders.Hold(tokens, () => host.Keys.Hello == hello))
        {
            await PlaceholderMinter.RevokeAsync(tokens);
            return new(false, Text.Get("Environment_Locked"));
        }
        return new(true, Approved: true, Variables: delivery.Variables, ExpiresAt: expiresAt);
    }

    void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        sessionLocked = AlertTriggers.SessionLocked(sessionLocked, e.Reason.ToString());
        // The agent locks its keys itself; open consent dialogs are answered Deny here so none waits behind the lock screen.
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff or SessionSwitchReason.ConsoleDisconnect)
        {
            consent?.DenyAll();
            EndLifetime();
        }
        // A remote session that disconnects keeps its keys, but its clipboard may be redirected: clear it.
        else if (e.Reason is SessionSwitchReason.RemoteDisconnect)
            EndLifetime();
        Dispatcher.BeginInvoke(Refresh);
    }

    void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend)
        {
            consent?.DenyAll();
            EndLifetime();
        }
        Dispatcher.BeginInvoke(Refresh);
    }

    void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        ProblemWindow.Show(e.Exception, "unhandled");
    }

    internal async void Quit()
    {
        // Unsaved secrets are saved, discarded or keep the app running: Shutdown would close the window without asking.
        if (windows.TryGetValue(typeof(StatusWindow), out var status) && !((StatusWindow)status).CanLeavePage())
            return;
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        updates?.Dispose();
        azureCli.Dispose();
        FindingWatch.Stop();
        tray?.Dispose();
        EndLifetime();
        await stop.CancelAsync();
        if (host is not null)
            await host.DisposeAsync();
        if (alerts is not null)
            await alerts.DisposeAsync();
        autoMode?.Dispose();
        consent?.Dispose();
        instance?.ReleaseMutex();
        instance?.Dispose();
#if DEBUG
        Demo.End();
#endif
        Shutdown();
    }
}
