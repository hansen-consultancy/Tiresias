using Tiresias.AdminTier;
using Tiresias.Audit;
using Tiresias.Client;
using Tiresias.Vault;
using Tiresias.EnvironmentVariables;
using Tiresias.Protocol;
using Tiresias.UserSecrets;

namespace Tiresias.Agent;

/// <summary>
/// The agent of one user session: the unlocked keys, the user-secrets pipe and the lease keeper,
/// started and stopped together. <c>tir agent</c> hosts one in a terminal, the tray app in the
/// background; the consent prompt is the only thing they supply differently. In solo mode it also
/// hosts the broker (<see cref="SoloBroker"/>).
/// </summary>
public sealed class AgentHost : IAsyncDisposable
{
    readonly CancellationTokenSource stop = new();
    readonly LeaseKeeper keeper = new();
    readonly SoloBroker solo = new();
    readonly DecoyWatch decoys = new();
    readonly AuditLog activity;
    readonly List<Task> running = [];
    readonly SemaphoreSlim soloGate = new(1, 1);
    readonly SemaphoreSlim leaseGate = new(1, 1);
    FileSystemWatcher? vaultWatcher;
    BrokerServiceState? soloService;
    Dictionary<string, int> vaultVersions = [];

    public AgentHost(IUserSecretsConsentPrompt prompt, Func<string?, CancellationToken, Task<ReleasePolicy>>? checkProgram = null)
    {
        System.IO.Directory.CreateDirectory(KeyringStore.Directory);
        activity = new AuditLog(ActivityPath, TimeProvider.System);
        UserSecrets = new UserSecretsService(UserSecretsFiles.Root, Keys, prompt, TimeProvider.System, activity, new BrokerSecretReferences(Keys),
            checkProgram ?? AdminProgramBlocks.CheckAsync, new EnvironmentFile(EnvironmentStore.FilePath));
        UserSecrets.Log += Say;
        keeper.Log += Say;
        keeper.Locked += reason => Lock(reason);
        keeper.RenewLease = RenewBackgroundLeaseAsync;
        solo.Log += Say;
        solo.SecretsUnleased = SealIntoLeaseAsync;
        solo.Audited += (record, at) => BrokerAudited?.Invoke(record, at);
        decoys.Log += Say;
        decoys.Touched += OnDecoyTouched;
    }

    void OnDecoyTouched(DecoyTouch touch)
    {
        activity.Append(touch.Record());
        Say(touch.Hit.Use == Decoys.DecoyUse.Read
            ? $"Decoy file opened: {touch.Sentence}{(touch.Routine is { } routine ? $" (routine: {routine})" : "")}."
            : $"Decoy used: {touch.Sentence}.");
        DecoyTouched?.Invoke(touch);
    }

    /// <summary>
    /// The service owns incident history and enforces its blocks even when the desktop is closed.
    /// The position here belongs to this running agent. Restarting resumes at the last explicit review.
    /// </summary>
    async Task FollowAdminTierAsync(CancellationToken ct)
    {
        long after = 0;
        while (!ct.IsCancellationRequested)
        {
            if (await AdminIncidents.WaitAsync(after, ct) is not { } page)
            {
                await Task.Delay(TimeSpan.FromSeconds(30), ct);
                continue;
            }
            // A routine opener's read is kept as evidence and raises nothing.
            if (page.Events.Any(e => e.Routine is null))
            {
                Say("The admin service has decoy incidents awaiting review. See Service incidents in Activity.");
                ServiceIncidentsReceived?.Invoke(page.Events);
            }
            after = page.LastId;
        }
    }

    /// <summary>The agent's own decisions (user secrets), beside the broker's audit log.</summary>
    public static string RecoveryActivityPath => Path.Combine(KeyringStore.Directory, "recovery-activity.jsonl");

    public static string ActivityPath => Path.Combine(KeyringStore.Directory, "activity.jsonl");

    public AgentKeys Keys { get; } = new();

    /// <summary>Records the answer to a request for sealed environment variables in the activity log: the names, never a value.</summary>
    public void RecordEnvironment(bool allowed, string program, IEnumerable<string> names, string? process, IReadOnlyList<string>? commandLine = null) =>
        activity.Append(EnvironmentActivity.Record(allowed, program, names, process, commandLine));

    /// <summary>Records how a NuGet credential request for a mapped feed was answered: program, feed and variable, never the token.</summary>
    public void RecordNuGet(NuGetOutcome outcome, string program, int processId, string source, string variable) =>
        activity.Append(NuGetActivity.Record(outcome, program, processId, source, variable));

    /// <summary>Records how a <c>tir env get</c> request was answered: program and variable, never the placeholder.</summary>
    public void RecordPlaceholder(PlaceholderOutcome outcome, string program, int processId, string variable) =>
        activity.Append(PlaceholderActivity.Record(outcome, program, processId, variable));

    public void RecordPolicyRefusal(string consumer, string service, string? program, string? peer, string reason) =>
        activity.Append(new(AuditKind.Deny, Consumer: consumer, Service: service, Process: program,
            Reason: string.Equals(program, peer, StringComparison.OrdinalIgnoreCase) ? reason : $"{reason} Pipe client: {peer ?? "unidentified"}."));

    /// <summary>
    /// Records "This wasn't me" in the activity log: what was asked, the program and the processes
    /// that started it (nearest first), and whether it is now blocked. Never a value.
    /// </summary>
    public void RecordIncident(string asked, string? process, IEnumerable<string> parents, bool blocked, bool frozen = false) =>
        activity.Append(new(AuditKind.Deny, Consumer: "incident", Service: asked, Process: process,
            Reason: $"This wasn't me: locked{(blocked ? ", program blocked" : "")}{(frozen ? ", frozen by the admin tier" : "")}; started by {(parents.Any() ? string.Join(" < ", parents) : "unknown")}"));

    /// <summary>Records an auto-mode decision (session cache hit or Guardian verdict) in the activity log. Never a secret value.</summary>
    public void RecordAutoMode(bool allowed, string consumer, string target, string? process, string tier, string reason) =>
        activity.Append(new(allowed ? AuditKind.Allow : AuditKind.Deny, Consumer: consumer, Service: target, Process: process,
            Reason: $"auto-mode [{tier}]: {reason}"));

    /// <summary>Whether workstation lock (<c>Win+L</c>) and sleep leave Tiresias unlocked and renew continuous leases.</summary>
    public Func<bool>? KeepOnSessionLock
    {
        get => keeper.KeepOnSessionLock;
        set => keeper.KeepOnSessionLock = value;
    }

    /// <summary>
    /// Invoked right after Windows Hello unlocks <see cref="Keys"/> and before the broker lease opens,
    /// so sealed settings (<c>automode.json</c>, <c>alerts.json</c>) are loaded before deciding lease terms.
    /// </summary>
    public Action<HelloKeyWrapper>? KeysUnlocked { get; set; }

    public UserSecretsService UserSecrets { get; }

    /// <summary>One line per event, for a log view or the terminal. Never a value.</summary>
    public event Action<string>? Log;

    /// <summary>Unlocked or locked, the lease opened or ended.</summary>
    public event Action? StateChanged;

    /// <summary>
    /// A lock was asked for, by the user or by the workstation locking, sleeping or logging off, or the
    /// lease ended; raised even when the keys were already locked, with the reason as the log gives it.
    /// On the thread that locked, which a session event holds up: a handler must return at once.
    /// </summary>
    public event Action<string>? LockRequested;

    /// <summary>
    /// A decoy credential was used, after it is in the activity log. Raised on a pool thread; the
    /// app blocks the program and raises a finding, <c>tir agent</c> only prints it.
    /// </summary>
    public event Action<DecoyTouch>? DecoyTouched;

    /// <summary>
    /// Solo mode: a record the broker wrote to its audit log. From the broker this agent hosts, on the broker's
    /// thread; from the Windows service, what its journal gained since the last look, on a pool thread. A handler must not throw.
    /// </summary>
    public event Action<AuditRecord, DateTimeOffset>? BrokerAudited;

    /// <summary>
    /// Decoy incidents the admin service recorded, a page at a time. After a restart the first pages
    /// repeat those not yet reviewed.
    /// </summary>
    public event Action<IReadOnlyList<AdminEvent>>? ServiceIncidentsReceived;

    /// <summary>Whether the decoys' listeners are up (decoys are placed and their ports were free).</summary>
    public bool DecoysListening => decoys.Listening;

    /// <summary>Solo mode: whether the broker is up, in this agent or as the Windows service.</summary>
    public bool SoloBrokerRunning => solo.Running || vaultWatcher is not null && SoloBrokerProblem is null;

    /// <summary>Solo mode: why the broker could not start, until it does.</summary>
    public string? SoloBrokerProblem { get; private set; }

    /// <summary>Starts the user-secrets pipe, the lease keeper and, in solo mode, the broker.</summary>
    /// <exception cref="IOException">Another agent (the app, or <c>tir agent</c>) already runs in this session.</exception>
    public async Task StartAsync()
    {
        var server = new AgentPipeServer<AgentRequest, AgentReply, PipeClient>(AgentWire.PipeName, HandleUserSecretsAsync, PipeCaller.Client);
        server.ConnectionFailed += e => Say($"A user-secrets request failed: {e.Message}");
        var serving = server.RunAsync(stop.Token);
        if (serving.IsFaulted)
            await serving;
        running.Add(serving);
        running.Add(keeper.RunAsync(stop.Token));
        decoys.Start();
        running.Add(FollowAdminTierAsync(stop.Token));
        await StartSoloBrokerAsync();
        running.Add(FollowBrokerServiceAsync(stop.Token));
        running.Add(FollowBrokerJournalAsync(stop.Token));
    }

    /// <summary>The service's broker writes its own audit log; this reads it every 30 seconds so its records reach <see cref="BrokerAudited"/> too.</summary>
    async Task FollowBrokerJournalAsync(CancellationToken ct)
    {
        var tail = new AuditTail();
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                if (KeyringStore.Tenant is not { Solo: true } || soloService is null or BrokerServiceState.NotInstalled or BrokerServiceState.Stopped)
                    continue;
                IReadOnlyList<string>? journal;
                try
                {
                    journal = await BrokerService.ReadJournalAsync().WaitAsync(ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    // An unreachable, slow or half-installed service is the status's and the doctor's to report; look again next time.
                    continue;
                }
                if (journal is not null)
                    foreach (var (record, at) in tail.Next(journal))
                        BrokerAudited?.Invoke(record, at);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>
    /// The service can be installed, stopped or removed while this agent runs unlocked all day: each check that finds
    /// it changed starts the solo broker over, so the status and the vault watcher never describe a broker that is gone.
    /// </summary>
    async Task FollowBrokerServiceAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
                if (KeyringStore.Tenant is { Solo: true } && BrokerService.State() != soloService)
                    await StartSoloBrokerAsync();
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>Answers the request, then links its id to the asking program's project, off the pipe's path.</summary>
    async Task<AgentReply> HandleUserSecretsAsync(AgentRequest request, PipeClient caller, CancellationToken ct)
    {
        var reply = await UserSecrets.HandleAsync(request, caller.Image, ct, caller.ProcessId);
        if (request.Op == AgentRequest.LoadUserSecrets)
            _ = Task.Run(() => ProjectIndexStore.LinkFromCaller(caller.Image, request.UserSecretsId), CancellationToken.None);
        return reply;
    }

    /// <summary>Starts the solo broker when this device uses one and it isn't up; a failure is kept in <see cref="SoloBrokerProblem"/>, not thrown.</summary>
    async Task StartSoloBrokerAsync()
    {
        await soloGate.WaitAsync();
        try
        {
            await StartSoloBrokerLockedAsync();
        }
        finally
        {
            soloGate.Release();
        }
    }

    async Task StartSoloBrokerLockedAsync()
    {
        if (KeyringStore.Tenant is not { Solo: true } tenant)
            return;
        var service = BrokerService.State();
        if (soloService is { } was && was != service)
            Say(service == BrokerServiceState.NotInstalled
                ? "The Tiresias service was removed: the solo broker runs in this app again. Unlock to open its lease."
                : $"The Tiresias service is {service.ToString().ToLowerInvariant()}.");
        soloService = service;
        if (service is not BrokerServiceState.NotInstalled)
        {
            SoloBrokerProblem = service == BrokerServiceState.Stopped
                ? "The Tiresias service is stopped: start it in Windows Services, or run tir solo service install again."
                : null;
            WatchVault(tenant.VaultPath);
            StateChanged?.Invoke();
            return;
        }
        vaultWatcher?.Dispose();
        vaultWatcher = null;
        try
        {
            await solo.StartAsync();
            SoloBrokerProblem = null;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // The broker refuses to start on a trust chain or vault it can't verify; say so rather than crash the agent.
            SoloBrokerProblem = e is IOException ? e.Message : $"The solo broker could not start: {e.Message}";
            Say(SoloBrokerProblem);
        }
        StateChanged?.Invoke();
    }

    /// <summary>
    /// The Windows Hello prompt, then the broker lease when this device is enrolled. User secrets
    /// open from here on; the lease failing does not undo that, and the result says why.
    /// </summary>
    /// <param name="continuous">Open a 24-hour continuous background lease instead of a workday lease.</param>
    public async Task<UnlockResult?> UnlockAsync(bool continuous = false)
    {
        await Task.Run(() => UnlockActivity.Run(() => Keys.Unlock(), activity));
        if (Keys.Hello is { } unlockedHello)
            KeysUnlocked?.Invoke(unlockedHello);
        StateChanged?.Invoke();
        if (KeyringStore.Broker is null)
            return null;
        await leaseGate.WaitAsync();
        try
        {
            if (Keys.Hello is not { } hello)
                return new(false, "Tiresias was locked while opening the lease.", [], [], []);
            await StartSoloBrokerAsync();
            if (SoloBrokerProblem is { } problem)
                return new(false, problem, [], [], []);
            var useContinuous = continuous || KeepOnSessionLock?.Invoke() == true;
            var result = await LeaseControl.UnlockAsync(hello, continuous: useContinuous);
            Say(result.Message);
            foreach (var note in result.Notes)
                Say(note);
            StateChanged?.Invoke();
            return result;
        }
        finally
        {
            leaseGate.Release();
        }
    }

    /// <summary>Upgrades or renews the open lease into a continuous 24-hour lease while already unlocked, with no prompt.</summary>
    public async Task<bool> EnsureContinuousLeaseAsync()
    {
        if (Keys.Hello is not { } hello || KeyringStore.Broker is null)
            return false;
        return await RenewBackgroundLeaseCoreAsync(hello);
    }

    async Task<bool> RenewBackgroundLeaseAsync() =>
        Keys.Hello is { } hello && KeyringStore.Broker is not null && await RenewBackgroundLeaseCoreAsync(hello);

    async Task<bool> RenewBackgroundLeaseCoreAsync(HelloKeyWrapper hello)
    {
        await leaseGate.WaitAsync();
        try
        {
            if (Keys.Hello != hello)
                return false;
            await StartSoloBrokerAsync();
            if (SoloBrokerProblem is not null)
                return false;
            var result = await LeaseControl.UnlockAsync(hello, continuous: true);
            if (!result.Ok)
            {
                Say($"Background lease renewal refused: {result.Message}");
                return false;
            }
            Say($"Background lease renewed: {result.Message}");
            StateChanged?.Invoke();
            return true;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or InvalidDataException
            or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
        {
            Say($"Background lease renewal failed: {e.Message}");
            return false;
        }
        finally
        {
            leaseGate.Release();
        }
    }

    /// <summary>
    /// With the broker in the Windows service, which can't call back into this process: seals each
    /// secret whose version changed on disk into the open lease, as the in-app broker asks for
    /// through <see cref="SoloBroker.SecretsUnleased"/>. The service reloads the vault before it
    /// handles the seal.
    /// </summary>
    void WatchVault(string vaultPath)
    {
        if (vaultWatcher is not null)
            return;
        vaultVersions = Versions(vaultPath);
        var full = Path.GetFullPath(vaultPath);
        vaultWatcher = new FileSystemWatcher(Path.GetDirectoryName(full)!, Path.GetFileName(full)) { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName };
        FileSystemEventHandler changed = (_, _) => _ = Task.Run(async () =>
        {
            await Task.Delay(300);
            var now = Versions(vaultPath);
            var slugs = now.Where(v => !vaultVersions.TryGetValue(v.Key, out var was) || was != v.Value).Select(v => v.Key).ToArray();
            vaultVersions = now;
            if (slugs.Length > 0)
                await SealIntoLeaseAsync(slugs);
        });
        vaultWatcher.Changed += changed;
        vaultWatcher.Created += changed;
        vaultWatcher.Renamed += (s, e) => changed(s, e);
        vaultWatcher.EnableRaisingEvents = true;
    }

    static Dictionary<string, int> Versions(string vaultPath)
    {
        try
        {
            return VaultFile.Load(vaultPath).Secrets.ToDictionary(s => s.Slug, s => s.Version);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            return [];
        }
    }

    /// <summary>Solo mode: seals secrets added to the vault since the unlock into the open lease, when unlocked; locked, the next unlock seals them.</summary>
    async Task SealIntoLeaseAsync(IReadOnlyList<string> slugs)
    {
        if (Keys.Hello is not { } hello)
            return;
        await leaseGate.WaitAsync();
        try
        {
            if (Keys.Hello != hello)
                return;
            if (await LeaseControl.SealIntoOpenLeaseAsync(hello, slugs) is { Length: > 0 } message)
                Say(message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException or InvalidDataException or System.Text.Json.JsonException
            or InvalidOperationException or System.Security.Cryptography.CryptographicException)
        {
            Say($"Couldn't add {string.Join(", ", slugs)} to the lease ({e.Message}). Lock and unlock to use them.");
        }
        finally
        {
            leaseGate.Release();
        }
    }

    /// <summary>Forgets the keys and every session consent, and ends the lease when there is one.</summary>
    public async Task LockAsync()
    {
        Lock("locked by you");
        if (KeyringStore.Lease is null || KeyringStore.Broker is null)
            return;
        await leaseGate.WaitAsync();
        try
        {
            if (await LeaseControl.LockAsync() is { } refused)
                Say($"The broker refused to end the lease ({refused}); it ends when its heartbeat times out.");
        }
        catch (HttpRequestException e)
        {
            Say($"Could not reach the broker to end the lease ({e.Message}); it ends when its heartbeat times out.");
        }
        finally
        {
            leaseGate.Release();
        }
        StateChanged?.Invoke();
    }

    void Lock(string reason)
    {
        var wasUnlocked = Keys.IsUnlocked;
        Keys.Lock();
        UserSecrets.Lock();
        if (wasUnlocked)
            Say($"Locked: {reason}.");
        LockRequested?.Invoke(reason);
        StateChanged?.Invoke();
    }

    void Say(string message) => Log?.Invoke(message);

    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync();
        try
        {
            await Task.WhenAll(running);
        }
        catch (Exception e) when (e is OperationCanceledException or IOException)
        {
        }
        await solo.DisposeAsync();
        vaultWatcher?.Dispose();
        soloGate.Dispose();
        leaseGate.Dispose();
        decoys.Dispose();
        Keys.Dispose();
        UserSecrets.Dispose();
        keeper.Dispose();
        activity.Dispose();
        stop.Dispose();
    }
}
