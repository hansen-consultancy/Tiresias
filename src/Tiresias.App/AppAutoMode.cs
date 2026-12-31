using System.Net;
using System.Net.Http;
using System.Text;
using Tiresias.Agent;
using Tiresias.Alerts;
using Tiresias.App.Logic;
using Tiresias.AutoMode;
using Tiresias.Client;
using Tiresias.UserSecrets;
using Tiresias.Vault;

namespace Tiresias.App;

/// <summary>Outcome of autonomous adjudication before falling back to an interactive dialog.</summary>
internal sealed record AutoDecisionResult(bool Handled, ConsentAnswer Answer, string? Note = null);

/// <summary>
/// The app's autonomous-mode and opt-in AI coordinator: opens sealed <c>automode.json</c> at unlock,
/// maintains process-tree <see cref="SessionGrants"/> across child processes and <c>Win+L</c> (when
/// background mode is on), and runs opt-in OpenAI-compatible AI tasks (Consent Guardian, installed-software
/// attack-surface review, and activity/findings anomaly detection).
/// </summary>
internal sealed class AppAutoMode : IDisposable
{
    readonly Lock gate = new();
    IKeyWrapper? openedWith;
    bool sessionBackgroundOverride;

    public AppAutoMode()
    {
        Judge = DemoMode.On
            ? new HttpAutoModeJudge(new DemoJudgeHandler(), TimeProvider.System)
            : new HttpAutoModeJudge();
    }

    sealed class DemoJudgeHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            var reply = body.Contains("untrusted_telemetry_json", StringComparison.Ordinal)
                ? """{"choices":[{"message":{"content":"{\"summary\":\"Demo AI review finished: 1 item worth attention.\",\"findings\":[{\"severity\":\"warning\",\"category\":\"software\",\"subject\":\"Demo Helper\",\"title\":\"Unsigned utility in user folder\",\"evidence\":\"Installed recently without a publisher signature.\",\"recommendation\":\"Verify its origin or uninstall it if unused.\"}]}"}}]}"""
                : """{"choices":[{"message":{"content":"{\"decision\":\"allow_session\",\"risk\":\"low\",\"escalate\":false,\"reason\":\"Demo Guardian approved normal workflow.\"}"}}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(reply, Encoding.UTF8, "application/json"),
            };
        }
    }

    public HttpAutoModeJudge Judge { get; }

    public SessionGrants Grants { get; } = new();

    public AutoModeConfig? Config { get; private set; }

    public bool Opened { get; private set; }

    public event Action? Changed;

    public static AutoModeNarrowing? Narrowing => AppSettings.Load().AutoMode;

    public AutoModeConfig Effective => (Config ?? AutoModeConfig.Off).Effective(Narrowing);

    public bool Paused => Narrowing?.Paused == true;

    /// <summary>Whether <c>Win+L</c> and sleep keep Tiresias unlocked and its continuous lease open.</summary>
    public bool KeepOnSessionLock =>
        (sessionBackgroundOverride && Narrowing?.PauseBackgroundOnLock != true)
        || (Opened && Effective.BackgroundOnLock);

    /// <summary>Marks this unlocked session to stay open across <c>Win+L</c> even without <c>automode.json</c>.</summary>
    public void EnableBackgroundForSession()
    {
        sessionBackgroundOverride = true;
        if (Narrowing is { PauseBackgroundOnLock: true } n)
            SaveNarrowing(n with { PauseBackgroundOnLock = false });
        Changed?.Invoke();
    }

    /// <summary>Opens <c>automode.json</c> on unlock (or reloads it after <c>tir auto set</c>).</summary>
    public void Unlocked(IKeyWrapper hello, bool forceReload = false)
    {
        lock (gate)
        {
            if (!forceReload && ReferenceEquals(openedWith, hello))
                return;
            openedWith = hello;
        }
        try
        {
            var (loaded, _) = AutoModeStore.Open(hello);
            Config = loaded;
            Opened = true;
        }
        catch (Exception e) when (e is InvalidDataException or IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
        {
            AppLog.Error(e, "automode.json not opened, auto-mode is off");
            Config = null;
            Opened = true;
        }
        Changed?.Invoke();
    }

    /// <summary>Called when <see cref="AgentHost"/> actually locks (never on <c>Win+L</c> while background mode is on).</summary>
    public void Locked()
    {
        lock (gate)
            openedWith = null;
        sessionBackgroundOverride = false;
        Grants.Clear();
        Changed?.Invoke();
    }

    /// <summary>Seals <paramref name="config"/> behind Windows Hello and clears any pause.</summary>
    public void Save(AutoModeConfig config, IKeyWrapper hello)
    {
        var (_, version) = AutoModeStore.Open(hello);
        AutoModeStore.Save(config, version, hello);
        SaveNarrowing(null);
        Config = config;
        Opened = true;
        Changed?.Invoke();
    }

    /// <summary>Narrows or resumes auto-mode without Windows Hello.</summary>
    public void SetPaused(bool paused, bool pauseBackground = false)
    {
        SaveNarrowing(paused || pauseBackground ? new AutoModeNarrowing(paused, pauseBackground) : null);
        if (pauseBackground)
            sessionBackgroundOverride = false;
        Changed?.Invoke();
    }

    /// <summary>Runs opt-in AI review of installed software, extensions, global tools and startup entries.</summary>
    public async Task<AiAnalysisReport> AnalyzeInstalledAsync(CancellationToken ct)
    {
        var config = Config ?? AutoModeConfig.Off;
        var input = await Task.Run(() =>
        {
            var now = DateTimeOffset.UtcNow;
            var probe = new MachineProbe();
            var entries = probe.UninstallEntries().ToArray();
            var startup = probe.StartupEntries().ToArray();
            var runs = probe.ProgramRuns(Doctor.RunsAsked(startup, entries, []));
            var uses = probe.CredentialUses().ToArray();
            var programs = Doctor.InstalledPrograms(entries, runs, uses, now);
            var facts = programs.Select(p =>
            {
                bool? signed = null;
                var builtByYou = false;
                if (p.Entry.ProgramFile is { } file)
                {
                    var sig = MachineProbe.Signature(file);
                    signed = sig.Valid;
                    builtByYou = MachineProbe.BuiltByYou(file, sig.Valid, sig.Signer);
                }
                return new SurfaceProgramFact(p.Entry.Name, p.Entry.Version, p.Entry.Publisher, p.Entry.Folder,
                    p.Use, p.LastOpened, p.Entry.InstalledOn, signed, builtByYou, p.Reached);
            }).ToArray();
            return new SurfaceAnalysisInput(facts, probe.Inventory(refresh: false), now);
        }, ct);
        return await Judge.AnalyzeSurfaceAsync(input, config, ct);
    }

    /// <summary>Runs opt-in AI anomaly detection over local activity/audit logs and open security findings.</summary>
    public async Task<AiAnalysisReport> AnalyzeAnomaliesAsync(CancellationToken ct)
    {
        var config = Config ?? AutoModeConfig.Off;
        var input = await Task.Run(async () =>
        {
            var now = DateTimeOffset.UtcNow;
            var history = ActivityLog.ReadAll();
            var activity = history.Entries
                .Where(e => e.Source != ActivitySource.LegacyBroker)
                .Select(e => new ActivityFact(e.Time, e.Source.ToString(), e.Kind, e.Consumer, e.Service, e.Process, e.Reason, e.Method, e.Path, e.Status))
                .ToArray();
            var checks = await Doctor.RunAsync(new MachineProbe());
            return new AnomalyAnalysisInput(activity, checks, now);
        }, ct);
        return await Judge.AnalyzeAnomaliesAsync(input, config, ct);
    }

    /// <summary>Human-readable summary for <c>tir status</c> and <c>tir auto status</c>.</summary>
    public (string Headline, string Detail) DescribeForCli()
    {
        var effective = Effective;
        var raw = Config ?? AutoModeConfig.Off;
        var headline = Paused ? "paused"
            : $"{effective.Mode.ToString().ToLowerInvariant()}, background-on-lock={(KeepOnSessionLock ? "on" : "off")}, surface-ai={(raw.AllowSurfaceAnalysis ? "on" : "off")}, anomaly-ai={(raw.AllowAnomalyAnalysis ? "on" : "off")}";
        var lines = new List<string>
        {
            $"  Background on Win+L: {(KeepOnSessionLock ? "on (continuous 24h auto-renewing lease)" : "off (locks on Win+L)")}",
            $"  Approval mode:       {effective.Mode}{(Paused ? " (paused)" : "")}",
            $"  Raw secret values:   {(effective.AllowRawValues ? "eligible for AI Guardian" : "ask human")}",
            $"  Software AI review:  {(raw.AllowSurfaceAnalysis ? "opted in" : "off (opt-in)")}",
            $"  Anomaly AI review:   {(raw.AllowAnomalyAnalysis ? "opted in" : "off (opt-in)")}",
            $"  Path redaction:      {(raw.RedactUserPaths ? "on (%USERPROFILE%)" : "off (full paths)")}",
            $"  Model routing:       {effective.Routing}",
            $"  Primary endpoint:    {Config?.Primary?.Model ?? "not configured"}",
            $"  Fast endpoint:       {Config?.Fast?.Model ?? "not configured"}",
            $"  Cached grants:       {Grants.Count}",
        };
        return (headline, string.Join(Environment.NewLine, lines));
    }

    /// <summary>
    /// Runs Layer 1 (<see cref="SessionGrants"/>) and opt-in Layer 2 (<see cref="HttpAutoModeJudge"/>).
    /// Returns <c>Handled: false</c> only when an interactive user is at an unlocked screen and must be asked.
    /// </summary>
    public async Task<AutoDecisionResult> AdjudicateAsync(
        SessionCaller caller,
        string domain,
        AutoRequestKind kind,
        CredentialDeliveryKind delivery,
        IReadOnlyList<string> targets,
        string? workspace,
        ReleaseScope scope,
        bool sessionLocked,
        AgentHost host,
        AlertCenter? alerts,
        IReadOnlyList<string>? alertNames,
        IReadOnlyList<string>? commandLine = null,
        string? purpose = null,
        CancellationToken ct = default)
    {
        Grants.Prune(ProcessTree.IsRunning);
        var now = DateTimeOffset.UtcNow;
        var effective = Effective;
        var requireExactCommand = effective.Mode == AutoModeLevel.Guardian && AutoModePlanner.RequiresExactCommandCache(commandLine);

        if (Grants.IsAllowed(caller, domain, targets, workspace, now, scope, commandLine, requireExactCommand))
        {
            host.RecordAutoMode(true, domain, SummarizeTargets(targets), caller.Program, "session", "matched active session grant");
            return new(true, ConsentAnswer.AllowOnce, "session grant");
        }

        if (effective.Mode == AutoModeLevel.Guardian)
        {
            var request = new AutoModeRequest(
                kind,
                delivery,
                caller.Program,
                caller.Chain,
                workspace,
                targets,
                commandLine,
                purpose,
                sessionLocked);
            var verdict = await Judge.JudgeAsync(request, effective, ct);
            if (verdict.Decision is AutoDecision.AllowForSession or AutoDecision.AllowOnce)
            {
                host.RecordAutoMode(true, domain, SummarizeTargets(targets), caller.Program, verdict.Tier, verdict.Reason);
                if (verdict.Decision == AutoDecision.AllowForSession)
                    Grants.Remember(caller, domain, targets, workspace, now + SessionGrants.DefaultLifetime, scope, commandLine);
                return new(true,
                    verdict.Decision == AutoDecision.AllowForSession ? ConsentAnswer.AllowForSession : ConsentAnswer.AllowOnce,
                    $"Guardian [{verdict.Tier}]: {verdict.Reason}");
            }
            if (verdict.Decision == AutoDecision.Deny)
            {
                App.Refusals.Pulse(ct);
                host.RecordAutoMode(false, domain, SummarizeTargets(targets), caller.Program, verdict.Tier, verdict.Reason);
                if (sessionLocked)
                    RaiseLockedAlert(alerts, caller, alertNames, now);
                return new(true, ConsentAnswer.Deny, $"Guardian [{verdict.Tier}]: {verdict.Reason}");
            }
        }

        if (sessionLocked)
        {
            App.Refusals.Pulse(ct);
            host.RecordAutoMode(false, domain, SummarizeTargets(targets), caller.Program, "locked", "workstation screen is locked and request needed human review");
            RaiseLockedAlert(alerts, caller, alertNames, now);
            return new(true, ConsentAnswer.Deny, Text.Get("AutoMode_LockedWhileAway"));
        }

        return new(false, ConsentAnswer.Deny);
    }

    public void RememberHumanSession(SessionCaller caller, string domain, IReadOnlyList<string> targets, string? workspace, ReleaseScope scope) =>
        Grants.Remember(caller, domain, targets, workspace, DateTimeOffset.UtcNow + SessionGrants.DefaultLifetime, scope, commandLine: null);

    static void RaiseLockedAlert(AlertCenter? alerts, SessionCaller caller, IReadOnlyList<string>? names, DateTimeOffset now) =>
        alerts?.Raise(AlertSources.Asked(AlertKind.ConsentWhileLocked, caller.Program, caller.ProcessId, names, [.. caller.Chain.Skip(1)], now));

    static string SummarizeTargets(IReadOnlyList<string> targets) =>
        targets.Count == 0 ? "none" : targets.Count <= 3 ? string.Join(", ", targets) : $"{string.Join(", ", targets.Take(3))} (+{targets.Count - 3})";

    static void SaveNarrowing(AutoModeNarrowing? narrowing) =>
        (AppSettings.Load() with { AutoMode = narrowing }).Save();

    public void Dispose() => Judge.Dispose();
}
