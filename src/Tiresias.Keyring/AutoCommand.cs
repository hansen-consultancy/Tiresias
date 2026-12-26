using System.Text;
using Tiresias.Agent;
using Tiresias.Audit;
using Tiresias.AutoMode;
using Tiresias.Client;

namespace Tiresias.Keyring;

/// <summary>
/// <c>tir auto</c>: inspect, configure, test, pause, resume, and run opt-in AI security analysis
/// (installed software attack-surface review and activity/findings anomaly detection) against any
/// OpenAI-compatible <c>/v1/chat/completions</c> endpoint.
/// </summary>
static class AutoCommand
{
    public static async Task<int> RunAsync(CommandLine args) => args.At(1) switch
    {
        null or "status" => await StatusAsync(),
        "set" => await SetAsync(args),
        "test" => await TestAsync(),
        "analyze" => await AnalyzeAsync(args),
        "pause" => await PauseAsync(paused: true, pauseBackground: args.Flag("--lock-on-screen-lock")),
        "resume" => await PauseAsync(paused: false, pauseBackground: false),
        _ => throw new UsageException("tir auto takes status, set, test, analyze, pause or resume."),
    };

    static async Task<int> StatusAsync()
    {
        if (await AppLink.TryAsync(new(ControlRequest.AutoStatus)) is { Ok: true } reply)
        {
            Console.WriteLine(reply.State ?? "off");
            if (reply.Message is { Length: > 0 } detail)
                Console.WriteLine(detail);
            return 0;
        }
        Console.WriteLine($"Sealed config: {(AutoModeStore.IsSealed ? $"present ({AutoModeStore.FilePath}; start Tiresias and unlock to load)" : "not configured (all AI features off by default)")}");
        return 0;
    }

    static async Task<int> PauseAsync(bool paused, bool pauseBackground)
    {
        var reply = await AppLink.TryAsync(new(ControlRequest.AutoPause, AskAgain: paused, Background: pauseBackground));
        if (reply is { Ok: true })
        {
            Console.WriteLine(reply.Message ?? (paused ? "Auto-mode paused." : "Auto-mode resumed."));
            return 0;
        }
        Console.Error.WriteLine(reply?.Message ?? "The Tiresias app isn't running. Start it first, or run tir lock to revoke the lease.");
        return 1;
    }

    static async Task<int> SetAsync(CommandLine args)
    {
        using var hello = HelloKeyWrapper.Open(create: false);
        var (existing, version) = AutoModeStore.Open(hello);
        var current = existing ?? AutoModeConfig.Off;

        var background = ParseBool(args.Option("--background"), "--background") ?? current.BackgroundOnLock;
        var rawValues = ParseBool(args.Option("--raw-values"), "--raw-values") ?? current.AllowRawValues;
        var surfaceAi = ParseBool(args.Option("--surface-ai"), "--surface-ai") ?? current.AllowSurfaceAnalysis;
        var anomalyAi = ParseBool(args.Option("--anomaly-ai"), "--anomaly-ai") ?? current.AllowAnomalyAnalysis;
        var redactPaths = ParseBool(args.Option("--redact-paths"), "--redact-paths") ?? current.RedactUserPaths;
        var mode = args.Option("--mode") is { } m
            ? m.ToLowerInvariant() switch
            {
                "off" => AutoModeLevel.Off,
                "session" or "session-memory" => AutoModeLevel.SessionMemory,
                "guardian" or "llm" or "ai" or "auto" => AutoModeLevel.Guardian,
                _ => throw new UsageException("--mode takes off, session or guardian."),
            }
            : current.Mode;
        var routing = args.Option("--routing") is { } r
            ? AutoModeConfig.ParseRouting(r)
            : current.Routing;

        var clearPrimary = args.Flag("--clear-primary") || args.Flag("--clear-cluster");
        var clearFast = args.Flag("--clear-fast") || args.Flag("--clear-local");

        var primary = clearPrimary ? null : BuildEndpoint("primary", current.Primary,
            args.Option("--primary-url") ?? args.Option("--cluster-url"),
            args.Option("--primary-model") ?? args.Option("--cluster-model"),
            args.Flag("--primary-key") || args.Flag("--cluster-key"),
            args.Flag("--primary-key-stdin") || args.Flag("--cluster-key-stdin"),
            args.Option("--primary-timeout") ?? args.Option("--cluster-timeout"),
            defaultTimeout: 20);
        var fast = clearFast ? null : BuildEndpoint("fast", current.Fast,
            args.Option("--fast-url") ?? args.Option("--local-url"),
            args.Option("--fast-model") ?? args.Option("--local-model"),
            args.Flag("--fast-key") || args.Flag("--local-key"),
            args.Flag("--fast-key-stdin") || args.Flag("--local-key-stdin"),
            args.Option("--fast-timeout") ?? args.Option("--local-timeout"),
            defaultTimeout: 10);

        var updated = new AutoModeConfig(background, mode, rawValues, routing, primary, fast, surfaceAi, anomalyAi, redactPaths);
        if (updated.AnyAiEnabled && !updated.HasAnyEndpoint)
            throw new UsageException("An AI feature is enabled, so configure at least one OpenAI-compatible endpoint (--primary-url <url> --primary-model <model>).");

        AutoModeStore.Save(updated, version, hello);
        Console.WriteLine($"Saved sealed configuration: {updated}.");

        await AppLink.TryAsync(new(ControlRequest.AutoPause, AskAgain: false, Background: false));
        if (await AppLink.TryAsync(new(ControlRequest.AutoStatus, AskAgain: true)) is { Ok: true, Message: { } note })
            Console.WriteLine(note);
        return 0;
    }

    static AutoModeEndpoint? BuildEndpoint(string tier, AutoModeEndpoint? current, string? urlText, string? modelText,
        bool promptKey, bool stdinKey, string? timeoutText, int defaultTimeout)
    {
        if (urlText is null && modelText is null && !promptKey && !stdinKey && timeoutText is null)
            return current;

        var finalUrlText = urlText ?? current?.Url.OriginalString
            ?? throw new UsageException($"Specify --{tier}-url when configuring the {tier} endpoint.");
        if (AutoModeRules.CheckUrl(finalUrlText, out var url) is var urlProblem and not AutoEndpointProblem.None)
            throw new UsageException($"Invalid --{tier}-url ({urlProblem}): use https:// (or http://127.0.0.1 for a local server).");

        var model = modelText ?? current?.Model
            ?? throw new UsageException($"Specify --{tier}-model when configuring the {tier} endpoint.");
        if (AutoModeRules.CheckModel(model) != AutoEndpointProblem.None)
            throw new UsageException($"Invalid --{tier}-model.");

        var timeout = timeoutText is null ? (current?.TimeoutSeconds ?? defaultTimeout)
            : int.TryParse(timeoutText, out var parsed) ? parsed
            : throw new UsageException($"--{tier}-timeout takes whole seconds ({AutoModeRules.MinTimeoutSeconds}-{AutoModeRules.MaxTimeoutSeconds}).");
        if (AutoModeRules.CheckTimeout(timeout) != AutoEndpointProblem.None)
            throw new UsageException($"--{tier}-timeout must be between {AutoModeRules.MinTimeoutSeconds} and {AutoModeRules.MaxTimeoutSeconds} seconds.");

        var apiKey = current?.ApiKey;
        if (promptKey || stdinKey)
        {
            var bytes = stdinKey ? Terminal.ReadStdin() : Terminal.ReadHidden($"API key for {tier} ({model}) (leave empty for none): ");
            try
            {
                var typed = Encoding.UTF8.GetString(bytes).Trim();
                apiKey = typed.Length == 0 ? null : typed;
            }
            finally
            {
                Array.Clear(bytes);
            }
            if (AutoModeRules.CheckToken(apiKey) != AutoEndpointProblem.None)
                throw new UsageException($"Invalid API key for {tier}: must be 1 to 256 visible ASCII characters.");
        }

        return new AutoModeEndpoint(tier, url!, model, apiKey, current?.Headers, timeout);
    }

    static bool? ParseBool(string? value, string flag) => value?.Trim().ToLowerInvariant() switch
    {
        null => null,
        "on" or "true" or "yes" or "1" => true,
        "off" or "false" or "no" or "0" => false,
        _ => throw new UsageException($"{flag} takes on or off."),
    };

    static async Task<int> TestAsync()
    {
        using var hello = HelloKeyWrapper.Open(create: false);
        var (config, _) = AutoModeStore.Open(hello);
        if (config is null || !config.HasAnyEndpoint)
        {
            Console.Error.WriteLine("No OpenAI-compatible AI endpoints are configured yet. Opt in with tir auto set --primary-url ... --primary-model ... (or in Tiresias > About).");
            return 1;
        }

        using var judge = new HttpAutoModeJudge();
        var failed = false;
        foreach (var endpoint in new[] { config.Primary, config.Fast }.OfType<AutoModeEndpoint>())
        {
            Console.Write($"Testing {endpoint.Tier} ({endpoint.Model})... ");
            var check = await judge.TestEndpointAsync(endpoint, CancellationToken.None);
            Console.WriteLine($"{(check.Ok ? "OK" : "FAILED")} in {check.Elapsed.TotalMilliseconds:0} ms{(check.StatusCode is { } code ? $" (HTTP {code})" : "")}: {check.Summary}");
            failed |= !check.Ok;
        }
        return failed ? 1 : 0;
    }

    static async Task<int> AnalyzeAsync(CommandLine args)
    {
        var scope = (args.At(2) ?? "all").ToLowerInvariant();
        if (scope is not ("surface" or "activity" or "findings" or "all"))
            throw new UsageException("tir auto analyze takes surface, activity, findings or all.");

        using var hello = HelloKeyWrapper.Open(create: false);
        var (config, _) = AutoModeStore.Open(hello);
        if (config is null || !config.HasAnyEndpoint)
        {
            Console.Error.WriteLine("AI analysis is opt-in and no OpenAI-compatible endpoint is configured yet.");
            Console.Error.WriteLine("Configure one first: tir auto set --primary-url https://... --primary-model <model> --surface-ai on --anomaly-ai on");
            return 1;
        }

        var runSurface = scope is "surface" or "all";
        var runAnomalies = scope is "activity" or "findings" or "all";
        if (scope == "all" && !config.AllowSurfaceAnalysis && !config.AllowAnomalyAnalysis)
        {
            Console.Error.WriteLine("Both --surface-ai and --anomaly-ai are currently off (opt-in). Enable one or both with: tir auto set --surface-ai on --anomaly-ai on");
            return 1;
        }
        if (scope == "surface" && !config.AllowSurfaceAnalysis)
        {
            Console.Error.WriteLine("Installed-software AI analysis is off by default. Opt in with: tir auto set --surface-ai on");
            return 1;
        }
        if (scope is "activity" or "findings" && !config.AllowAnomalyAnalysis)
        {
            Console.Error.WriteLine("Activity and findings AI anomaly detection is off by default. Opt in with: tir auto set --anomaly-ai on");
            return 1;
        }

        using var judge = new HttpAutoModeJudge();
        var now = DateTimeOffset.UtcNow;
        var probe = new MachineProbe();

        if (runSurface && config.AllowSurfaceAnalysis)
        {
            Console.WriteLine("Scanning installed software, extensions, global tools and startup entries...");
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
            var inventory = probe.Inventory(refresh: false);
            var report = await judge.AnalyzeSurfaceAsync(new(facts, inventory, now), config, CancellationToken.None);
            PrintReport("Installed Software & Attack-Surface Review", report);
        }

        if (runAnomalies && config.AllowAnomalyAnalysis)
        {
            Console.WriteLine("Correlating local activity/audit logs and open security findings...");
            var checks = await Doctor.RunAsync(probe);
            var activity = ReadCliActivityFacts();
            var report = await judge.AnalyzeAnomaliesAsync(new(activity, checks, now), config, CancellationToken.None);
            PrintReport("Activity & Findings Anomaly Detection", report);
        }

        return 0;
    }

    static IReadOnlyList<ActivityFact> ReadCliActivityFacts()
    {
        var facts = new List<ActivityFact>();
        void AppendFile(string path, string source)
        {
            if (!File.Exists(path))
                return;
            foreach (var line in File.ReadLines(path))
            {
                try
                {
                    using var doc = System.Text.Json.JsonDocument.Parse(line);
                    var r = doc.RootElement;
                    if (!r.TryGetProperty("time", out var t) || !t.TryGetDateTimeOffset(out var time)
                        || !r.TryGetProperty("kind", out var k) || !Enum.TryParse<AuditKind>(k.GetString(), true, out var kind))
                        continue;
                    string? Str(string name) => r.TryGetProperty(name, out var p) && p.ValueKind == System.Text.Json.JsonValueKind.String ? p.GetString() : null;
                    int? Int(string name) => r.TryGetProperty(name, out var p) && p.ValueKind == System.Text.Json.JsonValueKind.Number && p.TryGetInt32(out var v) ? v : null;
                    facts.Add(new(time, source, kind, Str("consumer"), Str("service"), Str("process"), Str("reason"), Str("method"), Str("path"), Int("status")));
                }
                catch (System.Text.Json.JsonException)
                {
                }
            }
        }
        AppendFile(AgentHost.ActivityPath, "agent");
        AppendFile(SoloBroker.AuditPath, "broker");
        return facts;
    }

    static void PrintReport(string heading, AiAnalysisReport report)
    {
        Console.WriteLine();
        Console.WriteLine($"=== {heading} [{report.ModelUsed}, {report.Elapsed.TotalMilliseconds:0} ms] ===");
        Console.WriteLine(report.Summary);
        if (report.DeterministicSignals.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("Statistical signals:");
            foreach (var signal in report.DeterministicSignals)
                Console.WriteLine($"  - {signal}");
        }
        Console.WriteLine();
        if (report.Findings.Count == 0)
        {
            Console.WriteLine("No actionable anomalies or high-risk items flagged.");
            return;
        }
        foreach (var f in report.Findings)
        {
            Console.WriteLine($"[{f.Severity.ToString().ToUpperInvariant()}] ({f.Category}) {f.Subject}: {f.Title}");
            if (f.Evidence.Length > 0)
                Console.WriteLine($"    evidence: {f.Evidence}");
            if (f.Recommendation.Length > 0)
                Console.WriteLine($"    action:   {f.Recommendation}");
        }
    }
}
