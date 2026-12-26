using Tiresias.AutoMode;

namespace Tiresias.App.Logic;

/// <summary>
/// Pure view and form validation for the <b>Autonomous mode &amp; AI</b> card on About and its
/// configuration window (<c>AutoModeWindow</c>). Kept free of WPF and I/O so <c>Tiresias.Tests</c>
/// tests every rule directly.
/// </summary>
public static class AutoModeCard
{
    public static Phrase Describe(bool opened, AutoModeConfig? config, AutoModeNarrowing? narrowing, bool sessionBackground = false)
    {
        if (!opened)
            return new("AutoMode_Locked");
        var raw = config ?? AutoModeConfig.Off;
        if (raw.Mode == AutoModeLevel.Off && !raw.BackgroundOnLock && !raw.AnyAiEnabled && !raw.HasAnyEndpoint && !sessionBackground)
            return new("AutoMode_None");
        if (narrowing?.Paused == true)
            return new("AutoMode_PausedSummary");
        var effective = raw.Effective(narrowing);
        var background = effective.BackgroundOnLock || sessionBackground;
        return (effective.Mode, background, effective.AllowSurfaceAnalysis || effective.AllowAnomalyAnalysis) switch
        {
            (AutoModeLevel.Guardian, true, _) => new("AutoMode_SummaryGuardianBackground", ModelsLabel(effective)),
            (AutoModeLevel.Guardian, false, _) => new("AutoMode_SummaryGuardian", ModelsLabel(effective)),
            (AutoModeLevel.SessionMemory, true, true) => new("AutoMode_SummarySessionBackgroundAi", ModelsLabel(effective)),
            (AutoModeLevel.SessionMemory, true, false) => new("AutoMode_SummarySessionBackground"),
            (AutoModeLevel.SessionMemory, false, true) => new("AutoMode_SummarySessionAi", ModelsLabel(effective)),
            (AutoModeLevel.SessionMemory, false, false) => new("AutoMode_SummarySession"),
            (_, true, true) => new("AutoMode_SummaryBackgroundAi", ModelsLabel(effective)),
            (_, true, false) => new("AutoMode_SummaryBackgroundOnly"),
            (_, false, true) => new("AutoMode_SummaryAnalystOnly", ModelsLabel(effective)),
            _ => new("AutoMode_None"),
        };
    }

    public static string ModelsLabel(AutoModeConfig config) => (config.Primary, config.Fast) switch
    {
        ({ } p, { } f) => $"{p.Model} + {f.Model}",
        ({ } p, null) => p.Model,
        (null, { } f) => f.Model,
        _ => "unconfigured",
    };

    public static Phrase TestOutcome(AutoEndpointCheck check) =>
        check.Ok
            ? new("AutoMode_TestOk", check.Tier, check.Model, (int)check.Elapsed.TotalMilliseconds, check.Summary)
            : new("AutoMode_TestFailed", check.Tier, check.Model, check.Summary);

    /// <summary>
    /// Validates the fields of <c>AutoModeWindow</c> into a sealed <see cref="AutoModeConfig"/>.
    /// Every AI capability is opt-in: if none is turned on, no endpoint is required.
    /// </summary>
    public static (AutoModeConfig? Config, Phrase? Problem) Build(
        bool backgroundOnLock,
        AutoModeLevel mode,
        bool allowRawValues,
        bool allowSurfaceAnalysis,
        bool allowAnomalyAnalysis,
        bool redactUserPaths,
        AutoModeRouting routing,
        string primaryUrl,
        string primaryModel,
        string primaryKey,
        string primaryTimeout,
        bool clearPrimaryKey,
        AutoModeEndpoint? existingPrimary,
        string fastUrl,
        string fastModel,
        string fastKey,
        string fastTimeout,
        bool clearFastKey,
        AutoModeEndpoint? existingFast)
    {
        var (primary, primaryProblem) = BuildEndpoint("primary", primaryUrl, primaryModel, primaryKey, primaryTimeout, clearPrimaryKey, existingPrimary, defaultTimeout: 20);
        if (primaryProblem is not null)
            return (null, primaryProblem);

        var (fast, fastProblem) = BuildEndpoint("fast", fastUrl, fastModel, fastKey, fastTimeout, clearFastKey, existingFast, defaultTimeout: 10);
        if (fastProblem is not null)
            return (null, fastProblem);

        var anyAi = mode == AutoModeLevel.Guardian || allowSurfaceAnalysis || allowAnomalyAnalysis;
        if (anyAi && primary is null && fast is null)
            return (null, new("AutoMode_NeedEndpoint"));
        if (mode == AutoModeLevel.Guardian && routing == AutoModeRouting.FastOnly && fast is null)
            return (null, new("AutoMode_NeedLocalEndpoint"));

        return (new AutoModeConfig(backgroundOnLock, mode, allowRawValues, routing, primary, fast, allowSurfaceAnalysis, allowAnomalyAnalysis, redactUserPaths), null);
    }

    static (AutoModeEndpoint? Endpoint, Phrase? Problem) BuildEndpoint(
        string tier,
        string urlText,
        string modelText,
        string typedKey,
        string timeoutText,
        bool clearKey,
        AutoModeEndpoint? existing,
        int defaultTimeout)
    {
        urlText = urlText.Trim();
        modelText = modelText.Trim();
        typedKey = typedKey.Trim();
        timeoutText = timeoutText.Trim();

        if (urlText.Length == 0 && modelText.Length == 0)
            return (null, null);
        if (urlText.Length == 0 || modelText.Length == 0)
            return (null, new("AutoMode_EndpointIncomplete", tier));

        var urlProblem = AutoModeRules.CheckUrl(urlText, out var url);
        if (urlProblem != AutoEndpointProblem.None)
            return (null, urlProblem == AutoEndpointProblem.UserInfo ? new("AutoMode_UrlUserInfo", tier) : new("AutoMode_UrlNotHttps", tier));

        if (AutoModeRules.CheckModel(modelText) != AutoEndpointProblem.None)
            return (null, new("AutoMode_BadModel", tier));

        var timeout = timeoutText.Length == 0 ? defaultTimeout : int.TryParse(timeoutText, out var parsed) ? parsed : -1;
        if (AutoModeRules.CheckTimeout(timeout) != AutoEndpointProblem.None)
            return (null, new("AutoMode_BadTimeout", tier, AutoModeRules.MinTimeoutSeconds, AutoModeRules.MaxTimeoutSeconds));

        var apiKey = clearKey ? null : typedKey.Length > 0 ? typedKey : existing?.ApiKey;
        if (AutoModeRules.CheckToken(apiKey) != AutoEndpointProblem.None)
            return (null, new("AutoMode_BadToken", tier));

        return (new AutoModeEndpoint(tier, url!, modelText, apiKey, existing?.Headers, timeout), null);
    }
}
