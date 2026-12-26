using System.Text.Json.Nodes;
using Tiresias.Alerts;
using Tiresias.Protocol;
using Tiresias.UserSecrets;
using Tiresias.Vault;

namespace Tiresias.AutoMode;

/// <summary>How Tiresias answers uncached consent requests while unlocked.</summary>
public enum AutoModeLevel
{
    /// <summary>Ask the user in a dialog for every uncached request (default).</summary>
    Off,
    /// <summary>No AI required: app signs approvals without extra Hello prompts and remembers approved session anchors per workspace.</summary>
    SessionMemory,
    /// <summary>Opt-in AI Guardian adjudicates uncached requests and command lines via any OpenAI-compatible endpoint.</summary>
    Guardian,
}

/// <summary>How AI requests route when both a primary and an optional fast/secondary endpoint are configured.</summary>
public enum AutoModeRouting
{
    /// <summary>Use the primary model first; fall back to the secondary/fast model on low-risk requests if primary is unreachable.</summary>
    PrimaryFirst,
    /// <summary>Screen routine consent requests with the fast/secondary model first; escalate complex or high-risk requests to primary.</summary>
    CascadeFastFirst,
    /// <summary>Use only the fast/secondary model for consent screening.</summary>
    FastOnly,
}

public enum AutoEndpointProblem
{
    None,
    NotAbsolute,
    NotHttps,
    UserInfo,
    ModelEmpty,
    Token,
    HeaderName,
    HeaderValue,
    HeaderReserved,
    HeaderTwice,
    Timeout,
}

/// <summary>Validation for opt-in OpenAI-compatible <c>/v1/chat/completions</c> endpoints sealed in <c>automode.json</c>.</summary>
public static class AutoModeRules
{
    public const int MinTimeoutSeconds = 2;
    public const int MaxTimeoutSeconds = 120;

    public static AutoEndpointProblem CheckUrl(string text, out Uri? url) =>
        SinkRules.CheckUrl(text, out url) switch
        {
            SinkProblem.None => AutoEndpointProblem.None,
            SinkProblem.UserInfo => AutoEndpointProblem.UserInfo,
            SinkProblem.NotHttps => AutoEndpointProblem.NotHttps,
            _ => AutoEndpointProblem.NotAbsolute,
        };

    /// <summary>
    /// Resolves either a bare server URL (<c>http://127.0.0.1:11434</c>, <c>https://llm.example.com</c>),
    /// an OpenAI-style base URL (<c>https://api.example.com/v1</c>, <c>https://api.example.com/api/paas/v4</c>),
    /// or a full <c>.../chat/completions</c> URL to the concrete chat-completions endpoint, preserving query strings.
    /// </summary>
    public static Uri ResolveChatCompletionsUri(Uri url)
    {
        var path = url.AbsolutePath.TrimEnd('/');
        if (path.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase))
            return url;
        var resolvedPath = path.Length == 0 ? "/v1/chat/completions" : $"{path}/chat/completions";
        var builder = new UriBuilder(url) { Path = resolvedPath };
        return builder.Uri;
    }

    public static AutoEndpointProblem CheckModel(string model) =>
        !string.IsNullOrWhiteSpace(model) && model.Trim().Length <= 128 && !model.Any(char.IsControl)
            ? AutoEndpointProblem.None
            : AutoEndpointProblem.ModelEmpty;

    public static AutoEndpointProblem CheckToken(string? token) =>
        string.IsNullOrEmpty(token) || SinkRules.CheckToken(token) == SinkProblem.None
            ? AutoEndpointProblem.None
            : AutoEndpointProblem.Token;

    public static AutoEndpointProblem CheckTimeout(int seconds) =>
        seconds is >= MinTimeoutSeconds and <= MaxTimeoutSeconds ? AutoEndpointProblem.None : AutoEndpointProblem.Timeout;

    public static AutoEndpointProblem Check(AutoModeEndpoint endpoint)
    {
        var urlProblem = CheckUrl(endpoint.Url.OriginalString, out _);
        if (urlProblem != AutoEndpointProblem.None)
            return urlProblem;
        if (CheckModel(endpoint.Model) is var modelProblem and not AutoEndpointProblem.None)
            return modelProblem;
        if (!string.IsNullOrEmpty(endpoint.ApiKey) && SinkRules.CheckToken(endpoint.ApiKey) != SinkProblem.None)
            return AutoEndpointProblem.Token;
        if (CheckTimeout(endpoint.TimeoutSeconds) is var timeoutProblem and not AutoEndpointProblem.None)
            return timeoutProblem;
        foreach (var (name, value) in endpoint.Headers)
        {
            var header = SinkRules.CheckHeader(name, value);
            if (header == SinkProblem.HeaderName)
                return AutoEndpointProblem.HeaderName;
            if (header == SinkProblem.HeaderReserved || string.Equals(name, "Authorization", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(endpoint.ApiKey))
                return AutoEndpointProblem.HeaderReserved;
            if (header == SinkProblem.HeaderValue)
                return AutoEndpointProblem.HeaderValue;
        }
        return endpoint.Headers.Select(h => h.Key).Distinct(StringComparer.OrdinalIgnoreCase).Count() == endpoint.Headers.Count
            ? AutoEndpointProblem.None
            : AutoEndpointProblem.HeaderTwice;
    }
}

/// <summary>
/// Scrubs local user-profile prefixes and Windows account names from metadata sent to third-party
/// OpenAI-compatible providers when <see cref="AutoModeConfig.RedactUserPaths"/> is enabled (on by default).
/// </summary>
public static class AiPathRedactor
{
    public static string? Scrub(string? text, bool redact, string? userProfile = null, string? userName = null)
    {
        if (!redact || string.IsNullOrEmpty(text))
            return text;

        userProfile ??= SafeUserProfile();
        userName ??= SafeUserName();

        var result = text;
        if (!string.IsNullOrWhiteSpace(userProfile) && userProfile.Length > 3)
        {
            var trimmed = userProfile.TrimEnd('\\', '/');
            result = result.Replace(trimmed, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
            var forward = trimmed.Replace('\\', '/');
            if (forward != trimmed)
                result = result.Replace(forward, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
        }
        if (!string.IsNullOrWhiteSpace(userName) && userName.Length >= 2)
        {
            result = result.Replace($@"\Users\{userName}\", @"\%USERPROFILE%\", StringComparison.OrdinalIgnoreCase);
            result = result.Replace($"/Users/{userName}/", "/%USERPROFILE%/", StringComparison.OrdinalIgnoreCase);
            result = result.Replace($"/home/{userName}/", "/%USERPROFILE%/", StringComparison.OrdinalIgnoreCase);
        }
        return result;
    }

    static string? SafeUserProfile()
    {
        try { return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); }
        catch (PlatformNotSupportedException) { return null; }
    }

    static string? SafeUserName()
    {
        try { return Environment.UserName; }
        catch (InvalidOperationException) { return null; }
    }
}

/// <summary>
/// One opt-in OpenAI-compatible <c>/v1/chat/completions</c> endpoint (cloud provider such as OpenAI or
/// OpenRouter, private cluster such as GLM 5.3, or local server such as Ollama/llama.cpp).
/// Its URL, API key and headers can carry credentials, so <see cref="ToString"/> prints tier and model only.
/// </summary>
public sealed record AutoModeEndpoint
{
    public AutoModeEndpoint(string tier, Uri url, string model, string? apiKey = null,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null, int timeoutSeconds = 20)
    {
        Tier = string.IsNullOrWhiteSpace(tier) ? "primary" : tier.Trim();
        Url = url;
        Model = model.Trim();
        ApiKey = string.IsNullOrWhiteSpace(apiKey) ? null : apiKey.Trim();
        Headers = headers ?? [];
        TimeoutSeconds = timeoutSeconds;
        if (AutoModeRules.Check(this) is var problem and not AutoEndpointProblem.None)
            throw new ArgumentException($"Invalid AI endpoint ({problem}).");
    }

    public string Tier { get; }
    public Uri Url { get; }
    public string Model { get; }
    public string? ApiKey { get; }
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; }
    public int TimeoutSeconds { get; }

    public override string ToString() => $"{Tier}:{Model}";
}

/// <summary>
/// Unsealed narrowing kept in <c>app.json</c>: lets the user pause automatic AI approvals or
/// background-on-lock immediately from the tray or CLI without a Windows Hello prompt.
/// </summary>
public sealed record AutoModeNarrowing(bool Paused = false, bool PauseBackgroundOnLock = false);

/// <summary>
/// The sealed autonomous-mode and opt-in AI configuration (<c>automode.json</c>, <c>tiresias:automode</c>).
/// Every AI capability is strictly opt-in (off by default) and works with any OpenAI-compatible
/// <c>/v1/chat/completions</c> endpoint (cloud, private cluster, or local), with zero dependency on local AI.
/// </summary>
/// <param name="BackgroundOnLock">Keep Tiresias unlocked and renew 24h continuous leases across <c>Win+L</c> (works with or without AI).</param>
/// <param name="Mode">Consent approval mode: <see cref="AutoModeLevel.Off"/>, <see cref="AutoModeLevel.SessionMemory"/> (no AI), or <see cref="AutoModeLevel.Guardian"/> (opt-in AI).</param>
/// <param name="AllowRawValues">Whether AI Guardian may approve raw secret value deliveries in addition to placeholders.</param>
/// <param name="Routing">How requests route when both <paramref name="Primary"/> and optional <paramref name="Fast"/> endpoints exist.</param>
/// <param name="Primary">Primary OpenAI-compatible endpoint (e.g. OpenAI, OpenRouter, hosted GLM 5.3 cluster, or Ollama).</param>
/// <param name="Fast">Optional secondary/fast OpenAI-compatible endpoint for pre-screening or offline fallback.</param>
/// <param name="AllowSurfaceAnalysis">Opt-in: allow on-demand AI review of installed software, extensions, global tools and startup entries.</param>
/// <param name="AllowAnomalyAnalysis">Opt-in: allow on-demand AI anomaly detection over activity logs and open security findings.</param>
/// <param name="RedactUserPaths">Replace local user profile paths with <c>%USERPROFILE%</c> before sending metadata to AI endpoints (on by default).</param>
public sealed record AutoModeConfig(
    bool BackgroundOnLock = false,
    AutoModeLevel Mode = AutoModeLevel.Off,
    bool AllowRawValues = true,
    AutoModeRouting Routing = AutoModeRouting.PrimaryFirst,
    AutoModeEndpoint? Primary = null,
    AutoModeEndpoint? Fast = null,
    bool AllowSurfaceAnalysis = false,
    bool AllowAnomalyAnalysis = false,
    bool RedactUserPaths = true)
{
    public const int Version = 1;

    public static readonly AutoModeConfig Off = new();

    /// <summary>Whether at least one OpenAI-compatible endpoint is configured.</summary>
    public bool HasAnyEndpoint => Primary is not null || Fast is not null;

    /// <summary>Whether any AI feature (Guardian, installed-software analysis, or anomaly detection) is opted in.</summary>
    public bool AnyAiEnabled => Mode == AutoModeLevel.Guardian || AllowSurfaceAnalysis || AllowAnomalyAnalysis;

    /// <summary>Applies unsealed narrowing from <c>app.json</c>: can only turn things off, never on.</summary>
    public AutoModeConfig Effective(AutoModeNarrowing? narrowing)
    {
        if (narrowing is null)
            return this;
        return this with
        {
            Mode = narrowing.Paused ? AutoModeLevel.Off : Mode,
            BackgroundOnLock = narrowing.PauseBackgroundOnLock ? false : BackgroundOnLock,
        };
    }

    public JsonObject ToDocument()
    {
        var doc = new JsonObject
        {
            ["v"] = Version,
            ["backgroundOnLock"] = BackgroundOnLock,
            ["mode"] = Mode.ToString().ToLowerInvariant(),
            ["allowRawValues"] = AllowRawValues,
            ["routing"] = Routing.ToString().ToLowerInvariant(),
            ["allowSurfaceAnalysis"] = AllowSurfaceAnalysis,
            ["allowAnomalyAnalysis"] = AllowAnomalyAnalysis,
            ["redactUserPaths"] = RedactUserPaths,
        };
        if (Primary is not null)
            doc["primary"] = EndpointToJson(Primary);
        if (Fast is not null)
            doc["fast"] = EndpointToJson(Fast);
        return doc;
    }

    static JsonObject EndpointToJson(AutoModeEndpoint endpoint)
    {
        var headers = new JsonObject();
        foreach (var (name, value) in endpoint.Headers)
            headers[name] = value;
        var node = new JsonObject
        {
            ["url"] = endpoint.Url.OriginalString,
            ["model"] = endpoint.Model,
            ["timeoutSeconds"] = endpoint.TimeoutSeconds,
            ["headers"] = headers,
        };
        if (endpoint.ApiKey is not null)
            node["apiKey"] = endpoint.ApiKey;
        return node;
    }

    public static AutoModeConfig? FromDocument(JsonObject document)
    {
        if (document.Count == 0)
            return null;
        if ((int?)document["v"] != Version)
            throw new InvalidDataException($"automode.json is version {document["v"]}; this build reads {Version}.");
        try
        {
            var background = (bool?)document["backgroundOnLock"] ?? false;
            var mode = Enum.Parse<AutoModeLevel>((string?)document["mode"] ?? "off", ignoreCase: true);
            var raw = (bool?)document["allowRawValues"] ?? true;
            var routing = ParseRouting((string?)document["routing"]);
            var primaryNode = document["primary"] as JsonObject ?? document["cluster"] as JsonObject;
            var fastNode = document["fast"] as JsonObject ?? document["local"] as JsonObject;
            var primary = primaryNode is not null ? EndpointFromJson("primary", primaryNode) : null;
            var fast = fastNode is not null ? EndpointFromJson("fast", fastNode) : null;
            var surface = (bool?)document["allowSurfaceAnalysis"] ?? false;
            var anomaly = (bool?)document["allowAnomalyAnalysis"] ?? false;
            var redact = (bool?)document["redactUserPaths"] ?? true;
            return new(background, mode, raw, routing, primary, fast, surface, anomaly, redact);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or ArgumentException or NullReferenceException)
        {
            throw new InvalidDataException($"automode.json is not a document this build wrote ({e.GetType().Name}).");
        }
    }

    public static AutoModeRouting ParseRouting(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        null or "" or "primaryfirst" or "primary-first" or "clusterfirst" or "cluster-first" => AutoModeRouting.PrimaryFirst,
        "cascadefastfirst" or "fast-first" or "cascadelocalfirst" or "local-first" or "cascade" => AutoModeRouting.CascadeFastFirst,
        "fastonly" or "fast-only" or "localonly" or "local-only" => AutoModeRouting.FastOnly,
        _ => throw new ArgumentException($"Unknown routing '{value}'."),
    };

    static AutoModeEndpoint EndpointFromJson(string tier, JsonObject node)
    {
        var url = new Uri((string)node["url"]!, UriKind.Absolute);
        var model = (string)node["model"]!;
        var apiKey = (string?)node["apiKey"];
        var timeout = (int?)node["timeoutSeconds"] ?? 20;
        var headers = (node["headers"] as JsonObject ?? [])
            .Select(h => KeyValuePair.Create(h.Key, (string)h.Value!))
            .ToArray();
        return new(tier, url, model, apiKey, headers, timeout);
    }

    public override string ToString() =>
        $"automode({Mode}, background={(BackgroundOnLock ? "on" : "off")}, surfaceAi={(AllowSurfaceAnalysis ? "on" : "off")}, anomalyAi={(AllowAnomalyAnalysis ? "on" : "off")}, primary={Primary?.Model ?? "none"}, fast={Fast?.Model ?? "none"})";
}

/// <summary>
/// <c>automode.json</c> sealed under <c>tiresias:automode</c> for Windows Hello and the recovery key.
/// Plain keys beside the sealed envelope are refused so an unprivileged edit can never opt into AI
/// or redirect Tiresias to an attacker-controlled endpoint.
/// </summary>
public static class AutoModeFile
{
    public const string Id = "tiresias:automode";

    public static (AutoModeConfig? Config, int Version) Open(string? fileText, IKeyWrapper hello)
    {
        var kind = SecretsFile.Classify(fileText);
        if (kind == SecretsFileKind.None)
            return (null, 0);
        if (kind != SecretsFileKind.Sealed)
            throw new InvalidDataException("automode.json is not sealed, so it is ignored: configure autonomous mode again in Tiresias.");
        var load = UserSecretsVault.Open(Id, fileText, hello);
        if (load.NeedsSealing)
            throw new InvalidDataException("automode.json was edited outside Tiresias, so it is ignored: configure autonomous mode again in Tiresias.");
        return (AutoModeConfig.FromDocument(load.Document), load.Version);
    }

    public static string Seal(AutoModeConfig config, int loadedVersion, IKeyWrapper hello, IKeyWrapper recovery) =>
        UserSecretsVault.Seal(Id, loadedVersion + 1, config.ToDocument(), [hello, recovery]);
}
