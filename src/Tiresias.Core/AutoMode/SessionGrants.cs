using Tiresias.UserSecrets;

namespace Tiresias.AutoMode;

/// <summary>One verified running process in an ancestry chain (process id + creation timestamp + image path).</summary>
public sealed record ProcessNode(int ProcessId, DateTime Started, string Image);

/// <summary>
/// Who is asking for credentials, resolved from the verified OS process tree:
/// <see cref="Asker"/> is the immediate program (past Tiresias's own CLI/plugin helpers), and
/// <see cref="Anchor"/> is the long-lived session root (the AI agent host, IDE, or terminal tab)
/// so ephemeral child <c>pwsh.exe</c> or <c>dotnet.exe</c> invocations share one session grant.
/// </summary>
public sealed record SessionCaller(ProcessNode? Asker, ProcessNode? Anchor, IReadOnlyList<string> Chain)
{
    public string? Program => Asker?.Image;
    public int? ProcessId => Asker?.ProcessId;
}

public static class SessionPrincipal
{
    static readonly HashSet<string> OwnHelpers = new(StringComparer.OrdinalIgnoreCase)
    {
        "tir.exe", "tir", "tir-shim.exe", "tir-shim", "nuget-plugin-tiresias.exe", "nuget-plugin-tiresias",
    };

    /// <summary>
    /// OS desktop, service and multiplexer hosts that launch unrelated tabs or apps: walking past these
    /// would merge separate terminal tabs or unrelated desktop apps into one session anchor.
    /// </summary>
    static readonly HashSet<string> DesktopBoundaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "windowsterminal.exe", "wt.exe", "svchost.exe", "services.exe",
        "wininit.exe", "winlogon.exe", "sihost.exe", "userinit.exe", "taskhostw.exe", "cmd.exe:desktop",
    };

    /// <param name="ancestry">Verified chain, nearest first (leaf pipe peer at index 0).</param>
    /// <param name="fallbackImage">Caller image path when no PID ancestry is available.</param>
    public static SessionCaller Resolve(IReadOnlyList<ProcessNode> ancestry, string? fallbackImage = null)
    {
        if (ancestry.Count == 0)
        {
            var fallback = string.IsNullOrWhiteSpace(fallbackImage) ? null : new ProcessNode(0, DateTime.MinValue, fallbackImage);
            return new(fallback, fallback, fallback is null ? [] : [FileName(fallback.Image)]);
        }

        var start = 0;
        while (start < ancestry.Count - 1 && OwnHelpers.Contains(FileName(ancestry[start].Image)))
            start++;

        var asker = ancestry[start];
        var anchor = asker;
        var chain = new List<string>(ancestry.Count - start);
        for (var i = start; i < ancestry.Count; i++)
        {
            var node = ancestry[i];
            var name = FileName(node.Image);
            chain.Add($"{name} ({node.ProcessId})");
            if (i > start && DesktopBoundaries.Contains(name))
                break;
            anchor = node;
        }
        return new(asker, anchor, chain);
    }

    internal static string FileName(string path) =>
        string.IsNullOrWhiteSpace(path) ? "" : path.Replace('\\', '/').Split('/')[^1];
}

/// <summary>
/// Remembers session approvals across child processes of an AI agent, IDE or terminal session,
/// scoped to the verified <see cref="SessionCaller.Anchor"/>, workspace directory tree, capability
/// target, and <see cref="ReleaseScope"/> (so a blocklist change invalidates old grants at once).
/// </summary>
public sealed class SessionGrants
{
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromHours(24);

    readonly record struct AnchorKey(int ProcessId, DateTime Started, string Image);

    sealed record Entry(AnchorKey Anchor, string? WorkspacePrefix, string Domain, string Target, string? CommandKey,
        ReleaseScope Scope, DateTimeOffset ExpiresAt);

    readonly Lock gate = new();
    readonly List<Entry> entries = [];

    /// <summary>
    /// Whether <paramref name="caller"/> already holds an active grant covering every target in
    /// <paramref name="targets"/> for <paramref name="workspace"/> (or an ancestor workspace folder).
    /// When <paramref name="commandLine"/> is supplied and <paramref name="requireCommandMatch"/> is true,
    /// the grant must also match that exact command argv (so Guardian still inspects novel command lines).
    /// </summary>
    public bool IsAllowed(SessionCaller caller, string domain, IEnumerable<string> targets, string? workspace,
        DateTimeOffset now, ReleaseScope scope = default, IReadOnlyList<string>? commandLine = null, bool requireCommandMatch = false)
    {
        var anchor = KeyOf(caller);
        if (anchor is null)
            return false;
        var folder = NormalizeFolder(workspace);
        var cmdKey = commandLine is { Count: > 0 } ? CanonicalCommand(commandLine) : null;
        var needed = targets.ToArray();
        if (needed.Length == 0)
            return false;

        lock (gate)
        {
            entries.RemoveAll(e => e.ExpiresAt <= now);
            foreach (var target in needed)
            {
                var matched = entries.Any(e =>
                    e.Anchor == anchor.Value
                    && e.Scope == scope
                    && string.Equals(e.Domain, domain, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(e.Target, target, StringComparison.Ordinal)
                    && CoversFolder(e.WorkspacePrefix, folder)
                    && (!requireCommandMatch || e.CommandKey is null && commandLine is null || string.Equals(e.CommandKey, cmdKey, StringComparison.Ordinal)));
                if (!matched)
                    return false;
            }
            return true;
        }
    }

    /// <summary>
    /// Records a session grant for <paramref name="caller"/>'s session anchor.
    /// Pass <paramref name="commandLine"/> to pin the grant to that exact command argv (used when Guardian
    /// auto-approves a command so repeat runs take 0ms while new commands are still inspected).
    /// Pass <c>null</c> for <paramref name="commandLine"/> when the user explicitly clicked "Allow for this session"
    /// across commands, or for commandless loads (shell hook, user secrets, .NET config, NuGet).
    /// </summary>
    public void Remember(SessionCaller caller, string domain, IEnumerable<string> targets, string? workspace,
        DateTimeOffset expiresAt, ReleaseScope scope = default, IReadOnlyList<string>? commandLine = null)
    {
        if (KeyOf(caller) is not { } anchor)
            return;
        var folder = NormalizeFolder(workspace);
        var cmdKey = commandLine is { Count: > 0 } ? CanonicalCommand(commandLine) : null;
        lock (gate)
        {
            entries.RemoveAll(e => e.ExpiresAt <= expiresAt - DefaultLifetime);
            foreach (var target in targets)
            {
                entries.RemoveAll(e =>
                    e.Anchor == anchor
                    && e.Scope == scope
                    && string.Equals(e.Domain, domain, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(e.Target, target, StringComparison.Ordinal)
                    && string.Equals(e.WorkspacePrefix, folder, PathComparison)
                    && string.Equals(e.CommandKey, cmdKey, StringComparison.Ordinal));
                entries.Add(new(anchor, folder, domain, target, cmdKey, scope, expiresAt));
            }
        }
    }

    /// <summary>Drops grants whose session anchor process has exited, preventing PID reuse collisions.</summary>
    public void Prune(Func<int, DateTime, bool> isRunning)
    {
        lock (gate)
            entries.RemoveAll(e => e.Anchor.ProcessId > 0 && !isRunning(e.Anchor.ProcessId, e.Anchor.Started));
    }

    public void Clear()
    {
        lock (gate)
            entries.Clear();
    }

    public int Count
    {
        get
        {
            lock (gate)
                return entries.Count;
        }
    }

    static AnchorKey? KeyOf(SessionCaller caller)
    {
        var node = caller.Anchor ?? caller.Asker;
        return node is null || string.IsNullOrWhiteSpace(node.Image)
            ? null
            : new AnchorKey(node.ProcessId, node.Started, NormalizePath(node.Image));
    }

    static StringComparison PathComparison => OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    static string NormalizePath(string path) =>
        OperatingSystem.IsWindows() ? path.Trim().Replace('/', '\\').ToUpperInvariant() : path.Trim();

    static string? NormalizeFolder(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return null;
        var trimmed = folder.Trim().Replace('/', Path.DirectorySeparatorChar).TrimEnd(Path.DirectorySeparatorChar);
        return OperatingSystem.IsWindows() ? trimmed.ToUpperInvariant() : trimmed;
    }

    static bool CoversFolder(string? grantedPrefix, string? requestedFolder)
    {
        if (grantedPrefix is null)
            return requestedFolder is null;
        if (requestedFolder is null)
            return false;
        if (string.Equals(grantedPrefix, requestedFolder, PathComparison))
            return true;
        return requestedFolder.StartsWith(grantedPrefix + Path.DirectorySeparatorChar, PathComparison);
    }

    static string CanonicalCommand(IReadOnlyList<string> argv) =>
        System.Text.Json.JsonSerializer.Serialize(argv);
}
