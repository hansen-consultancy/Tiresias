using System.Text;
using System.Text.Json.Nodes;
using Tiresias.Audit;
using Tiresias.UserSecrets;

namespace Tiresias.EnvironmentVariables;

/// <summary>How a <c>tir env get</c> request was answered.</summary>
public enum PlaceholderOutcome
{
    /// <summary>The user allowed this one request.</summary>
    AllowedOnce,
    /// <summary>The user allowed the program until Tiresias locks.</summary>
    AllowedForSession,
    /// <summary>Handed over without asking: an earlier allow for this session covers the program and delivery.</summary>
    CoveredBySession,
    /// <summary>The user denied it, or the question went unanswered.</summary>
    Denied,
    /// <summary>The name isn't sealed for the requested folder.</summary>
    NotSealed,
    /// <summary>The variable is handed out as its value, which <c>tir env get</c> never prints.</summary>
    NotPlaceholder,
}

/// <summary>
/// <c>tir env get NAME</c>: a placeholder, and the base URL that goes with it, for a program that is
/// already running and so can't be started by <c>tir run</c> (a desktop app's extension, a
/// long-running service). Only a variable delivered as a placeholder qualifies: the real key stays
/// with the broker, and the program keeps the placeholder until it expires or Tiresias locks.
/// </summary>
public static class PlaceholderRequest
{
    /// <summary>The resolved variable and the delivery consent names, or why there is nothing to hand out.</summary>
    public static (SealedVariable? Variable, EnvironmentVariableAccess? Access, PlaceholderOutcome? Refused) Resolve(
        SealedEnvironment environment, string? directory, string name, Uri endpoint)
    {
        var scoped = directory is null
            ? environment.Global.Select(v => (Variable: v, Folder: (string?)null))
            : environment.ResolveWithFolders(directory);
        var found = scoped.FirstOrDefault(v => string.Equals(v.Variable.Name, name, StringComparison.OrdinalIgnoreCase));
        if (found.Variable is null)
            return (null, null, PlaceholderOutcome.NotSealed);
        if (environment.PlaceholderFor(found.Variable.Name) is null)
            return (null, null, PlaceholderOutcome.NotPlaceholder);
        return (found.Variable, EnvironmentVariableAccess.For(environment, found.Variable.Name, found.Folder, endpoint), null);
    }

    /// <summary>
    /// What <c>tir env get</c> prints: <c>NAME=value</c> lines, or with <paramref name="json"/> one object
    /// with the variables and when the placeholder expires, for a program to parse.
    /// </summary>
    public static string Format(IReadOnlyDictionary<string, string> variables, DateTimeOffset? expiresAt, bool json)
    {
        if (json)
        {
            var given = new JsonObject();
            foreach (var (name, value) in variables.OrderBy(v => v.Key, StringComparer.OrdinalIgnoreCase))
                given[name] = value;
            var document = new JsonObject { ["variables"] = given, ["expiresAt"] = expiresAt?.ToUniversalTime().ToString("O") };
            return document.ToJsonString() + "\n";
        }
        var text = new StringBuilder();
        foreach (var (name, value) in variables.OrderBy(v => v.Key, StringComparer.OrdinalIgnoreCase))
            text.Append(name).Append('=').Append(value).Append('\n');
        return text.ToString();
    }
}

/// <summary>
/// Remembers "allow for this session" for <c>tir env get</c>: one program, one variable, with the
/// delivery it was shown (folder, service and address), while its block history is current.
/// </summary>
public sealed class PlaceholderConsent
{
    readonly Lock gate = new();
    ConsentMemory memory = new();

    public async Task<(PlaceholderOutcome Outcome, string? PolicyRefusal)> DecideAsync(string program, EnvironmentVariableAccess access, ReleasePolicy policy,
        Func<Task<ConsentAnswer>> ask, Func<Task<ReleasePolicy>> recheck, Action ensureCurrent)
    {
        if (policy.Refusal is { } refusal)
            return (PlaceholderOutcome.Denied, refusal);
        ConsentMemory current;
        lock (gate)
            current = memory;
        var key = access.Describe();
        var outcome = current.IsAllowed(program, key, DateTimeOffset.UtcNow, scope: policy.Scope)
            ? PlaceholderOutcome.CoveredBySession
            : (await ask()) switch
            {
                ConsentAnswer.AllowOnce => PlaceholderOutcome.AllowedOnce,
                ConsentAnswer.AllowForSession => PlaceholderOutcome.AllowedForSession,
                _ => PlaceholderOutcome.Denied,
            };
        if ((await recheck()).RefusalSince(policy) is { } changed)
            return (PlaceholderOutcome.Denied, changed);
        if (outcome == PlaceholderOutcome.Denied)
            return (outcome, null);
        ensureCurrent();
        lock (gate)
        {
            // Tiresias locked while the question was open: nothing asked before then counts.
            if (current != memory)
                return (PlaceholderOutcome.Denied, "The approval is no longer current. Request the placeholder again.");
            if (outcome == PlaceholderOutcome.AllowedForSession)
                memory.Remember(program, key, DateTimeOffset.MaxValue, scope: policy.Scope);
        }
        return (outcome, null);
    }

    /// <summary>Forgets every session approval: Tiresias locked.</summary>
    public void Clear()
    {
        lock (gate)
            memory = new();
    }
}

/// <summary>The activity record for <c>tir env get</c>: the program, the variable and its delivery, never a placeholder or a value.</summary>
public static class PlaceholderActivity
{
    public const string Consumer = "environment";
    public const string Service = "tir env get";

    public static AuditRecord Record(PlaceholderOutcome outcome, string program, int processId, string variable) =>
        new(outcome is PlaceholderOutcome.AllowedOnce or PlaceholderOutcome.AllowedForSession or PlaceholderOutcome.CoveredBySession ? AuditKind.Allow : AuditKind.Deny,
            Consumer: Consumer, Service: Service, Process: $"{program} (pid {processId})", Reason: $"{variable}: {Describe(outcome)}");

    static string Describe(PlaceholderOutcome outcome) => outcome switch
    {
        PlaceholderOutcome.AllowedOnce => "placeholder allowed once",
        PlaceholderOutcome.AllowedForSession => "placeholder allowed for this session",
        PlaceholderOutcome.CoveredBySession => "placeholder allowed earlier for this session",
        PlaceholderOutcome.Denied => "denied",
        PlaceholderOutcome.NotPlaceholder => "handed out as its value, so not printed",
        _ => "not sealed",
    };
}

/// <summary>
/// Placeholders handed to running programs, which nothing else revokes before they expire: all of
/// them go when Tiresias locks. Thread-safe.
/// </summary>
public sealed class HeldPlaceholders
{
    readonly Lock gate = new();
    readonly List<string> held = [];

    /// <returns><c>false</c> when the session that minted them has ended: the caller revokes them.</returns>
    public bool Hold(IEnumerable<string> tokens, Func<bool> sessionIsCurrent)
    {
        lock (gate)
        {
            if (!sessionIsCurrent())
                return false;
            held.AddRange(tokens);
            return true;
        }
    }

    /// <summary>Every placeholder held, to revoke; the list is empty afterwards.</summary>
    public IReadOnlyList<string> Release()
    {
        lock (gate)
        {
            var all = held.ToArray();
            held.Clear();
            return all;
        }
    }
}
