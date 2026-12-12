using System.Data.Common;
using Tiresias.Access;
using Tiresias.Policy;

namespace Tiresias.Client;

/// <summary>What the user has to do in SSMS's connect dialog, or should know, beside what the command line filled in.</summary>
public enum SsmsNote { GrantDowngraded, TickTrustServerCertificate, TickEncrypt, TickEncryptStrict, NoDatabase, LoginSharedForWorkday }

/// <summary>The grant SSMS signs in with, or why there is none.</summary>
/// <param name="Downgraded">An explicit ceiling was given, but a lesser grant is the one that issues logins without elevation.</param>
/// <param name="UnknownCeiling">The ceiling names no grant of the service.</param>
public sealed record GrantPick(Grant? Grant, bool Downgraded, bool UnknownCeiling);

/// <summary>One SSMS install found on this PC; <paramref name="Version"/> is <c>null</c> when it couldn't be read.</summary>
public sealed record SsmsCandidate(Version? Version, string Path);

/// <summary>A temporary login's connection string, as SSMS's command line and connect dialog take it.</summary>
public sealed record SsmsTarget(string Server, string? Database, string User, string Password, IReadOnlyList<SsmsNote> Notes)
{
    /// <summary>Never prints <see cref="Password"/>.</summary>
    public override string ToString() => $"{User}@{Server}/{Database}";
}

/// <summary>
/// The decisions behind <c>tir sql ssms</c> and the app's Open in SSMS: which grant, what the user
/// approves, and how a temporary login becomes SSMS's <c>-S</c>, <c>-d</c> and <c>-U</c>. SSMS takes no
/// password on its command line, so the password only ever leaves through the clipboard.
/// </summary>
public static class SsmsPlan
{
    /// <summary>How long the password stays on the clipboard after SSMS starts: SSMS's cold start often takes over 30 s.</summary>
    public static readonly TimeSpan ClipboardHold = TimeSpan.FromSeconds(45);

    /// <summary>
    /// <c>read</c> unless <paramref name="ceiling"/> is given; a ceiling whose grant needs elevation or
    /// issues no login falls back to the most privileged one below it that does, per
    /// <see cref="ExecPlan.LoginGrant"/>. With no ceiling and no grant named <c>read</c>, the least
    /// privileged login grant. <c>null</c> grant for a service that isn't SQL Server.
    /// </summary>
    public static GrantPick PickGrant(Service service, string? ceiling)
    {
        if (service.Upstream.Scheme != "mssql")
            return new(null, false, false);
        if (ceiling is not null && service.Grants.All(g => g.Name != ceiling))
            return new(null, false, true);
        var grant = ceiling is null && service.Grants.All(g => g.Name != "read")
            ? service.Grants.FirstOrDefault(g => g.IssuesLogins && !g.RequiresElevation)
            : ExecPlan.LoginGrant(service, ceiling ?? "read");
        return new(grant, ceiling is not null && grant is not null && grant.Name != ceiling, false);
    }

    /// <summary>
    /// The placeholder request: capped at the picked grant, never the caller's wider ceiling. The
    /// placeholder is traded for the login and revoked at once, so it asks for minutes; the duration
    /// is whole seconds so it round-trips through <see cref="Approval"/> unchanged.
    /// </summary>
    public static AccessRequest Request(Service service, Grant grant, string? purpose) =>
        new("ssms", null, service.Slug, grant.Name, string.IsNullOrWhiteSpace(purpose) ? "open in SSMS" : purpose, TimeSpan.FromMinutes(5));

    /// <summary>The consent prompt: the request as every placeholder shows it, then what SSMS adds. Never a password.</summary>
    public static IReadOnlyList<string> ConsentLines(Service service, Grant grant, AccessRequest request, bool downgraded = false)
    {
        // What happens first: the consent dialog shows only the top few lines without scrolling.
        List<string> lines =
        [
            $"Opens SSMS as the {grant.Name} login for {service.Slug}.",
            $"Password on the clipboard for {ClipboardHold.TotalSeconds:0} s (not in history or sync).",
            "Login shared with apps until the workday lease ends.",
        ];
        if (downgraded)
            lines.Add($"The grant asked for needs elevation, so this uses {grant.Name}.");
        lines.Add("");
        lines.AddRange(Consent.Describe(request, service));
        return lines;
    }

    static readonly string[] ServerKeys = ["data source", "server", "address", "addr", "network address"];
    static readonly string[] DatabaseKeys = ["initial catalog", "database"];
    static readonly string[] UserKeys = ["user id", "uid", "user"];
    static readonly string[] PasswordKeys = ["password", "pwd"];
    static readonly string[] TrustKeys = ["trust server certificate", "trustservercertificate"];
    static readonly string[] EncryptKeys = ["encrypt"];

    /// <summary>
    /// Reads a SQL Server connection string by its synonyms (<c>DbConnectionStringBuilder</c> aliases
    /// none). <c>null</c> when it is malformed or lacks a server, user or password; the input is never
    /// echoed, since it holds the password.
    /// </summary>
    public static SsmsTarget? Target(string connectionString)
    {
        var builder = new DbConnectionStringBuilder();
        try
        {
            builder.ConnectionString = connectionString;
        }
        catch (ArgumentException)
        {
            return null;
        }
        if (Value(builder, ServerKeys) is not { Length: > 0 } server
            || Value(builder, UserKeys) is not { Length: > 0 } user
            || Value(builder, PasswordKeys) is not { Length: > 0 } password)
            return null;
        var database = Value(builder, DatabaseKeys) is { Length: > 0 } d ? d : null;
        var notes = new List<SsmsNote>();
        if (database is null)
            notes.Add(SsmsNote.NoDatabase);
        if (IsTrue(Value(builder, TrustKeys)))
            notes.Add(SsmsNote.TickTrustServerCertificate);
        switch (Value(builder, EncryptKeys)?.ToLowerInvariant())
        {
            case "true" or "yes" or "mandatory":
                notes.Add(SsmsNote.TickEncrypt);
                break;
            case "strict":
                notes.Add(SsmsNote.TickEncryptStrict);
                break;
        }
        return new(server, database, user, password, notes);
    }

    /// <summary>The first synonym with a value. Passwords keep their spaces; other values are trimmed.</summary>
    static string? Value(DbConnectionStringBuilder builder, string[] keys)
    {
        foreach (var key in keys)
            if (builder.TryGetValue(key, out var value) && value?.ToString() is { } text
                && (keys == PasswordKeys ? text : text.Trim()) is { Length: > 0 } kept)
                return kept;
        return null;
    }

    static bool IsTrue(string? value) => value?.ToLowerInvariant() is "true" or "yes";

    /// <summary>
    /// SSMS's arguments, one per element for <c>ProcessStartInfo.ArgumentList</c>. <c>null</c> when a
    /// value holds a control character or starts with <c>-</c>, so it can't be read as another switch.
    /// </summary>
    public static IReadOnlyList<string>? Arguments(SsmsTarget target)
    {
        if (!Safe(target.Server) || !Safe(target.User) || (target.Database is { } db && !Safe(db)))
            return null;
        List<string> args = ["-S", target.Server];
        if (target.Database is { } database)
            args.AddRange(["-d", database]);
        args.AddRange(["-U", target.User]);
        return args;
    }

    // SSMS reads both '-' and '/' as switch prefixes; outer spaces would be trimmed into one.
    static bool Safe(string value) =>
        value.Length > 0 && value[0] is not ('-' or '/') && !char.IsWhiteSpace(value[0]) && !char.IsWhiteSpace(value[^1])
        && !value.Any(char.IsControl);

    /// <summary>
    /// The newest install that is a local, fully qualified path to <c>ssms.exe</c> that exists.
    /// Checked as Windows paths whatever the OS, so the rule is the same in tests on Linux.
    /// </summary>
    public static string? ChooseExe(IReadOnlyList<SsmsCandidate> found, Func<string, bool> exists) =>
        found.Where(c => IsLocalSsms(c.Path) && exists(c.Path))
            .OrderByDescending(c => c.Version ?? new Version(0, 0))
            .Select(c => c.Path)
            .FirstOrDefault();

    static bool IsLocalSsms(string path) =>
        path.Length > 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '\\' or '/'
        && (path.EndsWith(@"\ssms.exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith("/ssms.exe", StringComparison.OrdinalIgnoreCase))
        && !path.Split('\\', '/').Contains("..");
}
