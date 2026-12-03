namespace Tiresias.Sql;

public enum SqlAllowKind { Exact, Like }

/// <summary>A row of the broker database's allowlist (<c>tir.Allowed</c>).</summary>
/// <param name="Name">For <see cref="SqlAllowKind.Like"/>, a T-SQL <c>LIKE</c> pattern: case-sensitive, <c>ESCAPE '\'</c>.</param>
public sealed record SqlAllowEntry(SqlAllowKind Kind, string Name);

/// <summary>
/// Which database a <c>mssql://</c> service targets, and why a name would be refused, as the
/// broker database's <c>tir.Allows</c> decides it. The T-SQL is the authority (it resolves
/// reserved names by <c>database_id</c>); this is for messages before anything runs.
/// </summary>
public static class SqlDatabaseNames
{
    /// <returns>The upstream's one non-empty, unescaped path segment (one trailing <c>/</c> tolerated), or <c>null</c>.</returns>
    public static string? TargetOf(Uri upstream)
    {
        var path = upstream.IsAbsoluteUri ? upstream.AbsolutePath : upstream.OriginalString;
        if (!path.StartsWith('/', StringComparison.Ordinal))
            return null;
        path = path[1..];
        if (path.EndsWith('/', StringComparison.Ordinal))
            path = path[..^1];
        if (path.Length == 0 || path.Contains('/', StringComparison.Ordinal))
            return null;
        var name = Uri.UnescapeDataString(path);
        return name.Length == 0 ? null : name;
    }

    /// <returns>Why the broker would refuse <paramref name="database"/> (<c>not-allowed</c>), or <c>null</c> when it may be enrolled.</returns>
    public static string? EarlyRefusal(string database, string brokerDatabase, IReadOnlyList<SqlAllowEntry> allowlist)
    {
        if (database.Length == 0 || database.Trim() != database || database.Any(char.IsControl))
            return "the name is empty, or has a leading or trailing space or a control character";
        if (database.ToLowerInvariant() is "master" or "tempdb" or "model" or "msdb")
            return $"{database} is a system database";
        if (string.Equals(database, brokerDatabase, StringComparison.OrdinalIgnoreCase))
            return $"{database} is the broker database";
        return allowlist.Any(e => Matches(e, database)) ? null : $"{database} is not on the broker's allowlist";
    }

    /// <summary>A name as a T-SQL string literal, <c>N'…'</c>, for a statement an administrator copies.</summary>
    public static string Literal(string name) => $"N'{name.Replace("'", "''", StringComparison.Ordinal)}'";

    /// <summary>
    /// <c>EXEC [broker].tir.{procedure} @Database = N'…', @TrustTriggers = 1</c> for an administrator to
    /// copy: as a <c>sqlcmd</c> command when no shell (cmd, PowerShell) would rewrite it, else the
    /// statement alone, since a name may hold <c>"</c>, <c>%</c>, <c>$</c> or <c>`</c>.
    /// </summary>
    public static string TrustTriggersCommand(string server, string broker, string procedure, string database)
    {
        var statement = $"EXEC [{broker.Replace("]", "]]", StringComparison.Ordinal)}].tir.{procedure} @Database = {Literal(database)}, @TrustTriggers = 1";
        return (server + statement).Any(c => c is '"' or '%' or '$' or '`' || char.IsControl(c))
            ? $"in SQL Server Management Studio, on {server}: {statement}"
            : $"sqlcmd -S {server} -E -Q \"{statement}\"";
    }

    /// <summary>Whether the allowlist entry admits <paramref name="database"/>, compared by code point.</summary>
    public static bool Matches(SqlAllowEntry entry, string database) =>
        entry.Kind == SqlAllowKind.Exact ? string.Equals(entry.Name, database, StringComparison.Ordinal) : Like(entry.Name, 0, database, 0);

    /// <returns>Why <c>tir.AllowDatabase</c> would refuse the pattern (50017), or <c>null</c>.</returns>
    public static string? PatternProblem(SqlAllowEntry entry)
    {
        var name = entry.Name;
        if (name.Length == 0 || name.Trim() != name || name.Any(char.IsControl))
            return "the name is empty, or has a leading or trailing space or a control character";
        if (entry.Kind == SqlAllowKind.Exact)
            return null;
        if (name[0] is '%' or '_' or '[')
            return "the pattern is too broad: it may not start with %, _ or [";
        for (var i = 0; i < name.Length; i++)
            if (name[i] == '\\')
            {
                if (i + 1 == name.Length || name[i + 1] is not ('%' or '_' or '[' or '\\'))
                    return @"in a pattern, \ must escape one of % _ [ \";
                i++;
            }
        return null;
    }

    // T-SQL LIKE with ESCAPE '\', binary comparison: % any run, _ one character, [set] / [^set] / [a-z].
    static bool Like(string pattern, int p, string text, int t)
    {
        while (p < pattern.Length)
        {
            var c = pattern[p];
            if (c == '%')
            {
                for (var k = t; k <= text.Length; k++)
                    if (Like(pattern, p + 1, text, k))
                        return true;
                return false;
            }
            if (t == text.Length)
                return false;
            if (c == '_')
            {
                p++;
                t++;
                continue;
            }
            if (c == '[')
            {
                var close = pattern.IndexOf(']', p + 1, StringComparison.Ordinal);
                if (close < 0)
                    return false;
                var set = pattern[(p + 1)..close];
                var negate = set.StartsWith('^', StringComparison.Ordinal);
                if (negate)
                    set = set[1..];
                var hit = false;
                for (var i = 0; i < set.Length; i++)
                    if (i + 2 < set.Length && set[i + 1] == '-')
                    {
                        hit |= text[t] >= set[i] && text[t] <= set[i + 2];
                        i += 2;
                    }
                    else
                        hit |= text[t] == set[i];
                if (hit == negate)
                    return false;
                p = close + 1;
                t++;
                continue;
            }
            if (c == '\\' && p + 1 < pattern.Length)
                c = pattern[++p];
            if (text[t] != c)
                return false;
            p++;
            t++;
        }
        return t == text.Length;
    }
}
