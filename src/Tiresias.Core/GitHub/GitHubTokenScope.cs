using System.Text.RegularExpressions;

namespace Tiresias.GitHub;

/// <summary>
/// What one installation token may reach, narrower than the installation itself: some of its
/// repositories, some of its permissions, or both. The user approves it, the approval carries it
/// (<see cref="Access.Approval.Scope"/>), the broker asks GitHub for exactly that and checks that
/// GitHub's answer is no wider (<see cref="Check"/>).
/// </summary>
/// <remarks>
/// GitHub's <c>POST /app/installations/{id}/access_tokens</c> takes repository names without an
/// owner, since an installation belongs to one account; the owner is still asked for here, so the
/// consent prompt reads <c>example/app</c> and <see cref="Check"/> can refuse a token for the same
/// name in another account.
/// </remarks>
public sealed partial class GitHubTokenScope
{
    /// <summary>GitHub's limit on <c>repositories</c> in one token request.</summary>
    public const int MaxRepositories = 500;

    static readonly string[] Levels = ["read", "write", "admin"];

    GitHubTokenScope(IReadOnlyList<string> repositories, IReadOnlyList<KeyValuePair<string, string>> permissions)
    {
        Repositories = repositories;
        Permissions = permissions;
    }

    /// <summary><c>owner/name</c>, sorted and distinct (case-insensitive, as GitHub compares them). Empty: every repository of the installation.</summary>
    public IReadOnlyList<string> Repositories { get; }

    /// <summary>Permission name and level (<c>contents</c>, <c>read</c>), sorted by name. Empty: every permission of the installation.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Permissions { get; }

    /// <summary>The scope <c>tir exec --repo ... --permission ...</c> asks for.</summary>
    /// <param name="repositories"><c>owner/name</c>, all of one owner.</param>
    /// <param name="permissions"><c>name=level</c>, level <c>read</c>, <c>write</c> or <c>admin</c>.</param>
    /// <returns>
    /// The scope and no problems; <c>null</c> and no problems when both lists are empty (the whole
    /// installation); <c>null</c> and what is wrong otherwise.
    /// </returns>
    public static (GitHubTokenScope? Scope, IReadOnlyList<string> Problems) Create(IEnumerable<string> repositories, IEnumerable<string> permissions)
    {
        var problems = new List<string>();
        var repos = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var repo in repositories)
        {
            if (!IsRepository(repo))
                problems.Add($"'{repo}' is not a repository as owner/name.");
            else
                repos.Add(repo);
        }
        if (repos.Select(r => r[..r.IndexOf('/', StringComparison.Ordinal)]).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
            problems.Add("A GitHub App installation belongs to one account: every --repo needs the same owner.");
        if (repos.Count > MaxRepositories)
            problems.Add($"GitHub accepts at most {MaxRepositories} repositories in one token.");

        var perms = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var permission in permissions)
        {
            var parts = permission.Split('=');
            if (parts.Length != 2 || !PermissionName().IsMatch(parts[0]) || !Levels.Contains(parts[1]))
                problems.Add($"'{permission}' is not a permission as name=read, name=write or name=admin.");
            else if (perms.TryGetValue(parts[0], out var level) && level != parts[1])
                problems.Add($"'{parts[0]}' is asked for twice, as {level} and as {parts[1]}.");
            else
                perms[parts[0]] = parts[1];
        }

        if (problems.Count > 0 || (repos.Count == 0 && perms.Count == 0))
            return (null, problems);
        return (new GitHubTokenScope([.. repos], [.. perms]), problems);
    }

    /// <summary>The names GitHub's token request takes, without the owner.</summary>
    public IReadOnlyList<string> RepositoryNames => [.. Repositories.Select(r => r[(r.IndexOf('/', StringComparison.Ordinal) + 1)..])];

    /// <summary>
    /// The one text an approval carries: <c>repos=a/b,a/c;permissions=contents:read,issues:write</c>,
    /// either part empty. <see cref="Parse"/> accepts only this form, so no scope reads two ways.
    /// </summary>
    public string Canonical() =>
        $"repos={string.Join(',', Repositories)};permissions={string.Join(',', Permissions.Select(p => $"{p.Key}:{p.Value}"))}";

    /// <returns><c>null</c> unless <paramref name="canonical"/> is exactly what <see cref="Canonical"/> writes for some scope.</returns>
    public static GitHubTokenScope? Parse(string canonical)
    {
        var match = CanonicalForm().Match(canonical);
        if (!match.Success)
            return null;
        var repos = match.Groups["repos"].Value is { Length: > 0 } r ? r.Split(',') : [];
        var perms = match.Groups["perms"].Value is { Length: > 0 } p ? p.Split(',').Select(x => x.Replace(':', '=')) : [];
        var (scope, problems) = Create(repos, perms);
        return problems.Count == 0 && scope?.Canonical() == canonical ? scope : null;
    }

    /// <summary>The consent prompt's lines for a token narrowed to <paramref name="scope"/>; <c>null</c> says it is the whole installation.</summary>
    public static IEnumerable<string> Describe(GitHubTokenScope? scope)
    {
        yield return scope is null || scope.Repositories.Count == 0
            ? "repositories: every one the app is installed on"
            : $"repositories: {string.Join(", ", scope.Repositories)}";
        yield return scope is null || scope.Permissions.Count == 0
            ? "permissions: every one the app has"
            : $"permissions: {string.Join(", ", scope.Permissions.Select(p => $"{p.Key} {p.Value}"))}";
    }

    /// <summary>
    /// Whether the token GitHub issued is within this scope: exactly the repositories asked for (by
    /// full name, so the owner counts), and no permission missing from the request or above the
    /// level asked for, except <c>metadata</c> read, which every app has.
    /// </summary>
    /// <param name="repositories">The <c>full_name</c> of each repository in GitHub's answer; <c>null</c> when it listed none.</param>
    /// <param name="permissions">GitHub's <c>permissions</c> object.</param>
    /// <returns><c>null</c> when it is; otherwise why not, with names only.</returns>
    public string? Check(IReadOnlyList<string>? repositories, IReadOnlyDictionary<string, string> permissions)
    {
        if (Repositories.Count > 0)
        {
            var granted = new SortedSet<string>(repositories ?? [], StringComparer.OrdinalIgnoreCase);
            if (!granted.SetEquals(Repositories))
                return $"GitHub granted repositories {string.Join(", ", granted)}, not {string.Join(", ", Repositories)}";
        }
        if (Permissions.Count > 0)
        {
            var asked = Permissions.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
            foreach (var (name, level) in permissions)
            {
                // Every app has metadata read, and GitHub lists it in every token's permissions.
                if (name == "metadata" && level == "read")
                    continue;
                if (!asked.TryGetValue(name, out var limit))
                    return $"GitHub granted {name} {level}, which was not asked for";
                if (Array.IndexOf(Levels, level) is var rank && (rank < 0 || rank > Array.IndexOf(Levels, limit)))
                    return $"GitHub granted {name} {level}, above {limit}";
            }
        }
        return null;
    }

    public override string ToString() => Canonical();

    static bool IsRepository(string text) =>
        Repository().IsMatch(text) && text[(text.IndexOf('/', StringComparison.Ordinal) + 1)..] is not ("." or "..");

    /// <summary>GitHub's account names (letters, digits, single hyphens, at most 39) and repository names.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")]
    private static partial Regex Repository();

    [GeneratedRegex("^[a-z][a-z_]{0,63}$")]
    private static partial Regex PermissionName();

    [GeneratedRegex("^repos=(?<repos>[^;]*);permissions=(?<perms>[^;]*)$")]
    private static partial Regex CanonicalForm();
}
