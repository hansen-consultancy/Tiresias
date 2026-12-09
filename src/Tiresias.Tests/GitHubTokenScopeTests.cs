using Tiresias.GitHub;

namespace Tiresias.Tests;

/// <summary>Narrowing a GitHub App installation token: what <c>tir exec --repo/--permission</c> accepts, and the check on GitHub's answer.</summary>
public class GitHubTokenScopeTests
{
    static GitHubTokenScope Scope(string[] repos, string[] permissions)
    {
        var (scope, problems) = GitHubTokenScope.Create(repos, permissions);
        Assert.That(problems, Is.Empty);
        return scope!;
    }

    static Dictionary<string, string> Perms(params (string Name, string Level)[] perms) =>
        perms.ToDictionary(p => p.Name, p => p.Level);

    [Test]
    public void Nothing_asked_for_is_the_whole_installation()
    {
        var (scope, problems) = GitHubTokenScope.Create([], []);
        Assert.That(scope, Is.Null);
        Assert.That(problems, Is.Empty);
        Assert.That(GitHubTokenScope.Describe(null), Is.EqualTo(new[]
        {
            "repositories: every one the app is installed on",
            "permissions: every one the app has",
        }));
    }

    [Test]
    public void Repositories_and_permissions_are_sorted_into_one_canonical_text()
    {
        var scope = Scope(["example/web", "example/api", "Example/api"], ["pull_requests=write", "contents=read"]);

        Assert.That(scope.Canonical(), Is.EqualTo("repos=example/api,example/web;permissions=contents:read,pull_requests:write"));
        Assert.That(scope.RepositoryNames, Is.EqualTo(new[] { "api", "web" }));
        Assert.That(GitHubTokenScope.Describe(scope), Is.EqualTo(new[]
        {
            "repositories: example/api, example/web",
            "permissions: contents read, pull_requests write",
        }));
    }

    [TestCase("repos=example/api;permissions=", ExpectedResult = true)]
    [TestCase("repos=;permissions=contents:read", ExpectedResult = true)]
    [TestCase("repos=example/api,example/web;permissions=contents:read,issues:write", ExpectedResult = true)]
    [TestCase("repos=example/web,example/api;permissions=", ExpectedResult = false)]
    [TestCase("repos=;permissions=", ExpectedResult = false)]
    [TestCase("repos=example/api;permissions=contents:delete", ExpectedResult = false)]
    [TestCase("repos=example/api; permissions=", ExpectedResult = false)]
    [TestCase("repos=example/api;permissions=;x", ExpectedResult = false)]
    [TestCase("permissions=contents:read;repos=", ExpectedResult = false)]
    public bool Parse_takes_only_the_canonical_form(string text) =>
        GitHubTokenScope.Parse(text)?.Canonical() == text;

    [TestCase("api")]
    [TestCase("example/")]
    [TestCase("/api")]
    [TestCase("example/api/extra")]
    [TestCase("example/..")]
    [TestCase("-example/api")]
    [TestCase("example/a;b")]
    [TestCase("example/a,b")]
    public void A_repository_is_owner_slash_name(string repo)
    {
        var (scope, problems) = GitHubTokenScope.Create([repo], []);
        Assert.That(scope, Is.Null);
        Assert.That(problems, Has.Count.EqualTo(1));
    }

    [Test]
    public void Every_repository_has_the_installations_one_owner()
    {
        var (scope, problems) = GitHubTokenScope.Create(["example/api", "other/api"], []);
        Assert.That(scope, Is.Null);
        Assert.That(problems.Single(), Does.Contain("same owner"));
    }

    [TestCase("contents")]
    [TestCase("contents=delete")]
    [TestCase("Contents=read")]
    [TestCase("contents=read=write")]
    [TestCase("contents:read")]
    public void A_permission_is_name_equals_level(string permission) =>
        Assert.That(GitHubTokenScope.Create([], [permission]).Problems, Has.Count.EqualTo(1));

    [Test]
    public void A_permission_asked_for_at_two_levels_is_refused()
    {
        Assert.That(GitHubTokenScope.Create([], ["contents=read", "contents=write"]).Problems.Single(), Does.Contain("twice"));
        Assert.That(GitHubTokenScope.Create([], ["contents=read", "contents=read"]).Problems, Is.Empty);
    }

    [Test]
    public void A_token_exactly_as_asked_passes()
    {
        var scope = Scope(["example/api"], ["contents=read", "pull_requests=write"]);
        Assert.That(scope.Check(["Example/API"], Perms(("contents", "read"), ("pull_requests", "write"))), Is.Null);
        Assert.That(scope.Check(["example/api"], Perms(("contents", "read"), ("metadata", "read"))), Is.Null, "every app has metadata read");
        Assert.That(scope.Check(["example/api"], Perms(("metadata", "write"))), Is.Not.Null);
        Assert.That(scope.Check(["example/api"], Perms(("contents", "read"))), Is.Null, "fewer permissions than asked is narrower, not wider");
        Assert.That(scope.Check(["example/api"], Perms(("pull_requests", "read"))), Is.Null, "a lower level than asked is narrower");
    }

    [Test]
    public void Another_accounts_repository_of_the_same_name_is_wider()
    {
        var scope = Scope(["example/api"], []);
        Assert.That(scope.Check(["other/api"], Perms()), Does.Contain("other/api"));
        Assert.That(scope.Check(null, Perms()), Is.Not.Null, "no repository list is the whole installation");
        Assert.That(scope.Check(["example/api", "example/web"], Perms()), Is.Not.Null);
    }

    [Test]
    public void A_permission_not_asked_for_or_above_its_level_is_wider()
    {
        var scope = Scope([], ["contents=read"]);
        Assert.That(scope.Check(null, Perms(("contents", "write"))), Does.Contain("above read"));
        Assert.That(scope.Check(null, Perms(("contents", "read"), ("administration", "write"))), Does.Contain("administration"));
        Assert.That(scope.Check(null, Perms(("contents", "owner"))), Is.Not.Null, "a level it doesn't know is not trusted");
    }

    [Test]
    public void Without_repositories_any_repository_list_passes()
    {
        var scope = Scope([], ["issues=write"]);
        Assert.That(scope.Check(["example/api", "example/web"], Perms(("issues", "write"))), Is.Null);
        Assert.That(scope.Check(null, Perms(("issues", "write"))), Is.Null);
    }
}
