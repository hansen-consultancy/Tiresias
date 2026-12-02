using NUnit.Framework;
using Tiresias.App.Logic;
using Tiresias.Client;

namespace Tiresias.Tests;

/// <summary>The Installed page's details panel and Publisher column (docs/attack-surface.md, <b>Installed</b>).</summary>
public class InstalledDetailsTests
{
    static readonly ExtensionHost Edge = new("Edge", "msedge.exe", null, "edge://extensions");
    static readonly ExtensionHost Code = new("VS Code", "Code.exe", "code");

    static InstalledExtension Browser(ExtensionSource source = ExtensionSource.User, ExtensionLeftover leftover = ExtensionLeftover.None) =>
        new(Edge, "jmjflgjpcpepeafmmgdpfkogkghcpiha", "1.2", "Edge Add-ons", null, Name: "Relevant text changes", Source: source, Leftover: leftover);

    [TestCase(ExtensionSource.Component, ExtensionLeftover.None, "Installed_RemoveComponent", "Installed_SourceComponent", "Installed_BadgeBuiltIn")]
    [TestCase(ExtensionSource.Policy, ExtensionLeftover.None, "Installed_RemovePolicy", "Installed_SourcePolicy", "Installed_BadgePolicy")]
    [TestCase(ExtensionSource.Bundled, ExtensionLeftover.None, "Installed_RemoveBundled", "Installed_SourceBundled", null)]
    [TestCase(ExtensionSource.OtherProgram, ExtensionLeftover.None, "Installed_RemoveOtherProgram", "Installed_SourceOtherProgram", null)]
    [TestCase(ExtensionSource.User, ExtensionLeftover.None, "Installed_RemoveByHand", "Installed_SourceUser", null)]
    [TestCase(ExtensionSource.Component, ExtensionLeftover.Unlisted, "Installed_RemoveUnlisted", "Installed_SourceUnlisted", "Installed_BadgeLeftover")]
    public void A_browser_extension_says_who_put_it_there_and_how_it_goes(ExtensionSource source, ExtensionLeftover leftover, string removal, string said, string? badge)
    {
        var extension = Browser(source, leftover);

        Assert.That(InstalledDetails.Removal(extension).Key, Is.EqualTo(removal));
        Assert.That(InstalledDetails.Source(extension), Is.EqualTo((said, "Edge")));
        Assert.That(InstalledDetails.Badge(extension), Is.EqualTo(badge));
    }

    [Test]
    public void A_part_of_the_browser_names_the_page_it_doesnt_show_on() =>
        Assert.That(InstalledDetails.Removal(Browser(ExtensionSource.Component)).Arguments, Is.EqualTo(new[] { "Edge", "edge://extensions" }));

    [Test]
    public void An_editor_extension_gives_its_hosts_command_and_a_leftover_says_its_host_is_gone()
    {
        InstalledExtension extension = new(Code, "acme.helper", "1.0", "Acme", null);

        Assert.That(InstalledDetails.Removal(extension), Is.EqualTo(("Installed_RemoveCli", new[] { "VS Code", "code --uninstall-extension acme.helper" })).Using<(string, string[])>(Same));
        Assert.That(InstalledDetails.Removal(extension with { Id = "acme.helper & calc" }).Key, Is.EqualTo("Installed_RemoveByHand"));
        Assert.That(InstalledDetails.Removal(extension with { Leftover = ExtensionLeftover.HostMissing }).Key, Is.EqualTo("Installed_RemoveHostMissing"));
        Assert.That(InstalledDetails.Source(extension with { Leftover = ExtensionLeftover.HostMissing }).Key, Is.EqualTo("Installed_SourceHostMissing"));
    }

    static bool Same((string Key, string[] Arguments) a, (string Key, string[] Arguments) b) => a.Key == b.Key && a.Arguments.SequenceEqual(b.Arguments);

    [Test]
    public void A_program_goes_through_its_manager_settings_or_the_administrator()
    {
        UninstallEntry mine = new(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Acme", "Acme", "1.0", null, false, true);
        var everyone = mine with { Key = @"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Acme" };
        var winget = Packages.Uninstall(new WingetPackage("Acme", "Acme.App", "1.0"), machine: false);

        Assert.That(InstalledDetails.Removal(mine, winget, managed: false).Key, Is.EqualTo("Installed_RemoveWinget"));
        Assert.That(InstalledDetails.Removal(mine, null, managed: true).Key, Is.EqualTo("Installed_RemoveSettings"));
        Assert.That(InstalledDetails.Removal(everyone, null, managed: true).Key, Is.EqualTo("Installed_RemoveManaged"));
        Assert.That(InstalledDetails.Removal(everyone, null, managed: false).Key, Is.EqualTo("Installed_RemoveSettings"));
    }

    [Test]
    public void A_global_tool_gives_its_managers_exact_command()
    {
        GlobalTool tool = new("dotnet", "acme.cli", "1.0.0");

        Assert.That(InstalledDetails.Removal(tool, Packages.Uninstall(tool)).Arguments, Is.EqualTo(new[] { "dotnet tool uninstall --global acme.cli" }));
        Assert.That(InstalledDetails.Removal(new GlobalTool("pipx", "acme", "1.0"), null), Is.EqualTo(("Installed_RemoveToolByHand", new[] { "pipx" })).Using<(string, string[])>(Same));
    }

    [TestCase("dotnet", "Acme.Cli", "1.0.0", "https://osv.dev/list?q=Acme.Cli&ecosystem=NuGet")]
    [TestCase("npm", "@acme/cli", "2.0.0", "https://osv.dev/list?q=%40acme%2Fcli&ecosystem=npm")]
    [TestCase("cargo", "acme", "0.1.0", "https://osv.dev/list?q=acme&ecosystem=crates.io")]
    [TestCase("dotnet", "Acme.Cli", null, null)]
    [TestCase("winget", "Acme.App", "1.0", null)]
    public void A_tools_OSV_page_lists_its_packages_advisories(string manager, string id, string? version, string? expected) =>
        Assert.That(InstalledDetails.OsvPage(new(manager, id, version))?.AbsoluteUri, Is.EqualTo(expected));

    [Test]
    public void Copied_details_skip_empty_values()
    {
        var text = InstalledDetails.Copy("Acme", [("Version", "1.0"), ("Source", ""), ("Folder", @"C:\Acme")]);

        Assert.That(text, Is.EqualTo(string.Join(Environment.NewLine, "Acme", "Version: 1.0", @"Folder: C:\Acme")));
    }

    [Test]
    public void A_clean_up_takes_the_one_folder_all_of_a_hosts_leftovers_share()
    {
        var root = Path.Combine("home", ".vscode", "extensions");
        InstalledExtension Left(string id, string? folder) => new(Code, id, "1", null, null, Folder: folder, Leftover: ExtensionLeftover.HostMissing);

        Assert.That(InstalledDetails.LeftoverRoot([Left("a.one", Path.Combine(root, "a.one-1")), Left("a.two", Path.Combine(root, "a.two-1"))]), Is.EqualTo(root));
        Assert.That(InstalledDetails.LeftoverRoot([Left("a.one", Path.Combine(root, "a.one-1")), Left("a.two", Path.Combine("elsewhere", "a.two-1"))]), Is.Null);
        Assert.That(InstalledDetails.LeftoverRoot([Left("a.one", Path.Combine(root, "a.one-1")), Left("a.two", null)]), Is.Null);
        Assert.That(InstalledDetails.LeftoverRoot([Left("a.one", Path.Combine(root, "a.one-1")) with { Leftover = ExtensionLeftover.Unlisted }]), Is.Null);
        Assert.That(InstalledDetails.LeftoverRoot([]), Is.Null);
    }

    [Test]
    public void Trust_is_for_a_checked_publisher_and_the_picker_keeps_what_it_names()
    {
        var acme = Publisher.Marketplace("p1", "Acme")!;
        var trusting = Dismissals.Empty.Trust(acme, DateTimeOffset.UnixEpoch);

        Assert.That(InstalledTrust.Of(null, trusting), Is.EqualTo(PublisherTrust.Unverified));
        Assert.That(InstalledTrust.Of(acme, trusting), Is.EqualTo(PublisherTrust.Trusted));
        Assert.That(InstalledTrust.Of(acme, Dismissals.Empty), Is.EqualTo(PublisherTrust.Verified));
        Assert.That(Enum.GetValues<PublisherTrust>().Where(t => InstalledTrust.Keeps(PublisherFilter.All, t)).Count(), Is.EqualTo(3));
        Assert.That(Enum.GetValues<PublisherTrust>().Where(t => InstalledTrust.Keeps(PublisherFilter.Trusted, t)), Is.EqualTo(new[] { PublisherTrust.Trusted }));
        Assert.That(Enum.GetValues<PublisherTrust>().Where(t => InstalledTrust.Keeps(PublisherFilter.Verified, t)), Is.EqualTo(new[] { PublisherTrust.Verified }));
        Assert.That(Enum.GetValues<PublisherTrust>().Where(t => InstalledTrust.Keeps(PublisherFilter.Unverified, t)), Is.EqualTo(new[] { PublisherTrust.Unverified }));
    }
}
