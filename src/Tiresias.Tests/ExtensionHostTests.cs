using NUnit.Framework;
using Tiresias.Client;

namespace Tiresias.Tests;

public class ExtensionHostTests
{
    static readonly DateTimeOffset Now = new(2026, 11, 19, 10, 0, 0, TimeSpan.Zero);
    static readonly ExtensionHost Edge = new("Edge", "msedge.exe", null, "edge://extensions");
    static readonly ExtensionHost Firefox = new("Firefox", "firefox.exe", null, "about:addons");
    static readonly ExtensionHost VisualStudio = new("Visual Studio", "devenv.exe", null, "Extensions, Manage Extensions");
    const string Id = "abcdefghijklmnopabcdefghijklmnop";

    static InstalledExtension? Chromium(string manifest, Func<string, string?>? messages = null, string id = Id) =>
        Doctor.ChromiumExtension(Edge, id, manifest, messages ?? (_ => null), Now);

    static IEnumerable<InstalledExtension> Unpacked(string preferences, Func<string, string?>? read = null) =>
        Doctor.UnpackedChromiumExtensions(Edge, preferences, read ?? (_ => null));

    [Test]
    public void An_unpacked_extension_comes_from_the_preferences_with_an_unknown_publisher()
    {
        var found = Unpacked($$"""
            { "extensions": { "settings": {
                "{{Id}}": { "location": 4, "path": "C:\\dev\\helper", "last_update_time": "13438465956610184",
                    "manifest": { "name": "Acme Helper", "version": "0.1.0", "update_url": "https://clients2.google.com/service/update2/crx" } },
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": { "location": 1, "path": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\\1.0_0", "manifest": { "name": "Store" } },
                "cccccccccccccccccccccccccccccccc": { "location": 5, "manifest": { "name": "Built in" } }
            } } }
            """).ToList();

        // A drive-letter path is a full path, and so its folder, only on Windows.
        Assert.That(found, Is.EqualTo(new[] { new InstalledExtension(Edge, Id, "0.1.0", null, DateTimeOffset.FromFileTime(134384659566101840).ToUniversalTime(), Name: "Acme Helper",
            Folder: Path.IsPathFullyQualified(@"C:\dev\helper") ? @"C:\dev\helper" : null) }));
    }

    [Test, Platform("Win")]
    public void One_loaded_from_a_programs_folder_is_part_of_the_browser_and_from_the_command_line_another_programs()
    {
        var found = Doctor.UnpackedChromiumExtensions(Edge, $$"""
            { "extensions": { "settings": {
                "{{Id}}": { "location": 8, "path": "C:\\Programs\\Opera GX\\resources\\hints", "manifest": { "name": "Rich Hints Agent" } },
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": { "location": 8, "path": "C:\\Tools\\helper", "manifest": { "name": "Helper" } },
                "cccccccccccccccccccccccccccccccc": { "location": 4, "path": "C:\\dev\\mine", "manifest": { "name": "Mine" } }
            } } }
            """, _ => null, folder => folder.StartsWith(@"C:\Programs\", StringComparison.OrdinalIgnoreCase)).ToList();

        Assert.That(found.Select(e => (e.Name, e.Source, e.Folder)), Is.EqualTo(new[]
        {
            ("Rich Hints Agent", ExtensionSource.Component, @"C:\Programs\Opera GX\resources\hints"),
            ("Helper", ExtensionSource.OtherProgram, @"C:\Tools\helper"),
            ("Mine", ExtensionSource.User, @"C:\dev\mine"),
        }));
        Assert.That(found.Select(e => e.Removable), Is.EqualTo(new[] { false, true, true }));
    }

    [Test]
    public void The_preferences_say_who_put_each_extension_there()
    {
        var sources = Doctor.ChromiumSources("""
            { "extensions": { "settings": {
                "a": { "location": 1 },
                "b": { "location": 1, "was_installed_by_default": true },
                "c": { "location": 5 },
                "d": { "location": 10 },
                "e": { "location": 3 },
                "f": { "location": 6, "was_installed_by_oem": true },
                "g": { "location": 9 },
                "h": { "location": 7 },
                "i": { "location": 4 },
                "j": { "location": "1" }
            }, "opsettings": { "k": { "location": 5 } } } }
            """);

        Assert.That(sources, Is.EqualTo(new Dictionary<string, ExtensionSource>
        {
            ["a"] = ExtensionSource.User, ["b"] = ExtensionSource.Bundled, ["c"] = ExtensionSource.Component, ["d"] = ExtensionSource.Component,
            ["e"] = ExtensionSource.OtherProgram, ["f"] = ExtensionSource.OtherProgram, ["g"] = ExtensionSource.Policy, ["h"] = ExtensionSource.Policy,
            ["i"] = ExtensionSource.User, ["j"] = ExtensionSource.User, ["k"] = ExtensionSource.Component,
        }));
    }

    [TestCase(null)]
    [TestCase("not json")]
    [TestCase("""{ "profile": {} }""")]
    [TestCase("""{ "extensions": { "settings": [] } }""")]
    public void Preferences_without_extension_settings_say_nothing(string? preferences) =>
        Assert.That(Doctor.ChromiumSources(preferences), Is.Null);

    [Test]
    public void A_component_or_a_policys_extension_cant_be_removed_by_the_user_nor_a_leftover()
    {
        InstalledExtension mine = new(Edge, Id, "1", null, null);

        Assert.That(mine.Removable, Is.True);
        Assert.That((mine with { Source = ExtensionSource.Bundled }).Removable, Is.True);
        Assert.That((mine with { Source = ExtensionSource.Component }).Removable, Is.False);
        Assert.That((mine with { Source = ExtensionSource.Policy }).Removable, Is.False);
        Assert.That((mine with { Leftover = ExtensionLeftover.Unlisted }).Removable, Is.False);
    }

    static readonly ExtensionHost Code = new("VS Code", "Code.exe", "code");

    [Test]
    public void An_editor_is_installed_while_its_program_or_command_is_there()
    {
        var programs = Path.Combine("home", "Programs", "Microsoft VS Code");
        var bin = Path.Combine("home", "tools", "bin");
        HashSet<string> files = [Path.Combine(programs, "Code.exe"), Path.Combine(bin, "code.cmd")];

        Assert.That(Doctor.HostInstalled(Code, [programs], files.Contains), Is.True);
        Assert.That(Doctor.HostInstalled(Code, ["", bin], files.Contains), Is.True);
        Assert.That(Doctor.HostInstalled(Code, [Path.Combine("home", "elsewhere")], files.Contains), Is.False);
        Assert.That(Doctor.HostInstalled(Code, [], files.Contains), Is.False);
        Assert.That(Doctor.HostInstalled(Edge, [bin], files.Contains), Is.False);
    }

    [Test, Platform("Win")] // a drive-letter path is a full path only on Windows
    public void Without_a_recorded_manifest_the_folders_own_is_read()
    {
        List<string> asked = [];
        var found = Unpacked($$"""{ "extensions": { "opsettings": { "{{Id}}": { "location": 8, "path": "C:\\dev\\helper" } } } }""",
            path => { asked.Add(path); return path.EndsWith("manifest.json", StringComparison.Ordinal) ? """{ "name": "__MSG_n__", "default_locale": "en" }""" : """{ "n": { "message": "Acme Helper" } }"""; }).Single();

        Assert.That(found.Name, Is.EqualTo("Acme Helper"));
        Assert.That(asked, Is.EqualTo(new[] { @"C:\dev\helper\manifest.json", @"C:\dev\helper\_locales\en\messages.json" }));
    }

    [TestCase(@"\\\\server\\share\\helper")]
    [TestCase(@"relative\\helper")]
    public void A_folder_on_a_share_or_relative_is_never_read(string path)
    {
        var read = false;
        var found = Unpacked($$"""{ "extensions": { "settings": { "{{Id}}": { "location": 4, "path": "{{path}}" } } } }""", _ => { read = true; return null; });

        Assert.That(found, Is.Empty);
        Assert.That(read, Is.False);
    }

    [TestCase(null)]
    [TestCase("not json")]
    [TestCase("""{ "extensions": [] }""")]
    [TestCase("""{ "extensions": { "settings": { "abcdefghijklmnopabcdefghijklmnop": { "location": "4" } } } }""")]
    public void Damaged_preferences_name_none(string? preferences) =>
        Assert.That(Doctor.UnpackedChromiumExtensions(Edge, preferences, _ => null), Is.Empty);

    [Test]
    public void A_store_extension_names_its_store_as_publisher()
    {
        var extension = Chromium("""{ "name": "Acme Helper", "version": "1.2.0", "update_url": "https://clients2.google.com/service/update2/crx" }""");

        Assert.That(extension, Is.EqualTo(new InstalledExtension(Edge, Id, "1.2.0", "Chrome Web Store", Now, Name: "Acme Helper")));
        Assert.That(Chromium("""{ "name": "X", "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx" }""")?.Publisher, Is.EqualTo("Edge Add-ons"));
        Assert.That(Chromium("""{ "name": "X", "update_url": "https://extension-updates.opera.com/api/omaha/update/" }""")?.Publisher, Is.EqualTo("Opera add-ons"));
    }

    [TestCase("""{ "name": "X" }""")]
    [TestCase("""{ "name": "X", "update_url": "https://updates.example.com/crx" }""")]
    [TestCase("""{ "name": "X", "update_url": "http://clients2.google.com/service/update2/crx" }""")]
    public void One_from_anywhere_else_has_an_unknown_publisher(string manifest) =>
        Assert.That(Chromium(manifest)?.Publisher, Is.Null);

    [Test]
    public void A_localized_name_comes_from_the_default_locale_ignoring_case()
    {
        string? asked = null;
        var extension = Chromium("""{ "name": "__MSG_extName__", "default_locale": "en_US" }""",
            locale => { asked = locale; return """{ "EXTNAME": { "message": "Acme Helper" } }"""; });

        Assert.That(asked, Is.EqualTo("en_US"));
        Assert.That(extension?.Name, Is.EqualTo("Acme Helper"));
    }

    [Test]
    public void A_locale_that_isnt_a_folder_name_is_never_read()
    {
        var read = false;
        var extension = Chromium("""{ "name": "__MSG_n__", "default_locale": "..\\..\\x" }""", _ => { read = true; return null; });

        Assert.That(read, Is.False);
        Assert.That(extension?.Name, Is.Null);
        Assert.That(extension?.Label, Is.EqualTo(Id));
    }

    [Test]
    public void Themes_bad_ids_and_damaged_manifests_are_left_out()
    {
        Assert.That(Chromium("""{ "name": "Dark", "theme": { "colors": {} } }"""), Is.Null);
        Assert.That(Chromium("""{ "name": "X" }""", id: "not-an-id"), Is.Null);
        Assert.That(Chromium("not json"), Is.Null);
        Assert.That(Chromium("[]"), Is.Null);
    }

    [Test]
    public void Firefox_lists_what_the_user_installed_and_has_on()
    {
        const string json = """
            { "addons": [
              { "id": "acme@example.com", "type": "extension", "location": "app-profile", "version": "2.0", "signedState": 2,
                "updateDate": 1763200000000, "defaultLocale": { "name": "Acme" } },
              { "id": "self@example.com", "type": "extension", "location": "app-profile", "version": "0.1", "signedState": 0 },
              { "id": "off@example.com", "type": "extension", "location": "app-profile", "userDisabled": true },
              { "id": "builtin@mozilla.org", "type": "extension", "location": "app-builtin" },
              { "id": "dict@example.com", "type": "dictionary", "location": "app-profile" }
            ] }
            """;

        Assert.That(Doctor.FirefoxExtensions(Firefox, json), Is.EqualTo(new InstalledExtension[]
        {
            new(Firefox, "acme@example.com", "2.0", "Firefox Add-ons", DateTimeOffset.FromUnixTimeMilliseconds(1763200000000), Name: "Acme"),
            new(Firefox, "self@example.com", "0.1", null, null),
        }));
    }

    [TestCase(null)]
    [TestCase("{}")]
    [TestCase("""{ "addons": 3 }""")]
    public void A_missing_or_odd_Firefox_file_lists_nothing(string? json) =>
        Assert.That(Doctor.FirefoxExtensions(Firefox, json), Is.Empty);

    [Test]
    public void A_number_written_as_text_counts_as_missing()
    {
        var found = Doctor.FirefoxExtensions(Firefox, """
            { "addons": [ { "id": "a@example.com", "type": "extension", "location": "app-profile", "signedState": "2", "updateDate": "1" } ] }
            """).Single();

        Assert.That((found.Publisher, found.Updated), Is.EqualTo(((string?)null, (DateTimeOffset?)null)));
    }

    [Test]
    public void Visual_Studio_reads_the_manifest_identity()
    {
        const string manifest = """
            <?xml version="1.0" encoding="utf-8"?>
            <PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
              <Metadata>
                <Identity Id="Acme.Tools.1234" Version="3.1" Language="en-US" Publisher="Acme" />
                <DisplayName>Acme Tools</DisplayName>
              </Metadata>
            </PackageManifest>
            """;

        Assert.That(Doctor.VisualStudioExtension(VisualStudio, manifest, Now),
            Is.EqualTo(new InstalledExtension(VisualStudio, "Acme.Tools.1234", "3.1", "Acme", Now, Name: "Acme Tools")));
    }

    [TestCase(null)]
    [TestCase("not xml")]
    [TestCase("""<PackageManifest xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata /></PackageManifest>""")]
    [TestCase("""<!DOCTYPE x [<!ENTITY e "x">]><PackageManifest xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata><Identity Id="&e;" /></Metadata></PackageManifest>""")]
    public void A_damaged_or_DTD_carrying_manifest_is_left_out(string? manifest) =>
        Assert.That(Doctor.VisualStudioExtension(VisualStudio, manifest, Now), Is.Null);

    [Test]
    public void A_browser_extension_in_a_browser_that_used_a_credential_says_where_to_remove_it()
    {
        var extension = new InstalledExtension(Edge, Id, "1.0", null, Now, Name: "Acme Helper");

        var finding = Doctor.AttackSurface([extension], [], [new(@"C:\Program Files\Edge\msedge.exe", "github", Now.AddDays(-1))], [], Now).Single();

        Assert.That(finding.Name, Is.EqualTo("Acme Helper in Edge (unknown publisher)"));
        Assert.That(finding.Fix, Is.EqualTo(new RemoveExtensionByHand(Edge, "Acme Helper")));
        Assert.That(finding.Fix!.Instruction, Is.EqualTo("remove Acme Helper in Edge, edge://extensions"));
        Assert.That(finding.Signer, Is.Null);
    }
}
