using Tiresias.Access;
using Tiresias.Client;
using Tiresias.Policy;

namespace Tiresias.Tests;

public class SsmsPlanTests
{
    static Grant SqlGrant(string name, bool logins = true, bool elevation = false) =>
        new(name, name, new(new HashSet<string>(), []), RequiresElevation: elevation, IssuesLogins: logins);

    static readonly Service Db = new("shop-db", new Uri("mssql://sql.example.com/shop"),
        [SqlGrant("read"), SqlGrant("write"), SqlGrant("admin", elevation: true)]);

    const string Secret = "s3cr;et=x\"y";

    [Test]
    public void The_grant_is_read_unless_a_ceiling_is_given()
    {
        Assert.That(SsmsPlan.PickGrant(Db, null), Is.EqualTo(new GrantPick(Db.Grants[0], false, false)));
        Assert.That(SsmsPlan.PickGrant(Db, "write"), Is.EqualTo(new GrantPick(Db.Grants[1], false, false)));
        Assert.That(SsmsPlan.PickGrant(Db, "read"), Is.EqualTo(new GrantPick(Db.Grants[0], false, false)));
    }

    [Test]
    public void A_ceiling_needing_elevation_falls_back_to_the_grant_below_and_is_flagged()
    {
        Assert.That(SsmsPlan.PickGrant(Db, "admin"), Is.EqualTo(new GrantPick(Db.Grants[1], true, false)));
        var writeNeedsElevation = Db with { Grants = [SqlGrant("read"), SqlGrant("write", elevation: true)] };
        Assert.That(SsmsPlan.PickGrant(writeNeedsElevation, "write"), Is.EqualTo(new GrantPick(writeNeedsElevation.Grants[0], true, false)));
    }

    [Test]
    public void An_unknown_ceiling_is_flagged_not_reported_as_no_login_grant()
    {
        Assert.That(SsmsPlan.PickGrant(Db, "owner"), Is.EqualTo(new GrantPick(null, false, true)));
    }

    [Test]
    public void No_login_grant_and_non_sql_services_give_no_grant()
    {
        Assert.That(SsmsPlan.PickGrant(Db with { Grants = [SqlGrant("read", logins: false)] }, null), Is.EqualTo(new GrantPick(null, false, false)));
        Assert.That(SsmsPlan.PickGrant(Db with { Upstream = new Uri("https://api.example.com/") }, null), Is.EqualTo(new GrantPick(null, false, false)));
        Assert.That(SsmsPlan.PickGrant(Db with { Upstream = new Uri("https://api.example.com/") }, "write"), Is.EqualTo(new GrantPick(null, false, false)));
    }

    [Test]
    public void Without_a_read_grant_the_default_is_the_least_privileged_login_grant()
    {
        var db = Db with { Grants = [SqlGrant("reader", logins: false), SqlGrant("viewer"), SqlGrant("editor"), SqlGrant("owner", elevation: true)] };
        Assert.That(SsmsPlan.PickGrant(db, null), Is.EqualTo(new GrantPick(db.Grants[1], false, false)));
    }

    [Test]
    public void The_request_is_capped_at_the_picked_grant_with_a_default_purpose()
    {
        var request = SsmsPlan.Request(Db, Db.Grants[0], null);
        Assert.That(request, Is.EqualTo(new AccessRequest("ssms", null, "shop-db", "read", "open in SSMS", TimeSpan.FromMinutes(5))));
        Assert.That(SsmsPlan.Request(Db, Db.Grants[0], "  ").Purpose, Is.EqualTo("open in SSMS"));
        Assert.That(SsmsPlan.Request(Db, Db.Grants[1], "fix order 42").Purpose, Is.EqualTo("fix order 42"));
        Assert.That(Consent.Validate(request, Db), Is.Empty);
    }

    [Test]
    public void The_request_round_trips_through_a_mint_approval()
    {
        var request = SsmsPlan.Request(Db, Db.Grants[1], "fix order 42");
        Assert.That(Approval.ForMint("lease", request, DateTimeOffset.UtcNow).ToAccessRequest(), Is.EqualTo(request));
    }

    [Test]
    public void Consent_lines_lead_with_what_happens_then_describe_the_request()
    {
        var request = SsmsPlan.Request(Db, Db.Grants[0], null);
        var lines = SsmsPlan.ConsentLines(Db, Db.Grants[0], request);
        var describe = Consent.Describe(request, Db);
        Assert.That(lines.TakeLast(describe.Count), Is.EqualTo(describe));
        Assert.That(lines[0], Is.EqualTo("Opens SSMS as the read login for shop-db."));
        Assert.That(lines.Take(3), Has.Some.Contains("clipboard").And.Contains("45 s"));
        Assert.That(lines.Take(3), Has.Some.Contains("shared with apps"));
        Assert.That(lines, Has.None.Contains("needs elevation"));
        Assert.That(SsmsPlan.ConsentLines(Db, Db.Grants[0], request, downgraded: true), Has.Some.Contains("this uses read"));
    }

    [TestCase("Data Source=sql.example.com;Initial Catalog=shop;User ID=tir_read;Password=pw")]
    [TestCase("Server=sql.example.com;Database=shop;UID=tir_read;PWD=pw")]
    [TestCase("Addr=sql.example.com;database=shop;User=tir_read;pwd=pw")]
    [TestCase("address=sql.example.com;initial catalog=shop;uid=tir_read;password=pw")]
    [TestCase("Network Address=sql.example.com;Initial Catalog=shop;User Id=tir_read;Password=pw")]
    [TestCase("  Data Source = sql.example.com ; Initial Catalog = shop ; User ID = tir_read ; Password = pw ")]
    public void Broker_shaped_and_hand_written_strings_give_the_same_target(string connectionString)
    {
        var target = SsmsPlan.Target(connectionString)!;
        Assert.That((target.Server, target.Database, target.User, target.Password), Is.EqualTo(("sql.example.com", "shop", "tir_read", "pw")));
        Assert.That(target.Notes, Is.Empty);
    }

    [TestCase("Trust Server Certificate=True")]
    [TestCase("TrustServerCertificate=yes")]
    [TestCase("trustservercertificate=TRUE")]
    public void A_trusted_server_certificate_is_noted(string setting)
    {
        var target = SsmsPlan.Target($"Server=sql.example.com;Database=shop;UID=u;PWD=pw;{setting}")!;
        Assert.That(target.Notes, Is.EqualTo(new[] { SsmsNote.TickTrustServerCertificate }));
    }

    [TestCase("True", true)]
    [TestCase("yes", true)]
    [TestCase("Mandatory", true)]
    [TestCase("False", false)]
    [TestCase("Optional", false)]
    public void Encrypt_is_noted_only_when_it_is_required(string value, bool noted)
    {
        var target = SsmsPlan.Target($"Server=sql.example.com;Database=shop;UID=u;PWD=pw;Encrypt={value}")!;
        Assert.That(target.Notes.Contains(SsmsNote.TickEncrypt), Is.EqualTo(noted));
    }

    [Test]
    public void No_database_is_noted_and_gives_no_database()
    {
        var target = SsmsPlan.Target("Server=sql.example.com;UID=u;PWD=pw;TrustServerCertificate=true;Encrypt=strict")!;
        Assert.That(target.Database, Is.Null);
        Assert.That(target.Notes, Is.EqualTo(new[] { SsmsNote.NoDatabase, SsmsNote.TickTrustServerCertificate, SsmsNote.TickEncryptStrict }));
    }

    [Test]
    public void Strict_encryption_is_noted_as_strict_not_mandatory()
    {
        var target = SsmsPlan.Target("Server=sql.example.com;Database=shop;UID=u;PWD=pw;Encrypt=Strict")!;
        Assert.That(target.Notes, Is.EqualTo(new[] { SsmsNote.TickEncryptStrict }));
    }

    [Test]
    public void A_password_keeps_its_quoted_spaces()
    {
        Assert.That(SsmsPlan.Target("Server=sql.example.com;UID=u;PWD=' pw '")!.Password, Is.EqualTo(" pw "));
    }

    [Test]
    public void An_empty_synonym_falls_through_to_the_next()
    {
        Assert.That(SsmsPlan.Target("Data Source=;Server=sql.example.com;UID=u;PWD=pw")!.Server, Is.EqualTo("sql.example.com"));
    }

    [TestCase("Password='s3cr;et=x\"y'")]
    [TestCase("Password=\"s3cr;et=x\"\"y\"")]
    public void Passwords_with_separators_and_quotes_are_read_whole(string password)
    {
        var target = SsmsPlan.Target($"Server=sql.example.com;Database=shop;User ID=u;{password}")!;
        Assert.That(target.Password, Is.EqualTo(Secret));
        Assert.That(target.ToString(), Does.Not.Contain(Secret).And.Not.Contain("s3cr"));
    }

    [TestCase("Server=sql.example.com;Database=shop;User ID=u;Password='s3cr;et=x\"y")]
    [TestCase("Server=sql.example.com;Database=shop;Password=s3cr;et;User ID=u")]
    [TestCase("Database=shop;User ID=u;Password=s3cr")]
    [TestCase("Server=sql.example.com;Database=shop;Password=s3cr")]
    [TestCase("Server=sql.example.com;Database=shop;User ID=u")]
    [TestCase("Server=;Database=shop;User ID=u;Password=s3cr")]
    [TestCase("not a connection string s3cr")]
    [TestCase("")]
    public void Malformed_or_incomplete_strings_give_no_target(string connectionString)
    {
        Assert.That(SsmsPlan.Target(connectionString), Is.Null);
    }

    [Test]
    public void The_target_never_prints_its_password()
    {
        var target = new SsmsTarget("sql.example.com", "shop", "tir_read", Secret, [SsmsNote.NoDatabase]);
        Assert.That(target.ToString(), Is.EqualTo("tir_read@sql.example.com/shop"));
    }

    [TestCase(@"sql.example.com\SQLEXPRESS")]
    [TestCase("sql.example.com,1433")]
    [TestCase("tcp:sql.example.com,1433")]
    public void Arguments_carry_named_instances_and_ports_as_one_value(string server)
    {
        var target = SsmsPlan.Target($"Data Source={server};Initial Catalog=shop;User ID=tir_read;Password=pw")!;
        Assert.That(SsmsPlan.Arguments(target), Is.EqualTo(new[] { "-S", server, "-d", "shop", "-U", "tir_read" }));
    }

    [Test]
    public void No_database_means_no_database_switch()
    {
        var target = SsmsPlan.Target("Server=sql.example.com;User ID=tir_read;Password=pw")!;
        Assert.That(SsmsPlan.Arguments(target), Is.EqualTo(new[] { "-S", "sql.example.com", "-U", "tir_read" }));
    }

    [Test]
    public void Per_database_and_server_mode_strings_give_the_same_server_and_user()
    {
        var database = SsmsPlan.Arguments(SsmsPlan.Target("Data Source=sql.example.com;Initial Catalog=shop;User ID=tir_read;Password=a")!)!;
        var server = SsmsPlan.Arguments(SsmsPlan.Target("Server=sql.example.com;Database=shop;UID=tir_read;PWD=b;TrustServerCertificate=True")!)!;
        Assert.That(server, Is.EqualTo(database));
    }

    [TestCase("-E", "shop", "u")]
    [TestCase("sql.example.com", "-nosplash", "u")]
    [TestCase("sql.example.com", "shop", "-u")]
    [TestCase("sql.example.com\n-E", "shop", "u")]
    [TestCase("sql.example.com", "sh\top", "u")]
    [TestCase("sql.example.com", "shop", "u\0")]
    [TestCase("/E", "shop", "u")]
    [TestCase("sql.example.com", "/nosplash", "u")]
    [TestCase(" sql.example.com", "shop", "u")]
    [TestCase("sql.example.com", "shop", "u ")]
    public void Values_that_could_read_as_another_switch_are_refused(string server, string database, string user)
    {
        Assert.That(SsmsPlan.Arguments(new SsmsTarget(server, database, user, "pw", [])), Is.Null);
    }

    [Test]
    public void The_password_is_never_an_argument()
    {
        var target = SsmsPlan.Target($"Server=sql.example.com;Database=shop;User ID=u;Password='{Secret}'")!;
        Assert.That(SsmsPlan.Arguments(target), Has.None.Contains("s3cr"));
    }

    [Test]
    public void The_newest_existing_local_ssms_is_chosen()
    {
        SsmsCandidate[] found =
        [
            new(new Version(18, 12), @"C:\Program Files (x86)\Microsoft SQL Server Management Studio 18\Common7\IDE\Ssms.exe"),
            new(new Version(22, 1), @"C:\Program Files\Microsoft SQL Server Management Studio 22\Release\Common7\IDE\SSMS.exe"),
            new(new Version(20, 2), @"C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\ssms.exe"),
            new(null, @"D:\Tools\ssms.exe"),
        ];
        Assert.That(SsmsPlan.ChooseExe(found, _ => true), Is.EqualTo(found[1].Path));
        Assert.That(SsmsPlan.ChooseExe(found, p => p != found[1].Path), Is.EqualTo(found[2].Path));
        Assert.That(SsmsPlan.ChooseExe([found[3], found[0]], _ => true), Is.EqualTo(found[0].Path));
        Assert.That(SsmsPlan.ChooseExe([found[3]], _ => true), Is.EqualTo(found[3].Path));
    }

    [TestCase(@"ssms.exe")]
    [TestCase(@"Common7\IDE\ssms.exe")]
    [TestCase(@"\\fileserver.example.com\share\ssms.exe")]
    [TestCase(@"\\?\C:\Program Files\SSMS\ssms.exe")]
    [TestCase(@"C:ssms.exe")]
    [TestCase(@"C:\Program Files\SSMS\notssms.exe")]
    [TestCase(@"C:\Program Files\SSMS\ssms.exe.bat")]
    [TestCase(@"C:\Program Files\SSMS\ssms.cmd")]
    [TestCase(@"C:\Program Files\SSMS\..\Evil\ssms.exe")]
    public void Relative_remote_and_other_paths_are_skipped(string path)
    {
        Assert.That(SsmsPlan.ChooseExe([new(new Version(99, 0), path)], _ => true), Is.Null);
    }

    [Test]
    public void Nothing_found_or_nothing_existing_chooses_nothing()
    {
        Assert.That(SsmsPlan.ChooseExe([], _ => true), Is.Null);
        Assert.That(SsmsPlan.ChooseExe([new(new Version(21, 0), @"C:\SSMS\ssms.exe")], _ => false), Is.Null);
    }
}
