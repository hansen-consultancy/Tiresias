using System.Text;
using System.Text.RegularExpressions;
using Tiresias.App.Logic;
using Tiresias.Broker;
using Tiresias.Client;

namespace Tiresias.Tests;

public class SqlSchemaTests
{
    [Test]
    public void The_shipped_script_stamps_the_version_the_broker_calls_current_as_its_last_step()
    {
        var script = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Tiresias.Broker", "sql", "01-tiresias-broker.sql"));
        var stamp = Regex.Match(script, @"CREATE OR ALTER PROCEDURE tir\.SchemaVersion\s+@Version\s+int\s+OUTPUT,[^\n]*\n\s*@Signatures[^\n]*OUTPUT,[\s\S]*?AS\s+BEGIN\s+SET NOCOUNT ON;\s+SET @BrokerVersion = (\d+);[\s\S]*?\nEND;\r?\nGO\r?\n");

        Assert.That(stamp.Success);
        Assert.That(int.Parse(stamp.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture), Is.EqualTo(SqlSchema.Current));
        var after = script[(stamp.Index + stamp.Length)..];
        // Only the signing loop over the six, the grant and the closing PRINT may follow the stamp.
        Assert.That(Regex.IsMatch(after, @"\b(CREATE|ALTER|DROP|INSERT|UPDATE|DELETE)\s"), Is.False, "only the signatures, the grant and the commit may follow the stamp");
        Assert.That(after, Does.Contain("(N'tir.SchemaVersion')").And.Contain("BY CERTIFICATE tiresias_broker_signing;"));
        Assert.That(after, Does.Contain("GRANT EXECUTE ON OBJECT::tir.SchemaVersion TO tiresias_provisioner;"));
    }

    [Test]
    public void The_versions_are_ordered() =>
        Assert.That(new[] { SqlSchema.Unversioned, SqlSchema.Required, SqlSchema.Recommended, SqlSchema.Current },
            Is.Ordered.And.All.GreaterThan(0).And.All.LessThanOrEqualTo(SqlSchema.Current));

    [Test]
    public void A_database_set_up_by_0_6_0_still_issues_logins_with_a_warning() =>
        Assert.That(SqlSchema.Assess(SqlSchema.Unversioned), Is.EqualTo(SqlSchemaStatus.Outdated));

    [TestCase(SqlSchema.Required - 1, SqlSchemaStatus.Refused)]
    [TestCase(SqlSchema.Recommended, SqlSchemaStatus.Ok)]
    [TestCase(SqlSchema.Current + 1, SqlSchemaStatus.Ok)]
    public void A_version_is_assessed_against_required_and_recommended(int version, SqlSchemaStatus expected) =>
        Assert.That(SqlSchema.Assess(version), Is.EqualTo(expected));

    [Test]
    public void The_refusal_names_the_database_and_the_upgrade_step()
    {
        var message = new SqlSchemaTooOldException(0, "AppDb").Message;
        Assert.That(message, Does.Contain("AppDb").And.Contain($"at least {SqlSchema.Required}")
            .And.Contain("Set up a SQL Server").And.Contain("01-tiresias-broker.sql"));
    }

    static DoctorBrokerAnswer Answer(int status, string body) => new(status, Encoding.UTF8.GetBytes(body));

    static readonly DoctorSqlService AppDb = new("appdb", "sql.example.com", "AppDb");

    static DoctorCheck Check(DoctorBrokerAnswer? answer) => Doctor.SqlSchema([(AppDb, answer)]).Single();

    [Test]
    public void Doctor_is_ok_at_the_recommended_version() =>
        Assert.That(Check(Answer(200, """{"version":2,"required":1,"recommended":2}""")),
            Is.EqualTo(new DoctorCheck("SQL setup for appdb", DoctorStatus.Ok, "version 2")));

    [Test]
    public void Doctor_warns_below_the_recommended_version_with_the_upgrade_instruction()
    {
        var check = Check(Answer(200, """{"version":1,"required":1,"recommended":2}"""));
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Warn));
        Assert.That(check.Detail, Does.StartWith("version 1; 2 is recommended"));
        Assert.That(check.Fix, Is.EqualTo(new UpgradeSqlSetup("appdb", "sql.example.com", "AppDb")));
        Assert.That(check.Fix!.Instruction, Does.Contain("Set up a SQL Server for sql.example.com (AppDb) as appdb").And.Contain("01-tiresias-broker.sql"));
        Assert.That(check.IsFinding);
        // The app's button opens its SQL Server setup on that service, which runs the script again.
        Assert.That(FindingView.Button(check.Fix), Is.EqualTo((FixAction.SetUpSqlServer, "Finding_FixSqlAgain")));
    }

    [Test]
    public void Doctor_fails_below_the_required_version()
    {
        var check = Check(Answer(200, """{"version":1,"required":2,"recommended":3}"""));
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Fail));
        Assert.That(check.Detail, Does.Contain("issues no logins for appdb"));
    }

    [TestCase(null, "skipped: the broker didn't answer")]
    [TestCase(503, "skipped: locked; unlock the app to check")]
    [TestCase(502, "skipped: SQL Server didn't answer the broker, or refused the provisioner")]
    [TestCase(200, "skipped: the broker answered 200")]
    public void Doctor_skips_without_an_answer(int? status, string detail)
    {
        var body = status switch { 503 => """{"reason":"no-lease"}""", 502 => """{"reason":"sql-error","number":18456}""", _ => """{"version":"two"}""" };
        var check = Check(status is { } s ? Answer(s, body) : null);
        Assert.That((check.Status, check.Detail), Is.EqualTo((DoctorStatus.Ok, detail)));
    }

    [TestCase("revoked")]
    [TestCase("Revoked")]
    [TestCase("device-revoked")]
    [TestCase("superseded")]
    [TestCase("HardCap")]
    [TestCase("HeartbeatLost")]
    [TestCase("shutdown")]
    [TestCase("something-new")]
    public void A_database_before_the_lease_log_gets_no_reason(string brokerReason)
    {
        Assert.That(SqlSchema.EndReason(2, brokerReason), Is.Null);
        Assert.That(SqlSchema.EndReason(SqlSchema.Unversioned, brokerReason), Is.Null);
    }

    [TestCase("revoked", "killed")]
    [TestCase("Revoked", "killed")]
    [TestCase("REVOKED", "killed")]
    [TestCase("device-revoked", "killed")]
    [TestCase("superseded", "killed")]
    [TestCase("HardCap", "ended")]
    [TestCase("HeartbeatLost", "ended")]
    [TestCase("shutdown", "ended")]
    [TestCase("something-new", "ended")]
    [TestCase("", "ended")]
    public void A_lease_cut_short_is_killed_and_any_other_end_is_ended(string brokerReason, string expected)
    {
        Assert.That(SqlSchema.EndReason(3, brokerReason), Is.EqualTo(expected));
        Assert.That(SqlSchema.EndReason(SqlSchema.Current + 1, brokerReason), Is.EqualTo(expected));
    }

    [Test]
    public void The_lease_ends_of_the_broker_map_to_the_reasons_the_database_accepts() =>
        Assert.That(Enum.GetNames<Tiresias.Leases.LeaseEnd>().Select(n => SqlSchema.EndReason(SqlSchema.Current, n)),
            Is.All.AnyOf("ended", "killed"));

    [Test]
    public void A_version_2_answer_without_signatures_still_parses() =>
        Assert.That(DoctorSqlSchema.FromBroker(Encoding.UTF8.GetBytes("""{"version":2,"required":1,"recommended":2}""")),
            Is.EqualTo(new DoctorSqlSchema(2, 1, 2)));

    [TestCase("""{"version":3,"required":1,"recommended":3,"signatures":"intact"}""", "intact")]
    [TestCase("""{"version":3,"required":1,"recommended":3,"signatures":"missing"}""", "missing")]
    [TestCase("""{"version":2,"required":1,"recommended":3,"signatures":null}""", null)]
    [TestCase("""{"version":3,"required":1,"recommended":3,"signatures":7}""", null)]
    public void A_version_3_answer_carries_its_signatures(string body, string? signatures) =>
        Assert.That(DoctorSqlSchema.FromBroker(Encoding.UTF8.GetBytes(body))!.Signatures, Is.EqualTo(signatures));

    static DoctorCheck[] Checks(string body) => Doctor.SqlSchema([(AppDb, Answer(200, body))]).ToArray();

    [Test]
    public void Doctor_is_ok_with_intact_signatures()
    {
        var checks = Checks("""{"version":3,"required":1,"recommended":3,"signatures":"intact"}""");
        Assert.That(checks.Select(c => (c.Name, c.Status)),
            Is.EqualTo(new[] { ("SQL setup for appdb", DoctorStatus.Ok), ("SQL signatures for appdb", DoctorStatus.Ok) }));
        Assert.That(checks[1].Fix, Is.Null);
        Assert.That(checks[1].IsFinding, Is.False);
    }

    [TestCase("missing")]
    [TestCase("mismatch")]
    public void Doctor_fails_a_broken_signature_with_the_upgrade_instruction(string signatures)
    {
        var checks = Checks($$"""{"version":3,"required":1,"recommended":3,"signatures":"{{signatures}}"}""");
        Assert.That(checks[0].Status, Is.EqualTo(DoctorStatus.Ok));
        var check = checks[1];
        Assert.That((check.Name, check.Status), Is.EqualTo(("SQL signatures for appdb", DoctorStatus.Fail)));
        Assert.That(check.Fix, Is.EqualTo(new UpgradeSqlSetup("appdb", "sql.example.com", "AppDb")));
        Assert.That(check.IsFinding);
    }

    [Test]
    public void Doctor_warns_on_a_signature_status_it_does_not_know()
    {
        var check = Checks("""{"version":3,"required":1,"recommended":3,"signatures":"sideways"}""")[1];
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Warn));
        Assert.That(check.Detail, Does.Contain("sideways"));
    }

    [TestCase("""{"version":2,"required":1,"recommended":2}""")]
    [TestCase("""{"version":2,"required":1,"recommended":3,"signatures":null}""")]
    public void Doctor_adds_no_signature_line_without_a_signature_check(string body) =>
        Assert.That(Checks(body).Select(c => c.Name), Is.EqualTo(new[] { "SQL setup for appdb" }));

    [Test]
    public void Doctor_adds_no_signature_line_when_it_skipped_the_setup()
    {
        var checks = Doctor.SqlSchema([(AppDb, Answer(502, """{"reason":"sql-error","number":18456,"signatures":"missing"}"""))]).ToArray();
        Assert.That(checks.Select(c => c.Name), Is.EqualTo(new[] { "SQL setup for appdb" }));
    }

    [Test]
    public void Doctor_reports_an_outdated_version_and_broken_signatures_as_two_findings()
    {
        var checks = Checks("""{"version":3,"required":1,"recommended":4,"signatures":"missing"}""");
        Assert.That(checks.Select(c => c.Status), Is.EqualTo(new[] { DoctorStatus.Warn, DoctorStatus.Fail }));
    }

    [Test]
    public void Doctor_fails_a_service_with_no_database_by_pointing_at_its_upstream()
    {
        var check = Checks("""{"version":0,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"none"},"broker":{"version":4}}""")[0];
        Assert.That((check.Status, check.Detail), Is.EqualTo((DoctorStatus.Fail,
            "the upstream of appdb names no database, so the server's Tiresias broker issues no logins for it: make it mssql://sql.example.com/Database, the database the apps use")));
        Assert.That(check.Fix, Is.Null);
    }

    [Test]
    public void Doctor_quotes_a_database_name_in_the_statements_it_suggests()
    {
        var obrien = new DoctorSqlService("appdb", "sql.example.com", "O'Brien");
        var tidy = Doctor.SqlSchema([(obrien, Answer(200, """{"version":4,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":4,"signatures":"intact","tidyBlocked":true},"broker":{"version":4}}"""))])
            .Single(c => c.Name == "SQL tidy for appdb");
        Assert.That(tidy.Detail, Does.Contain("@Database = N'O''Brien'"));
        Assert.That(new EnrollSqlDatabase("appdb", "sql.example.com", "O'Brien").Instruction, Does.Contain("@Database = N'O''Brien'"));
        Assert.That(new UpgradeSqlSetup("appdb", "sql.example.com", "O'Brien").Instruction, Does.Contain("@Database = N'O''Brien'"));
    }

    [Test]
    public void Doctor_fails_a_target_the_broker_does_not_serve_with_the_enrol_fix()
    {
        var checks = Checks("""{"version":0,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"not-enrolled"},"broker":{"version":4}}""");
        Assert.That((checks[0].Status, checks[0].Detail), Is.EqualTo((DoctorStatus.Fail, "AppDb is not-enrolled on the server's Tiresias broker, which issues no logins for appdb until it is enrolled")));
        Assert.That(checks[0].Fix, Is.EqualTo(new EnrollSqlDatabase("appdb", "sql.example.com", "AppDb")));
        Assert.That(checks[0].Fix!.Instruction, Does.Contain("01-tiresias-broker.sql").And.Contain("tir.EnrollDatabase"));
        Assert.That(FindingView.Button(checks[0].Fix), Is.EqualTo((FixAction.SetUpSqlServer, "Finding_FixSqlAgain")));
    }

    [Test]
    public void Doctor_reports_an_enrolled_targets_signature_and_a_blocked_tidy()
    {
        var checks = Checks("""{"version":4,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":4,"signatures":"mismatch","tidyBlocked":true},"broker":{"version":4}}""");
        Assert.That(checks.Select(c => (c.Name, c.Status)), Is.EqualTo(new[]
        {
            ("SQL setup for appdb", DoctorStatus.Ok), ("SQL signatures for appdb", DoctorStatus.Ok),
            ("SQL target signature for appdb", DoctorStatus.Fail), ("SQL tidy for appdb", DoctorStatus.Warn),
        }));
    }

    [Test]
    public void Doctor_warns_when_a_per_database_service_is_labelled_with_another_database()
    {
        var check = Checks("""{"version":3,"required":1,"recommended":3,"mode":"per-database","upstreamMismatch":{"connection":"OtherDb","path":"AppDb"}}""").Single(c => c.Name == "SQL label for appdb");
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Warn));
        Assert.That(check.Detail, Does.Contain("labelled AppDb but uses OtherDb"));
    }

    static string RepoRoot()
    {
        var directory = new DirectoryInfo(TestContext.CurrentContext.TestDirectory);
        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "src", "Tiresias.Broker")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new DirectoryNotFoundException("repository root");
    }
}
