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
        var script = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Tiresias.Broker", "sql", "01-tiresias-setup.sql"));
        var stamp = Regex.Match(script, @"CREATE OR ALTER PROCEDURE tir\.SchemaVersion\s+@Version int OUTPUT\s+AS\s+SET @Version = (\d+);");

        Assert.That(stamp.Success);
        Assert.That(int.Parse(stamp.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture), Is.EqualTo(SqlSchema.Current));
        var after = script[(stamp.Index + stamp.Length)..];
        Assert.That(Regex.IsMatch(after, @"\b(CREATE|ALTER|DROP|EXEC|INSERT|UPDATE|DELETE)\s"), Is.False, "only the grant and the commit may follow the stamp");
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
            .And.Contain("Set up a SQL Server").And.Contain("01-tiresias-setup.sql"));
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
        Assert.That(check.Fix!.Instruction, Does.Contain("Set up a SQL Server for sql.example.com (AppDb) as appdb").And.Contain("01-tiresias-setup.sql"));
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

    static string RepoRoot()
    {
        var directory = new DirectoryInfo(TestContext.CurrentContext.TestDirectory);
        while (directory is not null && !Directory.Exists(Path.Combine(directory.FullName, "src", "Tiresias.Broker")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new DirectoryNotFoundException("repository root");
    }
}
