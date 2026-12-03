using Tiresias.App.Logic;
using Tiresias.Broker;
using Tiresias.Policy;
using Tiresias.Sql;
using Tiresias.Vault;

namespace Tiresias.Tests;

public class SqlServerPlannerTests
{
    static readonly VaultDocument Empty = new([], []);

    static SqlDatabaseFact Db(string name, SqlDatabaseKind kind = SqlDatabaseKind.Plain, bool allowed = false, string[]? triggers = null, bool tidyBlocked = false, int? version = null) =>
        new(name, kind, version, allowed, triggers ?? [], tidyBlocked);

    static SqlServerFacts Facts(params SqlDatabaseFact[] databases) =>
        new("16.0 Developer", HasAgent: true, SqlAuthenticationOn: true, BrokerDatabases: [], BrokerMasterObjectsExist: false,
            BrokerVersion: null, BrokerKeyUsable: true, BrokerDbUntrusted: [], ProvisionerLoginExists: false, CleanupLoginUsable: false,
            PastedSignsIn: false, UnreadableDatabases: [], Allowlist: [], Databases: databases.Length == 0 ? [Db("AppDb")] : databases, Secrets: []);

    static SqlServerFacts WithBroker(SqlServerFacts facts) =>
        facts with { BrokerDatabases = ["Tiresias"], BrokerVersion = 4, ProvisionerLoginExists = true, CleanupLoginUsable = true };

    static SqlServerSetupPlan Plan(SqlServerFacts facts, VaultDocument? vault = null, SqlServerSetupInput? input = null) =>
        SqlServerSetupPlanner.Plan(input ?? new("appdb", "sql.example.com", "AppDb"), vault ?? Empty, facts);

    static SqlSetupAction[] Actions(SqlServerSetupPlan plan) => plan.Actions.Select(a => a.Action).ToArray();

    [Test]
    public void A_fresh_server_gets_the_broker_the_allowlist_an_enrolment_the_cleanup_and_the_service_in_that_order()
    {
        var plan = Plan(Facts());
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(Actions(plan), Is.EqualTo(new[]
        {
            SqlSetupAction.InstallBroker, SqlSetupAction.AllowDatabase, SqlSetupAction.Enroll, SqlSetupAction.ScheduleCleanup, SqlSetupAction.AddService,
        }));
        Assert.That(plan.ProvisionerSource, Is.EqualTo(new SqlProvisionerSource(SqlProvisionerSourceKind.New)));
        Assert.That(plan.Services.Single().Upstream, Is.EqualTo(new Uri("mssql://sql.example.com/AppDb")));
    }

    [Test]
    public void Without_sql_authentication_nothing_is_planned() =>
        Assert.That(Plan(Facts() with { SqlAuthenticationOn = false }).Problems.Single().Message, Does.Contain("SQL Server authentication"));

    [Test]
    public void The_broker_database_itself_is_never_a_target()
    {
        var plan = Plan(WithBroker(Facts(Db("Tiresias"))), input: new("appdb", "sql.example.com", "Tiresias"));
        Assert.That(plan.Problems.Single(), Has.Property("Field").EqualTo(SqlServerSetupField.Database).And.Property("Message").Contains("broker database"));
    }

    [Test]
    public void A_per_database_install_asks_to_adopt_and_the_target_one_is_required()
    {
        var plan = Plan(Facts(Db("AppDb", SqlDatabaseKind.PerDatabase, version: 3), Db("Other", SqlDatabaseKind.PerDatabase, version: 2)));
        Assert.That(plan.Confirmations.Select(c => (c.Kind, c.Database, c.Required)), Is.EquivalentTo(new[]
        {
            (SqlSetupConfirmationKind.Adopt, (string?)"AppDb", true), (SqlSetupConfirmationKind.Adopt, (string?)"Other", false),
        }));
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.Adopt));
    }

    [Test]
    public void Adopting_every_legacy_database_drops_masters_legacy_objects_after_the_adoption()
    {
        var facts = Facts(Db("AppDb", SqlDatabaseKind.PerDatabase, version: 3));
        var plan = Plan(facts, input: new("appdb", "sql.example.com", "AppDb", Adopt: new HashSet<string> { "AppDb" }));
        var actions = Actions(plan);
        Assert.That(actions, Does.Contain(SqlSetupAction.Adopt).And.Not.Contain(SqlSetupAction.Enroll));
        Assert.That(Array.IndexOf(actions, SqlSetupAction.DropLegacyMaster), Is.GreaterThan(Array.IndexOf(actions, SqlSetupAction.Adopt)));
    }

    [Test]
    public void A_legacy_database_left_alone_keeps_masters_legacy_objects()
    {
        var facts = Facts(Db("AppDb", SqlDatabaseKind.PerDatabase), Db("Other", SqlDatabaseKind.PerDatabase));
        var plan = Plan(facts, input: new("appdb", "sql.example.com", "AppDb", Adopt: new HashSet<string> { "AppDb" }));
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.DropLegacyMaster));
    }

    [Test]
    public void A_database_with_ddl_triggers_is_refused_with_the_command_to_run_by_hand()
    {
        var plan = Plan(Facts(Db("AppDb", triggers: ["audit_ddl"])));
        Assert.That(plan.Service, Is.Null);
        Assert.That(plan.Problems.Single().Message, Does.Contain("audit_ddl").And.Contain("tir.EnrollDatabase").And.Contain("@TrustTriggers = 1"));
    }

    [Test]
    public void A_database_typed_in_another_case_is_set_up_under_the_catalogs_name()
    {
        var plan = Plan(Facts(Db("AppDb")), input: new("appdb", "sql.example.com", "APPDB"));
        Assert.That(plan.Problems, Is.Empty);
        Assert.That((plan.Database, plan.Service!.Upstream, plan.Services.Single().Upstream),
            Is.EqualTo(("AppDb", new Uri("mssql://sql.example.com/AppDb"), new Uri("mssql://sql.example.com/AppDb"))));
        Assert.That(plan.Actions.Where(a => a.Database is not null).Select(a => a.Database), Is.All.EqualTo("AppDb"));
    }

    [Test]
    public void An_enrolled_database_taken_off_the_allowlist_is_allowed_again_without_enrolling()
    {
        var plan = Plan(WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: false)))
            with { Secrets = [new("appdb-provisioner", "sql.example.com", "Tiresias", SignsIn: true)] });
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(Actions(plan), Does.Contain(SqlSetupAction.AllowDatabase).And.Not.Contain(SqlSetupAction.Enroll).And.Not.Contain(SqlSetupAction.Reenroll));
    }

    [TestCase("Ti'resias")]
    [TestCase("Ti]resias")]
    public void An_observed_broker_database_the_scripts_cant_quote_is_refused(string broker)
    {
        var plan = Plan(WithBroker(Facts()) with { BrokerDatabases = [broker] });
        Assert.That(plan.Service, Is.Null);
        Assert.That(plan.Problems.Single().Message, Does.Contain(broker).And.Contain("rename it"));
    }

    [Test]
    public void A_command_to_run_by_hand_quotes_the_names_it_carries()
    {
        var plan = Plan(Facts(Db("AppDb"), Db("O'Brien", SqlDatabaseKind.PerDatabase, triggers: ["audit_ddl"])),
            input: new("appdb", "sql.example.com", "AppDb", Adopt: new HashSet<string> { "O'Brien" }));
        Assert.That(plan.Problems.Single().Message, Does.EndWith(
            "sqlcmd -S sql.example.com -E -Q \"EXEC [Tiresias].tir.AdoptDatabase @Database = N'O''Brien', @TrustTriggers = 1\""));
    }

    [TestCase("Say \"hi\"", "@Database = N'Say \"hi\"'")]
    [TestCase("100%", "@Database = N'100%'")]
    [TestCase("$env", "@Database = N'$env'")]
    public void A_name_a_shell_would_rewrite_gets_the_statement_alone(string database, string literal)
    {
        var command = SqlDatabaseNames.TrustTriggersCommand("sql.example.com", "Tiresias", "EnrollDatabase", database);
        Assert.That(command, Does.Not.StartWith("sqlcmd").And.EndWith($"EXEC [Tiresias].tir.EnrollDatabase {literal}, @TrustTriggers = 1"));
    }

    [Test]
    public void The_plan_carries_the_targets_triggers_for_the_trial_leases_hint()
    {
        var facts = WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true, triggers: ["audit_ddl"])))
            with { Secrets = [new("appdb-provisioner", "sql.example.com", "Tiresias", SignsIn: true)] };
        Assert.That(Plan(facts).TargetTriggers, Is.EqualTo(new[] { "audit_ddl" }));
    }

    [Test]
    public void A_trial_lease_refused_for_guest_off_names_the_targets_triggers_and_the_provisioner_user()
    {
        var hint = SqlServerSetupPlanner.TrialLeaseHint(916, "The server principal \"tiresias_provisioner\" is not able to access the database \"AppDb\".", "AppDb", ["audit_ddl"]);
        Assert.That(hint, Does.Contain("AppDb (audit_ddl)").And.Contain("CREATE USER").And.Contain("create a user for tiresias_provisioner"));
        Assert.That(hint, Does.Not.Contain("enrol"));
    }

    [Test]
    public void A_trial_lease_refused_on_the_triggers_table_names_it()
    {
        var hint = SqlServerSetupPlanner.TrialLeaseHint(229, "The INSERT permission was denied on the object 'DdlLog', database 'AppDb', schema 'audit'.", "AppDb", ["audit_ddl"]);
        Assert.That(hint, Does.Contain("(audit_ddl)").And.Contain("[audit].[DdlLog]"));
        Assert.That(SqlServerSetupPlanner.TrialLeaseHint(3609, "", "AppDb", []), Does.Contain("A DDL trigger in AppDb rolled"));
        Assert.That(SqlServerSetupPlanner.TrialLeaseHint(18456, "", "AppDb", ["audit_ddl"]), Is.Empty);
    }

    [Test]
    public void An_existing_provisioner_with_no_secret_that_signs_in_needs_a_paste_or_a_rotation()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true)));
        Assert.That(Plan(facts).Problems.Single().Message, Does.Contain("paste its password"));

        var pasted = Plan(facts with { PastedSignsIn = true }, input: new("appdb", "sql.example.com", "AppDb", HasPastedProvisioner: true));
        Assert.That(pasted.ProvisionerSource!.Kind, Is.EqualTo(SqlProvisionerSourceKind.Pasted));

        var rotate = Plan(facts, input: new("appdb", "sql.example.com", "AppDb", Rotate: true));
        Assert.That(rotate.ProvisionerSource!.Kind, Is.EqualTo(SqlProvisionerSourceKind.Rotate));
        Assert.That(rotate.Confirmations.Single(c => c.Kind == SqlSetupConfirmationKind.Rotate).Required, Is.True);
        Assert.That(Actions(rotate), Does.Contain(SqlSetupAction.RotateProvisioner));
    }

    [Test]
    public void The_form_asks_for_the_provisioner_password_only_when_it_exists_and_nothing_here_signs_in()
    {
        var exists = WithBroker(Facts());
        var signsIn = new SqlSecretFact("appdb-provisioner", "SQL.example.com,1433", "Tiresias", SignsIn: true);
        Assert.Multiple(() =>
        {
            Assert.That(SqlSetupForm.AsksForProvisioner(null, "sql.example.com"), Is.False, "nothing observed yet");
            Assert.That(SqlSetupForm.AsksForProvisioner(Facts(), "sql.example.com"), Is.False, "no login yet: a new one is made");
            Assert.That(SqlSetupForm.AsksForProvisioner(exists, "sql.example.com"), Is.True);
            Assert.That(SqlSetupForm.AsksForProvisioner(exists with { Secrets = [signsIn] }, "sql.example.com"), Is.False);
            Assert.That(SqlSetupForm.AsksForProvisioner(exists with { Secrets = [signsIn with { SignsIn = false }] }, "sql.example.com"), Is.True);
            Assert.That(SqlSetupForm.AsksForProvisioner(exists with { Secrets = [signsIn with { DataSource = "other.example.com" }] }, "sql.example.com"), Is.True);
            Assert.That(SqlSetupForm.AsksForProvisioner(exists with { SqlAuthenticationOn = false }, "sql.example.com"), Is.False);
        });
    }

    [Test]
    public void A_secret_of_this_vault_that_signs_in_is_the_provisioner_source()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with { Secrets = [new("other-provisioner", "sql.example.com", "Tiresias", SignsIn: true)] };
        Assert.That(Plan(facts).ProvisionerSource, Is.EqualTo(new SqlProvisionerSource(SqlProvisionerSourceKind.FromService, "other-provisioner")));
    }

    [Test]
    public void A_secret_still_pointing_at_its_database_is_relabelled_and_resealed_only_after_approval()
    {
        var legacy = new Service("orders", new Uri("mssql://sql.example.com/Wrong"), [new Grant("read", "orders-provisioner", new RequestRule(new HashSet<string>(), []), IssuesLogins: true)]);
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true)))
            with { Secrets = [new("orders-provisioner", "sql.example.com", "Orders", SignsIn: true)] };
        var plan = Plan(facts, Empty with { Services = [legacy] });

        Assert.That(plan.Services.Single(s => s.Slug == "orders").Upstream, Is.EqualTo(new Uri("mssql://sql.example.com/Orders")));
        var reseal = plan.Actions.Single(a => a.Action == SqlSetupAction.ResealService);
        Assert.That((reseal.SecretSlug, reseal.AfterApproval), Is.EqualTo(("orders-provisioner", true)));
        Assert.That(plan.Actions[^1], Is.EqualTo(reseal));
    }

    [Test]
    public void A_broken_signing_key_needs_confirmation_and_reenrols_every_database()
    {
        var facts = WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true), Db("Audited", SqlDatabaseKind.Enrolled, allowed: true, triggers: ["t"])))
            with { BrokerKeyUsable = false, PastedSignsIn = true };
        var plan = Plan(facts, input: new("appdb", "sql.example.com", "AppDb", HasPastedProvisioner: true));

        Assert.That(plan.Actions[0].Action, Is.EqualTo(SqlSetupAction.ReplaceBrokerKey));
        Assert.That(plan.Actions.Where(a => a.Action == SqlSetupAction.Reenroll).Select(a => a.Database), Is.EquivalentTo(new[] { "AppDb", "Orders" }));
        Assert.That(plan.Confirmations.Single(c => c.Kind == SqlSetupConfirmationKind.ReplaceBrokerKey).Text, Does.Contain("Audited"));
    }

    [Test]
    public void An_untrusted_broker_database_is_refused()
    {
        var facts = WithBroker(Facts(Db("AppDb"))) with { BrokerDbUntrusted = ["owner is not a sysadmin"], PastedSignsIn = true };
        Assert.That(Plan(facts).Problems.Any(p => p.Message.Contains("not trusted", StringComparison.Ordinal)), Is.True);
    }

    [Test]
    public void No_agent_is_a_warning_not_a_refusal()
    {
        var plan = Plan(Facts() with { HasAgent = false });
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.Warnings.Single(), Does.Contain("SQL Server Agent"));
    }

    [TestCase("sql.example.com", "SQL.EXAMPLE.COM,1433", true)]
    [TestCase("tcp:sql.example.com", "sql.example.com", true)]
    [TestCase("sql.example.com", "sql.example.com\\SQLEXPRESS", false)]
    public void Server_names_compare_by_instance(string a, string b, bool same) =>
        Assert.That(SqlServerSetupPlanner.SameInstance(a, b), Is.EqualTo(same));
}

public class SqlDatabaseNamesTests
{
    [TestCase("mssql://sql.example.com/AppDb", "AppDb")]
    [TestCase("mssql://sql.example.com/AppDb/", "AppDb")]
    [TestCase("mssql://sql.example.com/App%20Db", "App Db")]
    [TestCase("mssql://sql.example.com/", null)]
    [TestCase("mssql://sql.example.com/a/b", null)]
    public void The_target_is_the_one_path_segment(string upstream, string? expected) =>
        Assert.That(SqlDatabaseNames.TargetOf(new Uri(upstream)), Is.EqualTo(expected));

    [TestCase("TenantA", true)]
    [TestCase("Tenan", false)]
    [TestCase("tenantA", false)]
    [TestCase("Tenant_B", true)]
    public void A_like_entry_matches_case_sensitively(string database, bool matches) =>
        Assert.That(SqlDatabaseNames.Matches(new(SqlAllowKind.Like, "Tenant%"), database), Is.EqualTo(matches));

    [TestCase(@"Tenant\_A", "Tenant_A", true)]
    [TestCase(@"Tenant\_A", "TenantXA", false)]
    [TestCase("Tenant[AB]", "TenantB", true)]
    [TestCase("Tenant[^AB]", "TenantB", false)]
    [TestCase("Tenant_", "TenantC", true)]
    public void Like_patterns_follow_tsql(string pattern, string database, bool matches) =>
        Assert.That(SqlDatabaseNames.Matches(new(SqlAllowKind.Like, pattern), database), Is.EqualTo(matches));

    [TestCase("master", "system database")]
    [TestCase("Tiresias", "broker database")]
    [TestCase("Other", "allowlist")]
    [TestCase(" AppDb", "leading or trailing space")]
    public void Early_refusals_name_why(string database, string reason) =>
        Assert.That(SqlDatabaseNames.EarlyRefusal(database, "Tiresias", [new(SqlAllowKind.Exact, "AppDb")]), Does.Contain(reason));

    [Test]
    public void An_allowed_database_is_not_refused() =>
        Assert.That(SqlDatabaseNames.EarlyRefusal("AppDb", "Tiresias", [new(SqlAllowKind.Exact, "AppDb")]), Is.Null);

    [TestCase(SqlAllowKind.Like, "%", "too broad")]
    [TestCase(SqlAllowKind.Like, "_x", "too broad")]
    [TestCase(SqlAllowKind.Like, @"App\x", @"\ must escape")]
    [TestCase(SqlAllowKind.Like, "Tenant%", null)]
    [TestCase(SqlAllowKind.Exact, "%", null)]
    public void Patterns_too_broad_or_malformed_are_refused(SqlAllowKind kind, string name, string? problem)
    {
        var result = SqlDatabaseNames.PatternProblem(new(kind, name));
        if (problem is null)
            Assert.That(result, Is.Null);
        else
            Assert.That(result, Does.Contain(problem));
    }
}

public class SqlRouteTests
{
    [Test]
    public void A_per_database_install_is_legacy_whatever_the_path() =>
        Assert.That(SqlSchema.Route(new(3, SqlSignatures.Intact), "Other"), Is.EqualTo((SqlRoute.Legacy, (string?)null)));

    [Test]
    public void Server_mode_serves_only_an_enrolled_target() =>
        Assert.That(SqlSchema.Route(new(4, SqlSignatures.Intact, SqlMode.Server, "Tiresias", 4, SqlTargetState.Enrolled), "AppDb").Route, Is.EqualTo(SqlRoute.Server));

    [TestCase(SqlTargetState.NotEnrolled, "not-enrolled")]
    [TestCase(SqlTargetState.NotAllowed, "not-allowed")]
    [TestCase(SqlTargetState.Broken, "broken")]
    public void Server_mode_refuses_any_other_target_naming_only_it(SqlTargetState state, string text)
    {
        var (route, refusal) = SqlSchema.Route(new(0, SqlSignatures.Intact, SqlMode.Server, "BrokerDb", 4, state), "AppDb");
        Assert.That(route, Is.EqualTo(SqlRoute.Refused));
        Assert.That(refusal, Does.Contain("AppDb").And.Contain(text).And.Not.Contain("BrokerDb"));
    }

    [Test]
    public void Server_mode_without_a_path_is_refused_never_the_connections_database()
    {
        var (route, refusal) = SqlSchema.Route(new(4, SqlSignatures.Intact, SqlMode.Server, "Tiresias", 4, SqlTargetState.Enrolled), null);
        Assert.That(route, Is.EqualTo(SqlRoute.Refused));
        Assert.That(refusal, Does.Contain("mssql://host/Database"));
    }

    [TestCase(3, 4, SqlSchemaStatus.Refused)]
    [TestCase(4, 3, SqlSchemaStatus.Outdated)]
    [TestCase(4, 4, SqlSchemaStatus.Ok)]
    public void Server_mode_assesses_the_broker_then_the_enrolment(int broker, int target, SqlSchemaStatus status) =>
        Assert.That(SqlSchema.Assess(new SqlSetupHealth(target, SqlSignatures.Intact, SqlMode.Server, "Tiresias", broker, SqlTargetState.Enrolled, target)), Is.EqualTo(status));
}
