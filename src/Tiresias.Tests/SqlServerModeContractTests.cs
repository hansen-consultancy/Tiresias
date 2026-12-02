using System.Text;
using Tiresias.Broker;
using Tiresias.Client;
using Tiresias.Policy;
using Tiresias.Sql;
using Tiresias.Vault;

namespace Tiresias.Tests;

/// <summary>The #197 server-mode planner rules the spec lists under Testing, beyond the first cases.</summary>
public class SqlServerPlannerContractTests
{
    static readonly VaultDocument Empty = new([], []);
    const string Server = "sql.example.com";

    static SqlDatabaseFact Db(string name, SqlDatabaseKind kind = SqlDatabaseKind.Plain, bool allowed = false, string[]? triggers = null, bool tidyBlocked = false, int? version = null) =>
        new(name, kind, version, allowed, triggers ?? [], tidyBlocked);

    static SqlServerFacts Facts(params SqlDatabaseFact[] databases) =>
        new("16.0 Developer", HasAgent: true, SqlAuthenticationOn: true, BrokerDatabases: [], BrokerMasterObjectsExist: false,
            BrokerVersion: null, BrokerKeyUsable: true, BrokerDbUntrusted: [], ProvisionerLoginExists: false, CleanupLoginUsable: false,
            PastedSignsIn: false, UnreadableDatabases: [], Allowlist: [], Databases: databases.Length == 0 ? [Db("AppDb")] : databases, Secrets: []);

    static SqlServerFacts WithBroker(SqlServerFacts facts, string broker = "Tiresias") =>
        facts with { BrokerDatabases = [broker], BrokerVersion = 4, ProvisionerLoginExists = true, CleanupLoginUsable = true };

    static SqlServerSetupInput Input(string database = "AppDb", string slug = "appdb", string server = Server, IReadOnlySet<string>? adopt = null, bool pasted = false, bool rotate = false) =>
        new(slug, server, database, Adopt: adopt, HasPastedProvisioner: pasted, Rotate: rotate);

    static SqlServerSetupPlan Plan(SqlServerFacts facts, SqlServerSetupInput? input = null, VaultDocument? vault = null)
    {
        var plan = SqlServerSetupPlanner.Plan(input ?? Input(), vault ?? Empty, facts);
        AssertPlanOrder(plan);
        return plan;
    }

    static SqlSetupAction[] Actions(SqlServerSetupPlan plan) => plan.Actions.Select(a => a.Action).ToArray();

    /// <summary>The spec's fixed Plan order: key, broker, allowlist, adopt, enrol, legacy master, cleanup, rotate and password reseals, vault, catalog reseals.</summary>
    static int Rank(SqlSetupStep step) => step.Action switch
    {
        SqlSetupAction.ReplaceBrokerKey => 0,
        SqlSetupAction.InstallBroker => 1,
        SqlSetupAction.AllowDatabase => 2,
        SqlSetupAction.Adopt => 3,
        SqlSetupAction.Enroll or SqlSetupAction.Reenroll => 4,
        SqlSetupAction.DropLegacyMaster => 5,
        SqlSetupAction.ScheduleCleanup => 6,
        SqlSetupAction.RotateProvisioner => 7,
        SqlSetupAction.ResealService when !step.AfterApproval => 8,
        SqlSetupAction.AddService or SqlSetupAction.RelabelService => 9,
        SqlSetupAction.ResealService => 10,
        _ => throw new ArgumentOutOfRangeException(nameof(step)),
    };

    static void AssertPlanOrder(SqlServerSetupPlan plan)
    {
        var ranks = plan.Actions.Select(Rank).ToArray();
        Assert.That(ranks, Is.Ordered, string.Join(", ", plan.Actions.Select(a => a.Action)));
        if (plan.Problems.Count == 0 && plan.Actions.Count > 0)
            Assert.That(Actions(plan), Does.Contain(SqlSetupAction.InstallBroker).And.Contain(SqlSetupAction.ScheduleCleanup), "every run installs the broker and schedules cleanup");
    }

    [Test]
    public void A_second_database_on_a_server_reuses_the_provisioner_without_rotating()
    {
        var facts = WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true), Db("Orders", allowed: true)))
            with { Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)] };
        var plan = Plan(facts, Input("Orders", "orders"));

        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.ProvisionerSource, Is.EqualTo(new SqlProvisionerSource(SqlProvisionerSourceKind.FromService, "appdb-provisioner")));
        Assert.That(Actions(plan), Is.EqualTo(new[] { SqlSetupAction.InstallBroker, SqlSetupAction.Enroll, SqlSetupAction.ScheduleCleanup, SqlSetupAction.AddService }));
        Assert.That(plan.Confirmations, Is.Empty);
    }

    [Test]
    public void An_enrolled_target_with_a_usable_key_is_not_enrolled_again()
    {
        var facts = WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true)))
            with { Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)] };
        Assert.That(Actions(Plan(facts)), Does.Not.Contain(SqlSetupAction.Enroll).And.Not.Contain(SqlSetupAction.Reenroll));
    }

    [Test]
    public void An_allowlist_pattern_already_covering_the_target_adds_no_exact_entry()
    {
        var facts = Facts(Db("TenantA")) with { Allowlist = [new(SqlAllowKind.Like, "Tenant%")] };
        Assert.That(Actions(Plan(facts, Input("TenantA", "tenanta"))), Does.Not.Contain(SqlSetupAction.AllowDatabase));
    }

    [Test]
    public void A_stopped_adoption_resumes_without_asking()
    {
        var plan = Plan(Facts(Db("AppDb", SqlDatabaseKind.Adopting)));
        Assert.That(plan.Confirmations, Is.Empty);
        Assert.That(plan.Actions.Where(a => a.Action == SqlSetupAction.Adopt).Select(a => a.Database), Is.EqualTo(new[] { "AppDb" }));
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.Enroll));
    }

    [Test]
    public void A_version_1_install_is_offered_for_adoption_and_left_alone_keeps_masters_legacy_objects()
    {
        var facts = Facts(Db("AppDb", SqlDatabaseKind.PerDatabase, version: 3), Db("Old", SqlDatabaseKind.PerDatabase, version: 1));
        var plan = Plan(facts, Input(adopt: new HashSet<string> { "AppDb" }));

        var offer = plan.Confirmations.Single();
        Assert.That((offer.Kind, offer.Database, offer.Required), Is.EqualTo((SqlSetupConfirmationKind.Adopt, (string?)"Old", false)));
        Assert.That(offer.Text, Does.Contain("version 1"));
        Assert.That(Actions(plan), Does.Contain(SqlSetupAction.Adopt).And.Not.Contain(SqlSetupAction.DropLegacyMaster));
    }

    [Test]
    public void A_coexisting_v3_install_is_never_adopted_without_its_confirmation()
    {
        var facts = Facts(Db("AppDb"), Db("Legacy", SqlDatabaseKind.PerDatabase, version: 3));
        var plan = Plan(facts);

        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.Confirmations.Single().Required, Is.False);
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.Adopt).And.Not.Contain(SqlSetupAction.DropLegacyMaster));
    }

    [Test]
    public void An_unreadable_database_keeps_masters_legacy_objects_with_a_warning()
    {
        var facts = Facts(Db("AppDb", SqlDatabaseKind.PerDatabase, version: 3)) with { UnreadableDatabases = ["Offline"] };
        var plan = Plan(facts, Input(adopt: new HashSet<string> { "AppDb" }));

        Assert.That(Actions(plan), Does.Contain(SqlSetupAction.Adopt).And.Not.Contain(SqlSetupAction.DropLegacyMaster));
        Assert.That(plan.Warnings, Has.Some.Contains("Offline"));
    }

    [Test]
    public void An_unreadable_target_is_a_problem()
    {
        var plan = Plan(Facts(Db("Other")) with { UnreadableDatabases = ["AppDb"] });
        Assert.That(plan.Problems.Single(), Has.Property("Field").EqualTo(SqlServerSetupField.Database).And.Property("Message").Contains("online"));
    }

    [Test]
    public void A_pasted_password_that_does_not_sign_in_is_its_own_problem()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true)));
        var plan = Plan(facts, Input(pasted: true));
        Assert.That(plan.Service, Is.Null);
        Assert.That(plan.Problems.Single().Message, Does.Contain("pasted password doesn't sign in"));
    }

    [Test]
    public void A_stale_secret_with_a_pasted_password_uses_the_paste()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with
        {
            Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: false)],
            PastedSignsIn = true,
        };
        var plan = Plan(facts, Input(pasted: true));
        Assert.That(plan.ProvisionerSource!.Kind, Is.EqualTo(SqlProvisionerSourceKind.Pasted));
        // The stale secret is sealed again with the pasted value, before the approval.
        var reseal = plan.Actions.Single(a => a.Action == SqlSetupAction.ResealService);
        Assert.That((reseal.SecretSlug, reseal.AfterApproval), Is.EqualTo(("appdb-provisioner", false)));
    }

    [Test]
    public void Sql_authentication_off_is_the_only_problem()
    {
        var facts = WithBroker(Facts(Db("Other"))) with { SqlAuthenticationOn = false, BrokerDbUntrusted = ["owner"], BrokerDatabases = ["A", "B"] };
        var plan = Plan(facts);
        Assert.That(plan.Problems.Single().Message, Does.Contain("SQL Server authentication"));
        Assert.That(plan.Actions, Is.Empty);
    }

    [Test]
    public void Rotation_happens_only_when_asked_for()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with { Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)] };
        var plan = Plan(facts);
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.RotateProvisioner));
        Assert.That(plan.Confirmations.Any(c => c.Kind == SqlSetupConfirmationKind.Rotate), Is.False);
    }

    [Test]
    public void A_rotation_reseals_every_secret_of_the_instance_before_the_approval()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with
        {
            Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true), new("custom-secret", Server, "Tiresias", SignsIn: true)],
        };
        var plan = Plan(facts, Input(rotate: true));
        Assert.That(plan.Actions.Where(a => a.Action == SqlSetupAction.ResealService).Select(a => (a.SecretSlug, a.AfterApproval)),
            Is.EquivalentTo(new[] { ((string?)"appdb-provisioner", false), ((string?)"custom-secret", false) }));
    }

    [Test]
    public void A_secret_on_another_instance_of_the_host_is_not_this_servers_provisioner()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with { Secrets = [new("other-provisioner", Server + "\\INST2", "Tiresias", SignsIn: true)] };
        var plan = Plan(facts, Input(server: Server + "\\INST1"));
        Assert.That(plan.Problems.Single().Message, Does.Contain("paste its password"));
    }

    [Test]
    public void A_custom_slug_secret_reaching_an_enrolled_database_is_resealed_after_the_approval_only()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true))) with
        {
            Secrets = [new("orders-custom", Server, "Orders", SignsIn: true)],
        };
        var plan = Plan(facts);
        var reseal = plan.Actions.Single(a => a.Action == SqlSetupAction.ResealService);
        Assert.That((reseal.SecretSlug, reseal.Database, reseal.AfterApproval), Is.EqualTo(("orders-custom", "Orders", true)));
        Assert.That(plan.Actions[^1], Is.EqualTo(reseal));
    }

    [Test]
    public void A_secret_already_pointing_at_the_broker_database_is_never_resealed()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with { Secrets = [new("appdb-provisioner", Server, "tiresias", SignsIn: true)] };
        Assert.That(Actions(Plan(facts)), Does.Not.Contain(SqlSetupAction.ResealService));
    }

    [Test]
    public void A_coexisting_v3_secret_with_a_stale_password_is_resealed_before_the_approval_keeping_its_database()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Legacy", SqlDatabaseKind.PerDatabase, version: 3))) with
        {
            Secrets = [new("legacy-provisioner", Server, "Legacy", SignsIn: false)],
            PastedSignsIn = true,
        };
        var plan = Plan(facts, Input(pasted: true));
        var reseals = plan.Actions.Where(a => a.Action == SqlSetupAction.ResealService).ToArray();
        Assert.That(reseals.Select(r => (r.SecretSlug, r.Database, r.AfterApproval)), Is.EqualTo(new[] { ((string?)"legacy-provisioner", (string?)"Legacy", false) }));
    }

    [Test]
    public void A_correctly_labelled_service_is_not_relabelled()
    {
        var orders = new Service("orders", new Uri("mssql://sql.example.com/Orders"), [new Grant("read", "orders-provisioner", new RequestRule(new HashSet<string>(), []), IssuesLogins: true)]);
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true)))
            with { Secrets = [new("orders-provisioner", Server, "Orders", SignsIn: true)] };
        var plan = Plan(facts, vault: Empty with { Services = [orders] });
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.RelabelService));
        Assert.That(plan.Services.Select(s => s.Slug), Is.EqualTo(new[] { "appdb" }));
    }

    [Test]
    public void Two_services_sharing_a_secret_relabel_only_the_mislabelled_one()
    {
        var rule = new RequestRule(new HashSet<string>(), []);
        var right = new Service("orders", new Uri("mssql://sql.example.com/Orders"), [new Grant("read", "orders-provisioner", rule, IssuesLogins: true)]);
        var wrong = new Service("orders-copy", new Uri("mssql://sql.example.com/Wrong"), [new Grant("read", "orders-provisioner", rule, IssuesLogins: true)]);
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true)))
            with { Secrets = [new("orders-provisioner", Server, "Orders", SignsIn: true)] };
        var plan = Plan(facts, vault: Empty with { Services = [right, wrong] });

        Assert.That(plan.Services.Single(s => s.Slug == "orders-copy").Upstream, Is.EqualTo(new Uri("mssql://sql.example.com/Orders")));
        Assert.That(plan.Services.Any(s => s.Slug == "orders"), Is.False);
        Assert.That(plan.Actions.Count(a => a.Action == SqlSetupAction.ResealService && a.AfterApproval), Is.EqualTo(1));
    }

    [Test]
    public void A_legacy_database_with_ddl_triggers_is_a_problem_naming_the_adopt_command_never_a_confirmation()
    {
        var facts = Facts(Db("AppDb", SqlDatabaseKind.PerDatabase, version: 3, triggers: ["audit_ddl"]));
        var plan = Plan(facts, Input(adopt: new HashSet<string> { "AppDb" }));
        Assert.That(plan.Service, Is.Null);
        Assert.That(plan.Problems.Single().Message, Does.Contain("audit_ddl").And.Contain("tir.AdoptDatabase").And.Contain("sqlcmd"));
        Assert.That(plan.Actions, Is.Empty);
    }

    [Test]
    public void A_ddl_trigger_problem_names_the_broker_database_found()
    {
        var facts = WithBroker(Facts(Db("AppDb", triggers: ["t1", "t2"])), "Brokers") with { PastedSignsIn = true };
        var message = Plan(facts, Input(pasted: true)).Problems.Single().Message;
        Assert.That(message, Does.Contain("[Brokers].tir.EnrollDatabase").And.Contain("t1, t2").And.Contain("-S sql.example.com"));
    }

    [Test]
    public void A_broker_database_under_another_name_is_the_one_used()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true)), "Brokers") with { Secrets = [new("appdb-provisioner", Server, "Brokers", SignsIn: true)] };
        var plan = Plan(facts);
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.BrokerDatabase, Is.EqualTo("Brokers"));
        Assert.That(plan.Actions[0].Text, Does.Contain("Brokers"));
        Assert.That(Actions(plan), Does.Not.Contain(SqlSetupAction.ResealService));
    }

    [Test]
    public void Naming_another_broker_database_than_the_one_found_is_a_problem()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true)), "Brokers") with { PastedSignsIn = true };
        var plan = SqlServerSetupPlanner.Plan(new("appdb", Server, "AppDb", BrokerDatabase: "Tiresias", HasPastedProvisioner: true), Empty, facts);
        Assert.That(plan.Problems.Single().Message, Does.Contain("Brokers").And.Contain("not Tiresias"));
    }

    [Test]
    public void Two_broker_databases_are_a_problem()
    {
        var facts = Facts(Db("AppDb")) with { BrokerDatabases = ["A", "B"] };
        Assert.That(Plan(facts).Problems.Single().Message, Does.Contain("more than one broker database"));
    }

    [Test]
    public void Masters_broker_objects_without_a_broker_database_are_a_problem()
    {
        var facts = Facts(Db("AppDb")) with { BrokerMasterObjectsExist = true };
        Assert.That(Plan(facts).Problems.Single().Message, Does.Contain("tiresias_broker_signer").And.Contain("no broker database"));
    }

    [Test]
    public void Every_trust_failure_is_named_in_the_problem()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with
        {
            BrokerDbUntrusted = ["alice is in db_datawriter", "public has EXECUTE on schema tir"],
            Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)],
        };
        var problem = Plan(facts).Problems.Single().Message;
        Assert.That(problem, Does.Contain("alice is in db_datawriter").And.Contain("public has EXECUTE on schema tir"));
    }

    [Test]
    public void A_key_replacement_warns_about_an_offline_database_and_refuses_a_triggered_target()
    {
        var facts = WithBroker(Facts(Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true)))
            with { BrokerKeyUsable = false, UnreadableDatabases = ["Offline"], Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)] };
        var plan = Plan(facts);
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.Warnings, Has.Some.Contains("Offline"));
        Assert.That(plan.Actions.Where(a => a.Action == SqlSetupAction.Reenroll).Select(a => a.Database), Is.EquivalentTo(new[] { "AppDb", "Orders" }));

        var triggered = facts with { Databases = [Db("AppDb", SqlDatabaseKind.Enrolled, allowed: true, triggers: ["t"])] };
        Assert.That(Plan(triggered).Problems.Single().Message, Does.Contain("AppDb").And.Contain("tir.EnrollDatabase"));
    }

    [Test]
    public void An_unusable_cleanup_login_is_named_in_the_broker_step()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true))) with
        {
            CleanupLoginUsable = false,
            Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)],
        };
        Assert.That(Plan(facts).Actions.Single(a => a.Action == SqlSetupAction.InstallBroker).Text, Does.Contain("enable tiresias_cleanup"));
    }

    [Test]
    public void A_tidy_blocked_database_is_a_warning_with_the_command_to_clear_it()
    {
        var facts = WithBroker(Facts(Db("AppDb", allowed: true), Db("Orders", SqlDatabaseKind.Enrolled, allowed: true, tidyBlocked: true)))
            with { Secrets = [new("appdb-provisioner", Server, "Tiresias", SignsIn: true)] };
        var plan = Plan(facts);
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.Warnings.Single(), Does.Contain("Orders").And.Contain("tir.EnrollDatabase"));
    }

    [Test]
    public void Without_facts_the_plan_is_the_form_only()
    {
        var plan = SqlServerSetupPlanner.Plan(Input(), Empty);
        Assert.That(plan.Problems, Is.Empty);
        Assert.That(plan.Service, Is.Not.Null);
        Assert.That(plan.Actions, Is.Empty);
        Assert.That(plan.Confirmations, Is.Empty);
        Assert.That(plan.ProvisionerSource, Is.Null);
    }

    [Test]
    public void The_scripts_take_only_the_broker_variables()
    {
        var plan = SqlServerSetupPlanner.Plan(Input(), Empty);
        Assert.That(plan.ScriptVariables("x").Keys, Is.EquivalentTo(new[] { "BrokerDatabase", "ProvisionerPassword", "RetainDays", "CleanupMinutes" }));
    }

    [Test]
    public void A_plan_step_prints_only_its_text()
    {
        var step = Plan(Facts()).Actions[0];
        Assert.That(step.ToString(), Is.EqualTo(step.Text));
    }
}

public class SqlDatabaseNamesContractTests
{
    [TestCase("mssql://sql.example.com/Ten%27ant", "Ten'ant")]
    [TestCase("mssql://sql.example.com/Ten%5Dant", "Ten]ant")]
    [TestCase("mssql://sql.example.com", null)]
    [TestCase("mssql://sql.example.com//", null)]
    [TestCase("mssql://sql.example.com/TenantA/extra", null)]
    public void Path_parsing(string upstream, string? expected) =>
        Assert.That(SqlDatabaseNames.TargetOf(new Uri(upstream)), Is.EqualTo(expected));

    static readonly SqlAllowEntry[] Allowlist = [new(SqlAllowKind.Exact, "App_Dev"), new(SqlAllowKind.Like, @"Tenant\_%")];

    [TestCase("MASTER", "system database")]
    [TestCase("msdb", "system database")]
    [TestCase("master ", "leading or trailing space")]
    [TestCase("TIRESIAS", "broker database")]
    [TestCase("AppXDev", "allowlist")]
    [TestCase("app_dev", "allowlist")]
    [TestCase("TenantXA", "allowlist")]
    [TestCase("Tenant", "allowlist")]
    public void Early_refusal(string database, string reason) =>
        Assert.That(SqlDatabaseNames.EarlyRefusal(database, "Tiresias", Allowlist), Does.Contain(reason));

    [TestCase("App_Dev")]
    [TestCase("Tenant_A")]
    [TestCase("Tenant_")]
    public void Allowed_names(string database) =>
        Assert.That(SqlDatabaseNames.EarlyRefusal(database, "Tiresias", Allowlist), Is.Null);

    [TestCase("%x", "too broad")]
    [TestCase("[A]x", "too broad")]
    [TestCase(@"Tenant\", @"\ must escape")]
    [TestCase(@"Ten\ant", @"\ must escape")]
    [TestCase(@"Tenant\\%", null)]
    [TestCase(@"Tenant\[%", null)]
    [TestCase(" Tenant%", "leading or trailing space")]
    [TestCase("", "empty")]
    public void Pattern_validation(string pattern, string? problem)
    {
        var result = SqlDatabaseNames.PatternProblem(new(SqlAllowKind.Like, pattern));
        if (problem is null)
            Assert.That(result, Is.Null);
        else
            Assert.That(result, Does.Contain(problem));
    }

    [TestCase(@"Tenant\%", "Tenant%", true)]
    [TestCase(@"Tenant\%", "TenantA", false)]
    [TestCase("Tenant[A-C]", "TenantB", true)]
    [TestCase("Tenant[A-C]", "TenantD", false)]
    [TestCase("Ten%A", "TenA", true)]
    [TestCase("Ten%A", "TenantAB", false)]
    public void Like_matching(string pattern, string database, bool matches) =>
        Assert.That(SqlDatabaseNames.Matches(new(SqlAllowKind.Like, pattern), database), Is.EqualTo(matches));

    [Test]
    public void An_exact_entry_is_not_a_pattern() =>
        Assert.That(SqlDatabaseNames.Matches(new(SqlAllowKind.Exact, "App_Dev"), "AppXDev"), Is.False);
}

public class SqlRouteContractTests
{
    [TestCase(1, "AppDb")]
    [TestCase(2, "OtherDb")]
    [TestCase(3, null)]
    public void Versions_1_to_3_are_legacy_whatever_the_path(int version, string? target) =>
        Assert.That(SqlSchema.Route(new(version, SqlSignatures.Unknown, ConnectionDatabase: "AppDb"), target), Is.EqualTo((SqlRoute.Legacy, (string?)null)));

    [Test]
    public void Server_mode_without_a_target_state_is_refused()
    {
        var (route, refusal) = SqlSchema.Route(new(0, SqlSignatures.Intact, SqlMode.Server, "BrokerDb", 4), "AppDb");
        Assert.That(route, Is.EqualTo(SqlRoute.Refused));
        Assert.That(refusal, Does.Contain("AppDb").And.Not.Contain("BrokerDb"));
    }

    [TestCase(SqlTargetState.Enrolled, "enrolled")]
    [TestCase(SqlTargetState.NotEnrolled, "not-enrolled")]
    [TestCase(SqlTargetState.NotAllowed, "not-allowed")]
    [TestCase(SqlTargetState.Broken, "broken")]
    [TestCase(null, "none")]
    public void Target_states_have_their_tsql_text(SqlTargetState? state, string text) =>
        Assert.That(SqlSchema.StateText(state), Is.EqualTo(text));

    [TestCase(0, SqlSchemaStatus.Refused)]
    [TestCase(1, SqlSchemaStatus.Outdated)]
    [TestCase(2, SqlSchemaStatus.Outdated)]
    [TestCase(3, SqlSchemaStatus.Ok)]
    public void A_per_database_install_is_assessed_as_before(int version, SqlSchemaStatus status) =>
        Assert.That(SqlSchema.Assess(new SqlSetupHealth(version, SqlSignatures.Intact)), Is.EqualTo(status));

    [Test]
    public void A_server_mode_answer_with_no_broker_version_is_refused() =>
        Assert.That(SqlSchema.Assess(new SqlSetupHealth(4, SqlSignatures.Intact, SqlMode.Server, "Tiresias")), Is.EqualTo(SqlSchemaStatus.Refused));

    [Test]
    public void Server_mode_versions()
    {
        Assert.That(SqlSchema.Current, Is.EqualTo(4));
        Assert.That(SqlSchema.ServerRequired, Is.EqualTo(4));
        Assert.That(SqlSchema.TargetRecommended, Is.EqualTo(4));
        Assert.That((SqlSchema.Required, SqlSchema.Recommended), Is.EqualTo((1, 3)));
    }

    [Test]
    public void A_broker_database_records_its_own_version_for_the_lease_end_reason() =>
        Assert.That(SqlSchema.EndReason(SqlSchema.ServerRequired, "revoked"), Is.EqualTo("killed"));
}

public class SqlDoctorServerModeTests
{
    static readonly DoctorSqlService AppDb = new("appdb", "sql.example.com", "AppDb");

    static DoctorCheck[] Checks(string body) => Doctor.SqlSchema([(AppDb, new DoctorBrokerAnswer(200, Encoding.UTF8.GetBytes(body)))]).ToArray();

    [Test]
    public void An_old_shape_answer_parses_with_no_server_fields()
    {
        var schema = DoctorSqlSchema.FromBroker("""{"version":3,"required":1,"recommended":3,"signatures":"intact"}"""u8.ToArray())!;
        Assert.That((schema.Mode, schema.DatabaseState, schema.BrokerVersion, schema.TidyBlocked, schema.MismatchConnection), Is.EqualTo(((string?)null, (string?)null, (int?)null, (bool?)null, (string?)null)));
        Assert.That(Checks("""{"version":3,"required":1,"recommended":3,"signatures":"intact"}""").Select(c => c.Status), Is.All.EqualTo(DoctorStatus.Ok));
    }

    [Test]
    public void A_server_answer_below_the_required_four_fails_with_the_enrol_fix()
    {
        var checks = Checks("""{"version":3,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":3,"signatures":"intact","tidyBlocked":false},"broker":{"version":4}}""");
        Assert.That(checks[0].Status, Is.EqualTo(DoctorStatus.Fail));
        Assert.That(checks[0].Fix, Is.EqualTo(new EnrollSqlDatabase("appdb", "sql.example.com", "AppDb")));
    }

    [TestCase("intact", DoctorStatus.Ok)]
    [TestCase("missing", DoctorStatus.Fail)]
    [TestCase("mismatch", DoctorStatus.Fail)]
    public void A_targets_signature_is_its_own_check_beside_an_intact_broker(string target, DoctorStatus status)
    {
        var checks = Checks($$$"""{"version":4,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":4,"signatures":"{{{target}}}","tidyBlocked":false},"broker":{"version":4}}""");
        Assert.That(checks.Single(c => c.Name == "SQL signatures for appdb").Status, Is.EqualTo(DoctorStatus.Ok));
        var check = checks.Single(c => c.Name == "SQL target signature for appdb");
        Assert.That(check.Status, Is.EqualTo(status));
        Assert.That(check.Detail, Does.Not.Contain("unknown"));
        if (status == DoctorStatus.Fail)
            Assert.That(check.Fix, Is.EqualTo(new EnrollSqlDatabase("appdb", "sql.example.com", "AppDb")));
        Assert.That(checks.Any(c => c.Name == "SQL tidy for appdb"), Is.False);
    }

    [Test]
    public void A_broken_broker_signature_in_server_mode_names_the_broker_signer()
    {
        var check = Checks("""{"version":4,"required":4,"recommended":4,"signatures":"mismatch","mode":"server","database":{"state":"enrolled","version":4,"signatures":"intact","tidyBlocked":false},"broker":{"version":4}}""")
            .Single(c => c.Name == "SQL signatures for appdb");
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Fail));
        Assert.That(check.Detail, Does.Contain("tiresias_broker_signer").And.Not.Contain("tiresias_signer "));
    }

    [Test]
    public void The_tidy_warning_names_the_command_to_clear_it()
    {
        var check = Checks("""{"version":4,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":4,"signatures":"intact","tidyBlocked":true},"broker":{"version":4}}""")
            .Single(c => c.Name == "SQL tidy for appdb");
        Assert.That(check.Status, Is.EqualTo(DoctorStatus.Warn));
        Assert.That(check.Detail, Does.Contain("tir.EnrollDatabase @Database = N'AppDb'"));
    }

    [Test]
    public void A_path_mismatch_in_server_mode_is_not_reported_as_a_label_warning()
    {
        var checks = Checks("""{"version":4,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"enrolled","version":4,"signatures":"intact","tidyBlocked":false},"broker":{"version":4},"upstreamMismatch":{"connection":"Tiresias","path":"AppDb"}}""");
        Assert.That(checks.Any(c => c.Name == "SQL label for appdb"), Is.False);
    }

    [Test]
    public void Server_mode_fix_texts_name_the_broker_script_and_enrolment_not_the_retired_script()
    {
        var instruction = new EnrollSqlDatabase("appdb", "sql.example.com", "AppDb").Instruction;
        Assert.That(instruction, Does.Contain("Set up a SQL Server").And.Contain("01-tiresias-broker.sql").And.Contain("tir.EnrollDatabase")
            .And.Contain("tiresias_broker_signer").And.Not.Contain("01-tiresias-setup.sql"));
        Assert.That(new UpgradeSqlSetup("appdb", "sql.example.com", "AppDb").Instruction, Does.Contain("tir.AdoptDatabase"));
    }

    [TestCase("not-enrolled")]
    [TestCase("not-allowed")]
    [TestCase("broken")]
    public void Each_refused_state_fails_and_names_only_the_services_database(string state)
    {
        var checks = Checks($$$"""{"version":0,"required":4,"recommended":4,"signatures":"intact","mode":"server","database":{"state":"{{{state}}}"},"broker":{"version":4}}""");
        Assert.That(checks[0].Status, Is.EqualTo(DoctorStatus.Fail));
        Assert.That(checks[0].Detail, Does.Contain(state).And.Contain("AppDb"));
        Assert.That(checks.Any(c => c.Name == "SQL target signature for appdb"), Is.False);
    }
}
