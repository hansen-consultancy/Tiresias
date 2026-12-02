using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Tiresias.Policy;
using Tiresias.Sql;

namespace Tiresias.Vault;

/// <summary>What someone typed into the app's "Set up a SQL Server" form, and what they confirmed.</summary>
/// <param name="Server">As SQL Server tools take it: <c>host</c>, <c>host,port</c> or <c>host\instance</c>.</param>
/// <param name="BrokerDatabase"><c>null</c>: the broker database found on the instance, else <c>Tiresias</c>.</param>
/// <param name="Adopt">Per-database installs the admin confirmed to adopt; the others coexist.</param>
/// <param name="HasPastedProvisioner">A provisioner password was pasted (its value is the Agent's, never the planner's).</param>
/// <param name="Rotate">Give the provisioner a new password, which stops every other holder.</param>
public sealed record SqlServerSetupInput(string Slug, string Server, string Database, string? BrokerDatabase = null,
    IReadOnlySet<string>? Adopt = null, bool HasPastedProvisioner = false, bool Rotate = false);

/// <summary>Where a problem belongs in the form; <see cref="None"/> for one about the instance.</summary>
public enum SqlServerSetupField { Slug, Server, Database, None }

public sealed record SqlServerSetupProblem(SqlServerSetupField Field, string Message);

/// <summary>A step of the setup, in <see cref="SqlServerSetupPlan.Actions"/> order.</summary>
public enum SqlSetupAction
{
    InstallBroker, ReplaceBrokerKey, AllowDatabase, Enroll, Reenroll, Adopt, DropLegacyMaster,
    ScheduleCleanup, RotateProvisioner, AddService, ResealService, RelabelService,
}

/// <summary>One step of the dry run; <see cref="Text"/> is what the app prints.</summary>
/// <param name="AfterApproval">A <see cref="SqlSetupAction.ResealService"/> that points the secret at the broker database: only after the vault change is approved.</param>
public sealed record SqlSetupStep(SqlSetupAction Action, string Text, string? Database = null, string? SecretSlug = null, bool AfterApproval = false)
{
    public override string ToString() => Text;
}

public enum SqlSetupConfirmationKind { Adopt, Rotate, ReplaceBrokerKey }

/// <summary>An explicit click the plan needs. Accepting an <see cref="SqlSetupConfirmationKind.Adopt"/> adds its database to <see cref="SqlServerSetupInput.Adopt"/>, then the app plans again.</summary>
/// <param name="Required">Declining stops the setup; otherwise it goes on without it.</param>
public sealed record SqlSetupConfirmation(SqlSetupConfirmationKind Kind, string? Database, string Text, bool Required);

public enum SqlProvisionerSourceKind { New, FromService, Pasted, Rotate }

/// <summary>Where the provisioner value the setup seals comes from.</summary>
/// <param name="SecretSlug">For <see cref="SqlProvisionerSourceKind.FromService"/>: the vault secret that signs in.</param>
public sealed record SqlProvisionerSource(SqlProvisionerSourceKind Kind, string? SecretSlug = null);

/// <param name="Service">The service the form asked for, or <c>null</c> when there are <see cref="Problems"/>.</param>
/// <param name="Replaces">The vault already has this service for the same database: setting up again renews its secrets.</param>
public sealed record SqlServerSetupPlan(Service? Service, IReadOnlyList<SqlServerSetupProblem> Problems, bool Replaces)
{
    /// <summary>The provisioner connection string of this service, shared by both grants.</summary>
    public string ProvisionerSecret => $"{Service?.Slug}-provisioner";

    public string Server { get; init; } = "";

    public string Database { get; init; } = "";

    /// <summary>The broker database on the instance: where every provisioner value connects.</summary>
    public string BrokerDatabase { get; init; } = SqlServerSetupPlanner.DefaultBrokerDatabase;

    /// <summary>The ordered dry run; empty for a form-only plan.</summary>
    public IReadOnlyList<SqlSetupStep> Actions { get; init; } = [];

    /// <summary>The target's enabled DDL triggers as observed, which a failed trial lease's hint names.</summary>
    public IReadOnlyList<string> TargetTriggers { get; init; } = [];

    public IReadOnlyList<SqlSetupConfirmation> Confirmations { get; init; } = [];

    /// <summary>Printed; nothing blocked.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];

    /// <summary><c>null</c> for a form-only plan or one with <see cref="Problems"/>.</summary>
    public SqlProvisionerSource? ProvisionerSource { get; init; }

    /// <summary>The vault services to save (added, or relabelled to the database they reach): the approval covers them.</summary>
    public IReadOnlyList<Service> Services { get; init; } = [];

    /// <summary>The longest retention and interval the setup scripts accept; <c>02-tiresias-cleanup-job.sql</c> and <c>tir.DropExpired</c> repeat them.</summary>
    public const int MaxLeaseRetentionDays = 36500, MaxCleanupMinutes = 720;

    /// <summary>Days the broker database keeps ended leases in its lease log (<c>tir.Lease</c>); 0 keeps them forever. Clamped to 0..<see cref="MaxLeaseRetentionDays"/>.</summary>
    public int LeaseRetentionDays { get; init => field = Math.Clamp(value, 0, MaxLeaseRetentionDays); } = 90;

    /// <summary>How often, in minutes, the cleanup job drops expired logins and purges the lease log. Clamped to 1..<see cref="MaxCleanupMinutes"/>.</summary>
    public int CleanupMinutes { get; init => field = Math.Clamp(value, 1, MaxCleanupMinutes); } = 15;

    /// <summary>The <c>sqlcmd</c> variables the setup scripts (<c>01</c>, <c>02</c>) use, as <see cref="SqlServerSetupPlanner.Batches"/> takes them.</summary>
    /// <param name="provisionerPassword">Always a fresh password: <c>01</c> uses it only when the login doesn't exist yet.</param>
    public IReadOnlyDictionary<string, string> ScriptVariables(string provisionerPassword) => new Dictionary<string, string>
    {
        ["BrokerDatabase"] = BrokerDatabase,
        ["ProvisionerPassword"] = provisionerPassword,
        ["RetainDays"] = LeaseRetentionDays.ToString(CultureInfo.InvariantCulture),
        ["CleanupMinutes"] = CleanupMinutes.ToString(CultureInfo.InvariantCulture),
    };
}

/// <summary>
/// The decision behind the app's SQL Server setup: validation, the service it saves (a
/// <c>mssql://host/Database</c> upstream with a <c>read</c> and a <c>write</c> grant that both hand
/// out temporary logins), and, given what the instance holds, the ordered steps: install the broker
/// database, allow and enrol or adopt databases, schedule cleanup, and which secrets to seal when.
/// Running them is the Agent's.
/// </summary>
public static class SqlServerSetupPlanner
{
    public const string DefaultBrokerDatabase = "Tiresias";

    /// <summary>A database name the setup script can bracket and quote: no <c>]</c>, <c>'</c> or control characters.</summary>
    static readonly Regex DatabasePattern = new(@"^[^\]'\[\p{C}]{1,128}$", RegexOptions.CultureInvariant);

    static readonly Regex HostPattern = new(@"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$", RegexOptions.CultureInvariant);

    /// <param name="facts"><c>null</c>: validate the form only.</param>
    public static SqlServerSetupPlan Plan(SqlServerSetupInput input, VaultDocument vault, SqlServerFacts? facts = null)
    {
        var problems = new List<SqlServerSetupProblem>();
        var slug = input.Slug.Trim();
        var server = input.Server.Trim();
        var database = input.Database.Trim();
        var named = input.BrokerDatabase?.Trim();

        var host = HostOf(server);
        if (server.Length == 0)
            problems.Add(new(SqlServerSetupField.Server, "Type the server's name, e.g. sql.example.com, sql.example.com,1433 or sql.example.com\\SQLEXPRESS."));
        else if (host is null)
            problems.Add(new(SqlServerSetupField.Server, $"'{server}' isn't a server name SQL Server tools take: host, host,port or host\\instance."));

        if (database.Length == 0)
            problems.Add(new(SqlServerSetupField.Database, "Type the database the apps use. It must exist already."));
        else if (!DatabasePattern.IsMatch(database) || database.ToLowerInvariant() is "master" or "tempdb" or "model" or "msdb")
            problems.Add(new(SqlServerSetupField.Database, $"'{database}' can't be set up: use an application database, without ] or ' in its name."));
        if (named is not null && !DatabasePattern.IsMatch(named))
            problems.Add(new(SqlServerSetupField.None, $"'{named}' can't be the broker database: no ], [ or ' in its name."));

        var replaces = false;
        if (!ServicePlanner.IsSlug(slug))
            problems.Add(new(SqlServerSetupField.Slug, $"'{slug}' can't be a service name: use lower-case letters, digits and dashes, e.g. appdb."));
        else if (vault.FindService(slug) is { } existing)
        {
            replaces = host is not null && existing.Upstream.Scheme == "mssql"
                && string.Equals(existing.Upstream.Host, host, StringComparison.OrdinalIgnoreCase)
                && string.Equals(SqlDatabaseNames.TargetOf(existing.Upstream), database, StringComparison.OrdinalIgnoreCase);
            if (!replaces)
                problems.Add(new(SqlServerSetupField.Slug, $"A service named {slug} exists already for {existing.Upstream}. Pick another name."));
        }

        if (problems.Count > 0)
            return new(null, problems, false);

        var secret = $"{slug}-provisioner";
        var none = new RequestRule(new HashSet<string>(), []);
        var service = new Service(slug, Upstream(host!, database),
        [
            new Grant("read", secret, none, IssuesLogins: true),
            new Grant("write", secret, none, IssuesLogins: true),
        ]);
        var form = new SqlServerSetupPlan(service, problems, replaces) { Server = server, Database = database, BrokerDatabase = named ?? DefaultBrokerDatabase };
        return facts is null ? form : new Planning(input, vault, facts, form).Run();
    }

    static Uri Upstream(string host, string database) => new($"mssql://{host}/{Uri.EscapeDataString(database)}");

    /// <summary>One plan against the facts, in the fixed order: key, broker, allowlist, adopt, enrol, legacy master, cleanup, provisioner, vault, reseals.</summary>
    sealed class Planning(SqlServerSetupInput input, VaultDocument vault, SqlServerFacts facts, SqlServerSetupPlan form)
    {
        readonly List<SqlServerSetupProblem> problems = [];
        readonly List<string> warnings = [];
        readonly List<SqlSetupConfirmation> confirmations = [];
        readonly List<SqlSetupStep> steps = [];

        string broker = form.BrokerDatabase;

        SqlDatabaseFact? Fact(string name) => facts.Databases.FirstOrDefault(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase));

        string Sqlcmd(string procedure, string database) => SqlDatabaseNames.TrustTriggersCommand(form.Server, broker, procedure, database);

        void Problem(string message) => problems.Add(new(SqlServerSetupField.None, message));

        public SqlServerSetupPlan Run()
        {
            if (!facts.SqlAuthenticationOn)
                return Refuse([new(SqlServerSetupField.None, "Turn on SQL Server authentication (mixed mode) on this server first: the temporary logins are SQL logins.")]);

            ChooseBroker();
            var requested = Fact(form.Database);
            if (requested is null)
                problems.Add(new(SqlServerSetupField.Database, facts.UnreadableDatabases.Contains(form.Database, StringComparer.OrdinalIgnoreCase)
                    ? $"{form.Database} isn't online or readable: bring it online, then set it up."
                    : $"{form.Database} doesn't exist on this server. Create it first."));
            else if (string.Equals(requested.Name, broker, StringComparison.OrdinalIgnoreCase))
                problems.Add(new(SqlServerSetupField.Database, $"{requested.Name} is the broker database: pick an application database."));
            if (problems.Count > 0)
                return Refuse(problems);

            var target = requested!;
            // The catalog's spelling: the broker database compares names by code point, so a typed one in another case would enrol but never lease.
            form = form with { Database = target.Name, Service = form.Service! with { Upstream = Upstream(form.Service.Upstream.Host, target.Name) } };
            var adopt = new HashSet<string>(input.Adopt ?? new HashSet<string>(), StringComparer.OrdinalIgnoreCase);
            // A stopped adoption is frozen already: resuming it needs no choice.
            foreach (var d in facts.Databases.Where(d => d.Kind == SqlDatabaseKind.Adopting))
                adopt.Add(d.Name);
            foreach (var d in facts.Databases.Where(d => d.Kind == SqlDatabaseKind.PerDatabase && !adopt.Contains(d.Name)))
                confirmations.Add(new(SqlSetupConfirmationKind.Adopt, d.Name, AdoptText(d), Required: SameName(d.Name, target.Name)));
            var adopted = facts.Databases.Where(d => adopt.Contains(d.Name) && d.Kind is SqlDatabaseKind.PerDatabase or SqlDatabaseKind.Adopting).ToList();

            var enrol = adopted.Any(d => SameName(d.Name, target.Name)) || target.Kind == SqlDatabaseKind.Enrolled && facts.BrokerKeyUsable
                ? null : target;
            foreach (var d in adopted.Append(enrol).OfType<SqlDatabaseFact>())
                if (d.DdlTriggers.Count > 0)
                    Problem($"{d.Name} has enabled DDL triggers ({string.Join(", ", d.DdlTriggers)}), which would run as you. Review them; to go ahead anyway, run by hand: "
                        + Sqlcmd(d.Kind is SqlDatabaseKind.PerDatabase or SqlDatabaseKind.Adopting ? "AdoptDatabase" : "EnrollDatabase", d.Name));

            var replaceKey = facts.BrokerVersion is not null && !facts.BrokerKeyUsable;
            var reenrol = new List<SqlDatabaseFact>();
            if (replaceKey)
            {
                var skipped = new List<string>();
                foreach (var d in facts.Databases.Where(d => d.Kind is SqlDatabaseKind.Enrolled or SqlDatabaseKind.Broken && !SameName(d.Name, target.Name)))
                    if (d.DdlTriggers.Count == 0)
                        reenrol.Add(d);
                    else
                        skipped.Add(d.Name);
                foreach (var name in facts.UnreadableDatabases)
                    skipped.Add(name);
                if (skipped.Count > 0)
                    warnings.Add($"After the key is replaced, these databases stay unusable until enrolled again by hand (tir.EnrollDatabase): {string.Join(", ", skipped)}.");
                confirmations.Add(new(SqlSetupConfirmationKind.ReplaceBrokerKey, null,
                    $"The broker's signing key in {broker} no longer signs. Replace it? Every enrolled database is enrolled again"
                    + (skipped.Count > 0 ? $"; {string.Join(", ", skipped)} can't be and stop working until enrolled by hand." : "."), Required: true));
            }

            var provisioner = ChooseProvisioner();
            if (problems.Count > 0)
                return Refuse(problems);

            // 1-2. The key, then the broker (every run).
            if (replaceKey)
                Step(SqlSetupAction.ReplaceBrokerKey, $"Replace the broker's signing key in {broker} and master's copy of it.");
            Step(SqlSetupAction.InstallBroker, facts.BrokerDatabases.Count == 0
                ? $"Create the broker database {broker} (01-tiresias-broker.sql)."
                : $"Bring the broker database {broker} up to date and sign its procedures again (01-tiresias-broker.sql)"
                    + (facts.CleanupLoginUsable ? "." : "; enable tiresias_cleanup, which the cleanup jobs run as."));
            // 3. The allowlist. The target too when already enrolled: a disallowed database keeps its enrolment but leases nothing.
            foreach (var d in adopted.Append(target).DistinctBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
                if (!d.Allowed && !facts.Allowlist.Any(e => SqlDatabaseNames.Matches(e, d.Name)))
                    Step(SqlSetupAction.AllowDatabase, $"Allow {d.Name} on the broker (tir.AllowDatabase, exact).", d.Name);
            // 4-5. Adopt, enrol.
            foreach (var d in adopted)
                Step(SqlSetupAction.Adopt, $"Adopt {d.Name}: end its open leases, remove its per-database procedures and enrol it (tir.AdoptDatabase).", d.Name);
            if (enrol is not null)
                Step(target.Kind == SqlDatabaseKind.Enrolled ? SqlSetupAction.Reenroll : SqlSetupAction.Enroll,
                    target.Kind == SqlDatabaseKind.Enrolled ? $"Enrol {target.Name} again under the new key (tir.EnrollDatabase)." : $"Enrol {target.Name} (tir.EnrollDatabase).", target.Name);
            foreach (var d in reenrol)
                Step(SqlSetupAction.Reenroll, $"Enrol {d.Name} again under the new key (tir.EnrollDatabase).", d.Name);
            // 6. master's legacy objects.
            if (adopted.Count > 0)
            {
                var legacyLeft = facts.Databases.Any(d => d.Kind is SqlDatabaseKind.PerDatabase or SqlDatabaseKind.Adopting && !adopt.Contains(d.Name));
                if (facts.UnreadableDatabases.Count > 0)
                    warnings.Add($"master's tiresias_signer stays: {string.Join(", ", facts.UnreadableDatabases)} can't be read and might hold a per-database install.");
                else if (!legacyLeft)
                    Step(SqlSetupAction.DropLegacyMaster, "Drop master's tiresias_signer login and tiresias_signing certificate, which no database uses any more.");
            }
            // 7. Cleanup (every run).
            Step(SqlSetupAction.ScheduleCleanup, $"Schedule the cleanup jobs (every {form.CleanupMinutes} minutes; tidy hourly), run as tiresias_cleanup (02-tiresias-cleanup-job.sql).");
            if (!facts.HasAgent)
                warnings.Add("SQL Server Agent isn't running here, so the cleanup jobs won't run: schedule tir.DropExpired and tir.TidyUsers yourself (docs/databases.md).");
            foreach (var d in facts.Databases.Where(d => d.Kind == SqlDatabaseKind.Enrolled && d.TidyBlocked))
                warnings.Add($"The tidy job skips {d.Name} (an enabled DDL trigger, or a run that never finished); review it, then: " + Sqlcmd("EnrollDatabase", d.Name));

            // 8. Rotation, then the password-only reseals.
            var sameInstance = facts.Secrets.Where(s => SameInstance(s.DataSource, form.Server)).ToList();
            var enrolledNow = new HashSet<string>(facts.Databases.Where(d => d.Kind == SqlDatabaseKind.Enrolled).Select(d => d.Name), StringComparer.OrdinalIgnoreCase);
            enrolledNow.UnionWith(adopted.Select(d => d.Name));
            enrolledNow.Add(target.Name);
            if (provisioner.Kind == SqlProvisionerSourceKind.Rotate)
                Step(SqlSetupAction.RotateProvisioner, "Give tiresias_provisioner a new password.");
            foreach (var s in sameInstance.Where(s => provisioner.Kind == SqlProvisionerSourceKind.Rotate || !s.SignsIn))
                Step(SqlSetupAction.ResealService, $"Seal {s.SecretSlug} again with the provisioner's current password.", s.InitialCatalog, s.SecretSlug);

            // 9-10. The vault: the service asked for, and every service whose label isn't the database its secret reaches.
            var services = new List<Service>();
            var own = vault.FindService(form.Service!.Slug);
            if (own is null || own.Upstream != form.Service.Upstream || !own.Grants.SequenceEqual(form.Service.Grants, GrantComparer.Instance))
            {
                services.Add(form.Service);
                Step(SqlSetupAction.AddService, $"Save the service {form.Service.Slug} for {form.Service.Upstream}.", target.Name, form.ProvisionerSecret);
            }
            var catalog = sameInstance.Where(s => !SameName(s.InitialCatalog, broker) && enrolledNow.Contains(s.InitialCatalog)).ToList();
            foreach (var s in catalog)
                foreach (var relabel in vault.Services.Where(v => v.Slug != form.Service.Slug && v.Grants.Any(g => g.SecretSlug == s.SecretSlug)
                    && !SameName(SqlDatabaseNames.TargetOf(v.Upstream) ?? "", s.InitialCatalog)))
                {
                    var moved = relabel with { Upstream = Upstream(relabel.Upstream.Host, s.InitialCatalog) };
                    services.Add(moved);
                    Step(SqlSetupAction.RelabelService, $"Label {relabel.Slug} with {s.InitialCatalog}, the database its secret has always reached ({relabel.Upstream} → {moved.Upstream}).", s.InitialCatalog, s.SecretSlug);
                }
            // 12. Catalog reseals, after the approval.
            foreach (var s in catalog)
                Step(SqlSetupAction.ResealService, $"After approval, point {s.SecretSlug} at the broker database {broker} (it reaches {s.InitialCatalog} through it).", s.InitialCatalog, s.SecretSlug, afterApproval: true);

            return form with
            {
                BrokerDatabase = broker,
                Actions = steps,
                TargetTriggers = target.DdlTriggers,
                Confirmations = confirmations,
                Warnings = warnings,
                ProvisionerSource = provisioner,
                Services = services,
            };
        }

        void Step(SqlSetupAction action, string text, string? database = null, string? secret = null, bool afterApproval = false) =>
            steps.Add(new(action, text, database, secret, afterApproval));

        SqlServerSetupPlan Refuse(IReadOnlyList<SqlServerSetupProblem> refusal) =>
            new SqlServerSetupPlan(null, refusal, form.Replaces) { Server = form.Server, Database = form.Database, BrokerDatabase = broker, Warnings = warnings };

        void ChooseBroker()
        {
            var named = input.BrokerDatabase?.Trim();
            if (facts.BrokerDatabases.Count > 1)
                Problem($"This server has more than one broker database ({string.Join(", ", facts.BrokerDatabases)}); keep one. They share master's certificate.");
            else if (facts.BrokerDatabases.Count == 1)
            {
                if (named is not null && !SameName(named, facts.BrokerDatabases[0]))
                    Problem($"This server's broker database is {facts.BrokerDatabases[0]}, not {named}: an instance has one.");
                broker = facts.BrokerDatabases[0];
                // The scripts bracket and quote it unescaped, like a typed name.
                if (!DatabasePattern.IsMatch(broker))
                    Problem($"This server's broker database '{broker}' has ], [, ' or a control character in its name, which setup can't handle: rename it.");
            }
            else if (facts.BrokerMasterObjectsExist)
                Problem("master has the broker's certificate or login tiresias_broker_signer, but no broker database is online: bring it online, or drop master's tiresias_broker_signer login and tiresias_broker_signing certificate.");
            if (facts.BrokerDbUntrusted.Count > 0)
                Problem($"The broker database {broker} is not trusted: {string.Join("; ", facts.BrokerDbUntrusted)}. Fix it, then set up again (docs/databases.md).");
        }

        SqlProvisionerSource ChooseProvisioner()
        {
            if (!facts.ProvisionerLoginExists)
                return new(SqlProvisionerSourceKind.New);
            if (input.Rotate)
            {
                confirmations.Add(new(SqlSetupConfirmationKind.Rotate, null,
                    "Give tiresias_provisioner a new password? Every other holder (other vaults, scripts) stops working until it pastes the new one.", Required: true));
                return new(SqlProvisionerSourceKind.Rotate);
            }
            var own = form.ProvisionerSecret;
            var signsIn = facts.Secrets.Where(s => s.SignsIn && SameInstance(s.DataSource, form.Server)).OrderBy(s => s.SecretSlug == own ? 0 : 1).FirstOrDefault();
            if (signsIn is not null)
                return new(SqlProvisionerSourceKind.FromService, signsIn.SecretSlug);
            if (input.HasPastedProvisioner && facts.PastedSignsIn)
                return new(SqlProvisionerSourceKind.Pasted);
            Problem(input.HasPastedProvisioner
                ? "The pasted password doesn't sign in as tiresias_provisioner."
                : "tiresias_provisioner exists already and no secret in this vault signs in as it: paste its password (ask whoever set up this server), or give it a new one.");
            return new(SqlProvisionerSourceKind.New);
        }

        static string AdoptText(SqlDatabaseFact d) =>
            $"{d.Name} has a per-database Tiresias install (version {d.Version?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}). "
            + "Adopt it? Its open leases end now, and brokers older than this one stop issuing logins for it.";
    }

    static bool SameName(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// What a failed trial lease's error means, naming the target's DDL <paramref name="triggers"/>
    /// when observed. A database DDL trigger runs as whoever ran the DDL (tiresias_provisioner), and
    /// the procedure's signature doesn't reach into it. 916: guest is off and the provisioner has no
    /// user there; 229: it may not do what the trigger does; 3609: the trigger rolled CREATE USER
    /// back. Letting it (a user for the provisioner, and what the trigger writes) is the administrator's call.
    /// </summary>
    /// <returns>A sentence to append to the error, or empty for any other error.</returns>
    public static string TrialLeaseHint(int number, string message, string database, IReadOnlyList<string> triggers)
    {
        var trigger = triggers.Count == 0 ? $"A DDL trigger in {database}" : $"A DDL trigger in {database} ({string.Join(", ", triggers)})";
        const string Fix = "review it; to keep it, create a user for tiresias_provisioner in the database and grant it what the trigger does, then set up again (docs/databases.md).";
        return number switch
        {
            916 => $" {trigger} runs on every CREATE USER as tiresias_provisioner, which has no user there; {Fix}",
            229 when Regex.Match(message, @"object '([^']+)', database '[^']+', schema '([^']+)'") is { Success: true } table =>
                $" {trigger} writes [{table.Groups[2].Value}].[{table.Groups[1].Value}] on every CREATE USER, as tiresias_provisioner; {Fix}",
            229 => $" {trigger} does something on every CREATE USER that tiresias_provisioner may not; {Fix}",
            3609 => $" {trigger} rolled the temporary user back; review it (docs/databases.md).",
            _ => "",
        };
    }

    /// <summary>Whether two server names reach one instance: host case, <c>.</c>/<c>(local)</c>, <c>tcp:</c> and the default port aside.</summary>
    public static bool SameInstance(string a, string b) => Normalize(a) == Normalize(b);

    static string Normalize(string server)
    {
        var s = server.Trim().ToLowerInvariant();
        if (s.StartsWith("tcp:", StringComparison.Ordinal))
            s = s[4..];
        if (s.EndsWith(",1433", StringComparison.Ordinal))
            s = s[..^5];
        var slash = s.IndexOf('\\', StringComparison.Ordinal);
        var host = slash < 0 ? s : s[..slash];
        if (host is "." or "(local)" or "127.0.0.1")
            host = "localhost";
        return slash < 0 ? host : host + s[slash..];
    }

    sealed class GrantComparer : IEqualityComparer<Grant>
    {
        public static readonly GrantComparer Instance = new();

        public bool Equals(Grant? x, Grant? y) =>
            x is not null && y is not null && x.Name == y.Name && x.SecretSlug == y.SecretSlug && x.IssuesLogins == y.IssuesLogins && x.RequiresElevation == y.RequiresElevation;

        public int GetHashCode(Grant obj) => HashCode.Combine(obj.Name, obj.SecretSlug);
    }

    /// <returns>The host part of <c>host</c>, <c>host,port</c> or <c>host\instance</c>, or <c>null</c> when it isn't one.</returns>
    static string? HostOf(string server)
    {
        var host = server;
        var comma = host.IndexOf(',', StringComparison.Ordinal);
        if (comma >= 0)
        {
            if (!ushort.TryParse(host[(comma + 1)..], out var port) || port == 0)
                return null;
            host = host[..comma];
        }
        var slash = host.IndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0)
        {
            var instance = host[(slash + 1)..];
            if (instance.Length is 0 or > 16 || !instance.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '$'))
                return null;
            host = host[..slash];
        }
        if (host is "." or "(local)")
            host = "localhost";
        return HostPattern.IsMatch(host) ? host.ToLowerInvariant() : null;
    }

    /// <summary>
    /// A <c>sqlcmd</c> script as the batches to send, the way <c>sqlcmd</c> would: split on lines that
    /// are only <c>GO</c>, <c>$(Name)</c> replaced, <c>:on error exit</c> dropped (each batch stops the
    /// run when it fails anyway).
    /// </summary>
    /// <exception cref="InvalidDataException">A variable the script uses has no value, or another <c>:</c> command.</exception>
    public static IReadOnlyList<string> Batches(string script, IReadOnlyDictionary<string, string> variables)
    {
        var batches = new List<string>();
        var batch = new StringBuilder();
        foreach (var raw in script.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.Trim().Equals("GO", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                continue;
            }
            if (line.StartsWith(':', StringComparison.Ordinal))
            {
                if (line.Equals(":on error exit", StringComparison.OrdinalIgnoreCase))
                    continue;
                throw new InvalidDataException($"The script uses {line}, which the setup can't run.");
            }
            batch.AppendLine(Regex.Replace(line, @"\$\((\w+)\)", m =>
                variables.TryGetValue(m.Groups[1].Value, out var value)
                    ? value
                    : throw new InvalidDataException($"The script needs $({m.Groups[1].Value}).")));
        }
        Flush();
        return batches;

        void Flush()
        {
            if (batch.ToString().Trim().Length > 0)
                batches.Add(batch.ToString());
            batch.Clear();
        }
    }
}
