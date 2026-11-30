using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Tiresias.AdminTier;
using Tiresias.Protocol;
using Tiresias.UserSecrets;

namespace Tiresias.Client;

public enum DoctorStatus
{
    Ok,
    Warn,
    Fail,
}

/// <summary>
/// One line of <c>tir doctor</c>. A line with a fix, or about how a credential is delivered, is a
/// <b>finding</b>: something the user can act on. A delivery finding also says where it sits on the
/// two axes now and where its fix takes it.
/// </summary>
/// <param name="Fix">What raises it, for a UI to open filled in or the CLI to print.</param>
/// <param name="Now">The delivery's position today; <c>null</c> on a line about Tiresias's own health.</param>
/// <param name="Better">The position <paramref name="Fix"/> reaches.</param>
/// <param name="Kind">For a finding a check can raise many times, what its findings are, as a plural noun phrase
/// ("projects that ..."), so a UI can show them as one line with a count. <c>null</c> for a one-off line.</param>
/// <param name="Subject">What the finding is about that can change under the same name, such as a file's key
/// names. A dismissal is bound to it, so a change raises the finding again. Never a secret value.</param>
public sealed record DoctorCheck(string Name, DoctorStatus Status, string Detail, DoctorFix? Fix = null, Position? Now = null, Position? Better = null, string? Kind = null, string? Subject = null)
{
    public bool IsFinding => Fix is not null || Now is not null;

    /// <summary>
    /// About something only a developer has (user secrets, git, containers...). The app leaves such a
    /// line out of Passed on a PC without developer tools (docs/developer-tools.md); a finding or a
    /// Warn/Fail line always shows.
    /// </summary>
    public bool ForDevelopers { get; init; }

    /// <summary>A Warn line about solo mode's trade-offs that has no fix: the app shows it as passed to whoever isn't a developer.</summary>
    public bool SoloNote { get; init; }

    /// <summary>
    /// How the line reads on a PC without developer tools, where leniency meant for a developer
    /// doesn't apply (docs/developer-tools.md); <c>null</c> when it reads the same.
    /// </summary>
    public DoctorCheck? WithoutDeveloperTools { get; init; }

    /// <summary>
    /// The installed thing an attack surface finding is about (an extension, a log-on entry, a
    /// program), the same across its updates. With it, a dismissal follows the thing rather than the
    /// line's name, and holds as long as the <see cref="Signer"/> and <see cref="Reasons"/> it accepted do.
    /// </summary>
    public string? Item { get; init; }

    /// <summary>Why the <see cref="Item"/> was flagged; a dismissal accepts these and comes back for any other.</summary>
    public IReadOnlyList<string>? Reasons { get; init; }

    /// <summary>Who stands behind the <see cref="Item"/>, as checked; <c>null</c> when unsigned or unknown.</summary>
    public Publisher? Signer { get; init; }

    /// <summary>
    /// Trusting the <see cref="Signer"/> hides this finding: its reasons only doubt how much the item
    /// is used or how well its publisher is known. Never set for a blocked program, a missing
    /// signature, a broken entry or a vulnerability.
    /// </summary>
    public bool TrustHides { get; init; }

    /// <summary>
    /// About what can reach credentials (programs, extensions, log-on entries, decoy incidents, engines
    /// and VMs open to the account) rather than how they are held: Home shows it under
    /// *What can reach them* (docs/attack-surface.md#ranking).
    /// </summary>
    public bool Surface { get; init; }
}

/// <summary>What the vault file says about recoverability: which secrets lack a Hello or a recovery wrap.</summary>
/// <param name="Unbound">Secrets not yet bound to their policy, which the broker refuses until migrated.</param>
public sealed record DoctorVault(int Secrets, IReadOnlyList<string> WithoutHello, IReadOnlyList<string> WithoutRecovery, IReadOnlyList<string>? Unbound = null);

/// <summary>A file the doctor read: its path and text (<c>null</c> when unreadable).</summary>
public sealed record DoctorFile(string Path, string? Text);

/// <summary>
/// The facts <c>tir doctor</c> judges, gathered by the Keyring from the machine. Every member only
/// observes; nothing here changes state, prompts, or reads a secret value.
/// </summary>
public interface IDoctorProbe
{
    bool Enrolled { get; }
    bool HasDeviceKey { get; }
    bool RecoveryKeySet { get; }
    bool RecoveryKeyNeedsVerification => false;

    /// <summary>Enrolled with the broker this device hosts itself (solo mode) rather than a remote one.</summary>
    bool Solo => false;

    /// <summary>Solo mode: whether the broker runs as the Windows service rather than inside the app.</summary>
    BrokerServiceState BrokerService => BrokerServiceState.NotInstalled;

    /// <summary><c>null</c> when the vault file is missing.</summary>
    DoctorVault? Vault { get; }

    /// <summary>Whether the trust chain names this device's Windows Hello key (docs/trust-links.md); <c>null</c> when there is no chain to read.</summary>
    Task<bool?> HelloBoundAsync() => Task.FromResult<bool?>(null);

    /// <summary>The HTTP status of an unsigned call to the broker (401 means up), or <c>null</c> when unreachable.</summary>
    Task<int?> BrokerStatusAsync();

    /// <summary>Whether something answers on the forwarder's loopback port.</summary>
    Task<bool> ForwarderListeningAsync();

    /// <summary>Every <c>secrets.json</c> under the user-secrets root.</summary>
    IEnumerable<DoctorFile> UserSecretsFiles();

    /// <summary>Project files to check for unprotected user secrets; empty unless asked for.</summary>
    IEnumerable<DoctorFile> Projects();

    /// <summary>Names of user environment variables that look like secrets and aren't sealed. Never values.</summary>
    IReadOnlyList<string> ExposedVariables => [];

    /// <summary><c>appsettings*.json</c> files to check for passwords and certificate paths; empty unless asked for.</summary>
    IEnumerable<DoctorFile> ConfigFiles() => [];

    /// <summary>Paths of files holding a private key (<c>.pfx</c>, <c>.p12</c>, or a PEM with one); empty unless asked for. Never their contents.</summary>
    IEnumerable<string> KeyFiles() => [];

    /// <summary>The <c>.git/config</c> of every repository in the project folders; empty unless asked for.</summary>
    IEnumerable<DoctorFile> GitConfigs() => [];

    /// <summary>The user's git credential helper and stored hosts; <c>null</c> when unknown. Never a token.</summary>
    DoctorGitCredentials? GitCredentials => null;

    /// <summary>The package tools' credential files, the user's own and those in the project folders; see <see cref="Doctor.PublishingKeys"/>.</summary>
    IEnumerable<DoctorToolFile> ToolFiles() => [];

    /// <summary>Names of the user's Windows environment variables, whatever they hold. Never values.</summary>
    IReadOnlyCollection<string> UserVariableNames => [];

    /// <summary>The vault's RavenDB services with their certificates as recorded at setup. Never the certificate.</summary>
    IEnumerable<DoctorRavenCertificate> RavenCertificates() => [];

    /// <summary>The broker's answer to <c>/clearance</c> for the service; <c>null</c> when it didn't answer. Never prompts.</summary>
    Task<DoctorBrokerAnswer?> RavenClearanceAsync(string service) => Task.FromResult<DoctorBrokerAnswer?>(null);

    /// <summary>The vault's SQL Server services (<c>mssql://</c>).</summary>
    IEnumerable<DoctorSqlService> SqlServices() => [];

    /// <summary>The broker's answer to <c>/sql-schema</c> for the service; <c>null</c> when it didn't answer. Never prompts.</summary>
    Task<DoctorBrokerAnswer?> SqlSchemaAsync(string service) => Task.FromResult<DoctorBrokerAnswer?>(null);

    /// <summary>The sealed environment's deliveries, by name; <c>null</c> while locked. See <see cref="Doctor.KeysAsValues"/>.</summary>
    DoctorEnvironment? SealedEnvironment => null;

    /// <summary>Extensions installed for the user in programs that host them, from their metadata.</summary>
    IEnumerable<InstalledExtension> Extensions() => [];

    /// <summary>Programs Windows starts at log-on, with whether each is signed.</summary>
    IEnumerable<StartupEntry> StartupEntries() => [];

    /// <summary>The global tools of the last listing, read without listing again; empty when there is none.</summary>
    IReadOnlyList<GlobalTool> GlobalTools() => [];

    /// <summary>The opt-in online lookups' saved answers; <c>null</c> while they are off (docs/attack-surface.md#trust).</summary>
    TrustLookups? TrustLookups => null;

    /// <summary>Who signed a local program file, when its signature verifies; <c>null</c> otherwise.</summary>
    Publisher? Signer(string path) => null;

    /// <summary>Which program got which credential, and when, from the local activity and audit logs.</summary>
    IEnumerable<CredentialUse> CredentialUses() => [];

    /// <summary>Paths of blocked programs whose file still exists.</summary>
    IEnumerable<string> BlockedPrograms() => [];

    /// <summary>
    /// When programs last ran for the user, where Windows records it: every program the user started
    /// themselves (UserAssist), and, with the admin tier installed, how any program or one under a
    /// folder of <paramref name="of"/> last ran (its <c>lastrun</c>).
    /// </summary>
    IEnumerable<ProgramRun> ProgramRuns(IReadOnlyCollection<string> of) => [];

    /// <summary>The uninstall registry entries, machine and user, each with whether its uninstaller and folder are on disk.</summary>
    IEnumerable<UninstallEntry> UninstallEntries() => [];

    /// <summary>The programs winget installed, from the day's saved listing; never listed here, which takes seconds.</summary>
    IReadOnlyList<WingetPackage> WingetPackages() => [];

    /// <summary>Whether a domain, Entra ID or device management manages this PC.</summary>
    Management Management => Management.None;

    /// <summary>Uses of a decoy, from the activity log.</summary>
    IEnumerable<DecoyUseRecord> DecoyUses() => [];

    /// <summary>The decoys placed (docs/decoys.md), or <c>null</c> when there are none.</summary>
    DoctorDecoys? Decoys => null;

    /// <summary>The config files of the CLIs that sign in as the user. See <see cref="Doctor.CliSignIns"/>.</summary>
    DoctorCliConfigs CliConfigs => new(null, null);

    /// <summary>The slug of a vault GitHub App service, for <c>tir exec gh</c>; <c>null</c> when there is none.</summary>
    string? GitHubAppService => null;

    /// <summary>The optional admin tier (docs/admin-tier.md); <c>null</c> when it isn't installed.</summary>
    AdminTierFacts? AdminTier => null;

    /// <summary>Alert sinks whose alerts aren't arriving, from the app's sender; empty outside the app.</summary>
    IReadOnlyList<Alerts.FailingSink> FailingAlertSinks => [];
    /// <summary>What the user's account can open of their containers, WSL and VMs (docs/containers-and-vms.md). No contents.</summary>
    ReachFacts Reach => ReachFacts.None;

    /// <summary>Names inside the environments in <paramref name="scope"/>, through read-only calls; only when the user asked. Never a value.</summary>
    Task<ReachContents> ReachContentsAsync(ReachScope scope, CancellationToken ct) => Task.FromResult(new ReachContents(null));

    /// <summary>
    /// The devcontainer files in the project folders and in <paramref name="workspaces"/> (the folders
    /// running containers were started for), with the names in them and their env files. Never a value.
    /// </summary>
    IEnumerable<DevcontainerFile> Devcontainers(IReadOnlyCollection<string> workspaces) => [];

    /// <summary>What VS Code's Dev Containers forwards into containers; <c>null</c> when it isn't installed.</summary>
    DevcontainerForwarding? DevcontainerForwarding => null;

    /// <summary>The package managers and toolchains installed, with their versions and user-level settings. See <see cref="Doctor.SupplyChain"/>.</summary>
    IEnumerable<DoctorToolchain> Toolchains() => [];
}

/// <summary>How many decoys are placed, and whether something listens on their endpoints (checked without connecting, which would be a hit).</summary>
/// <param name="Held">The admin tier holds the set and is the one listening (docs/admin-tier.md), so the agent needn't run.</param>
public sealed record DoctorDecoys(int Placed, bool Listening, bool Held = false);

/// <summary>
/// The <c>tir doctor</c> checklist: turns probe facts into ok / warn / fail lines. A failure is
/// something that leaks or can't be recovered; a warning is something that works but shouldn't.
/// Of an unprotected secrets file it reports how many keys it holds, never their names or values.
/// </summary>
public static partial class Doctor
{
    /// <param name="contents">What <see cref="IDoctorProbe.ReachContentsAsync"/> found, when the user asked to look inside; <c>null</c> otherwise.</param>
    public static async Task<IReadOnlyList<DoctorCheck>> RunAsync(IDoctorProbe probe, ReachContents? contents = null)
    {
        var checks = new List<DoctorCheck>
        {
            probe.Enrolled ? new("broker pinned", DoctorStatus.Ok, "enrolled") : new("broker pinned", DoctorStatus.Fail, "not enrolled: run tir enroll"),
            probe.HasDeviceKey ? new("device key", DoctorStatus.Ok, "present") : new("device key", DoctorStatus.Fail, "missing: run tir enroll"),
            probe.RecoveryKeySet ? new("recovery key", DoctorStatus.Ok, "set")
                : new("recovery key", DoctorStatus.Fail, probe.RecoveryKeyNeedsVerification
                    ? "verify the existing paper key with tir recovery restore"
                    : "no recovery key enrolled; run tir recovery init"),
            Vault(probe.Vault),
        };

        if (await probe.HelloBoundAsync() is { } bound)
            checks.Add(bound
                ? new("trust chain", DoctorStatus.Ok, "this device's Windows Hello key signs the links that add trust")
                : new("trust chain", DoctorStatus.Warn, "this device's Windows Hello key isn't in the trust chain yet, so it can't add a device or change trust: run tir trust bind-hello"));
        if (probe.Solo)
        {
            checks.AddRange(SoloTradeOffs);
            checks.Add(BrokerProcess(probe.BrokerService));
        }
        var brokerStatus = probe.Enrolled ? await probe.BrokerStatusAsync() : null;
        if (probe.Enrolled)
            checks.Add(brokerStatus switch
            {
                null when probe.Solo && probe.BrokerService != BrokerServiceState.NotInstalled => new("broker reachable", DoctorStatus.Fail, "no answer: the broker runs as the Tiresias service; start it in Windows Services"),
                null when probe.Solo => new("broker reachable", DoctorStatus.Fail, "no answer: the broker runs inside the Tiresias app; start the app (or tir agent)"),
                null => new("broker reachable", DoctorStatus.Fail, "no answer (NetBird down, or the broker stopped)"),
                401 => new("broker reachable", DoctorStatus.Ok, "answers and refuses unsigned calls"),
                var status => new("broker reachable", DoctorStatus.Warn, $"answered {status} to an unsigned call; expected 401"),
            });
        if (probe.Solo)
            checks.Add(new("forwarder", DoctorStatus.Ok, "not needed: the solo broker identifies callers itself"));
        else
            checks.Add(await probe.ForwarderListeningAsync()
                ? new("forwarder", DoctorStatus.Ok, "listening on loopback")
                : new("forwarder", DoctorStatus.Warn, "not running: placeholders work only against the broker directly"));

        if (probe.Decoys is { Placed: > 0 } decoys)
            checks.Add(DecoysLine(decoys));
        if (probe.AdminTier is { Installed: true } adminTier)
            checks.Add(AdminTierLine(adminTier));
        checks.AddRange(FailingAlerts(probe.FailingAlertSinks));
        var developer = checks.Count;
        checks.AddRange(probe.UserSecretsFiles().Select(UserSecretsFile).OfType<DoctorCheck>());
        checks.AddRange(probe.Projects().Select(Project).OfType<DoctorCheck>());
        ForDevelopers(checks, developer);
        checks.Add(probe.ExposedVariables switch
        {
            [] => new(VariablesCheck, DoctorStatus.Ok, "none of your user environment variables look like secrets"),
            var names => new(VariablesCheck, DoctorStatus.Warn,
                $"{names.Count} look like secrets and every program you run can read them: {string.Join(", ", names)}. Seal them in the app's Environment variables window, or with tir env protect",
                new ProtectVariables(names), Position.Plaintext, Position.SealedApproved),
        });
        developer = checks.Count;
        checks.AddRange(ConfigChecks(probe.UserSecretsFiles(), probe.ConfigFiles(), probe.KeyFiles()));
        checks.AddRange(GitTokens(probe.GitConfigs(), probe.GitCredentials));
        checks.AddRange(PublishingKeys(probe.ToolFiles(), probe.UserVariableNames));
        var ravenCertificates = probe.RavenCertificates().ToArray();
        checks.AddRange(RavenExpiry(ravenCertificates, DateTimeOffset.UtcNow));
        var clearances = new List<(DoctorRavenCertificate, DoctorBrokerAnswer?)>();
        foreach (var certificate in ravenCertificates)
            clearances.Add((certificate, brokerStatus is null ? null : await probe.RavenClearanceAsync(certificate.Service)));
        checks.AddRange(RavenClearance(clearances));
        var schemas = new List<(DoctorSqlService, DoctorBrokerAnswer?)>();
        foreach (var service in probe.SqlServices())
            schemas.Add((service, brokerStatus is null ? null : await probe.SqlSchemaAsync(service.Service)));
        checks.AddRange(SqlSchema(schemas));
        checks.AddRange(KeysAsValues(probe.SealedEnvironment));
        ForDevelopers(checks, developer);
        // A program blocked for using a decoy is that finding, not "This wasn't me"'s.
        var (startup, installed) = (probe.StartupEntries().ToArray(), probe.UninstallEntries().ToArray());
        DecoyUseRecord[]? decoyUses = null;
        string[] blocked = [], otherBlocks = [];
        try
        {
            decoyUses = [.. probe.DecoyUses()];
            blocked = [.. probe.BlockedPrograms()];
        }
        catch (IOException)
        {
            decoyUses = null;
        }
        var runs = probe.ProgramRuns(RunsAsked(startup, installed, blocked)).ToArray();
        if (decoyUses is null)
            checks.Add(new("decoy incidents and program blocks", DoctorStatus.Warn, "The admin service could not supply its incident history and block list."));
        else
        {
            checks.AddRange(Surface(Decoys(decoyUses, blocked, DateTimeOffset.UtcNow, runs)));
            otherBlocks = [.. blocked.Where(b => !decoyUses.Any(u => !u.IsRead && SamePath(u.Program, b)))];
        }
        developer = checks.Count;
        checks.AddRange(CliSignIns(probe.CliConfigs, probe.GitHubAppService));
        var reach = probe.Reach;
        checks.AddRange(Surface(Reach(reach)));
        checks.AddRange(Contents(reach, contents));
        checks.AddRange(WslContents(reach, contents));
        checks.AddRange(Surface(HyperVContents(reach, contents)));
        string[] workspaces = [.. contents?.Docker?.Containers.Select(c => PastableFolder(c.Workspace)).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase) ?? []];
        checks.AddRange(Devcontainers(probe.Devcontainers(workspaces), probe.DevcontainerForwarding)
            .Select(c => c.Name == ForwardingCheck ? c with { Surface = true } : c));
        ForDevelopers(checks, developer);
        var (uses, now) = (probe.CredentialUses().ToArray(), DateTimeOffset.UtcNow);
        var management = probe.Management;
        checks.AddRange(Managed(management));
        var (judgedStartup, judgedInstalled) = Judged(management, startup, installed);
        checks.AddRange(Surface(AttackSurface(probe.Extensions(), judgedStartup, uses, otherBlocks, now, runs)));
        checks.AddRange(Surface(KnownVulnerabilities(probe.GlobalTools(), probe.TrustLookups)));
        checks.AddRange(Surface(UninstallEntries(judgedInstalled, probe.WingetPackages())));
        checks.AddRange(Surface(UnusedApplications(judgedInstalled, runs, uses, now, probe.Signer)));
        checks.AddRange(SupplyChain(probe.Toolchains()));
        return checks;
    }

    /// <summary>Marks lines as about what can reach credentials.</summary>
    static IEnumerable<DoctorCheck> Surface(IEnumerable<DoctorCheck> checks) => checks.Select(c => c with { Surface = true });

    /// <summary>Marks the lines from <paramref name="from"/> on as about something only a developer has.</summary>
    static void ForDevelopers(List<DoctorCheck> checks, int from)
    {
        for (var i = from; i < checks.Count; i++)
            checks[i] = checks[i] with { ForDevelopers = true };
    }

    /// <summary>The name of the environment variables check.</summary>
    public const string VariablesCheck = "environment variables";

    /// <summary>What solo mode gives up next to a remote broker (docs/desktop-app.md), stated on every run.</summary>
    static readonly DoctorCheck[] SoloTradeOffs =
    [
        new("mode", DoctorStatus.Ok, "Solo: the broker runs on this device; encryption, leases, placeholders, consent and audit all apply"),
        new("egress", DoctorStatus.Warn, "Solo: requests leave from your own connection, so there is no fixed IP for upstreams to allow-list") { SoloNote = true },
        new("isolation", DoctorStatus.Warn, "Solo: secrets live on the same machine as your agents and are not protected from code running as admin") { SoloNote = true },
    ];

    /// <summary>Where solo mode's broker runs (docs/broker-service.md).</summary>
    static DoctorCheck BrokerProcess(BrokerServiceState service) => service switch
    {
        BrokerServiceState.Running => new("broker process", DoctorStatus.Ok, "Broker runs as the Tiresias service, out of reach of programs running as you"),
        BrokerServiceState.Stopped => new("broker process", DoctorStatus.Fail, "The Tiresias service is installed but stopped: start it in Windows Services, or run tir solo service install again"),
        _ => new("broker process", DoctorStatus.Warn, "Broker runs inside the app: install the service for process isolation (tir solo service install, as administrator)"),
    };

    public const string AdminTierCheck = "admin tier";

    /// <summary>Whether a use of a placed decoy is seen: the agent listens, or the admin tier holding the set does.</summary>
    static DoctorCheck DecoysLine(DoctorDecoys decoys) => (decoys.Listening, decoys.Held) switch
    {
        (true, false) => new("decoys", DoctorStatus.Ok, $"{decoys.Placed} placed; a program that uses one is named"),
        (true, true) => new("decoys", DoctorStatus.Ok, $"{decoys.Placed} placed, held by the admin tier, which listens from boot; a program that uses one is named"),
        (false, false) => new("decoys", DoctorStatus.Warn, $"{decoys.Placed} placed, but nothing listens on their endpoints, so a use goes unseen: start the app or tir agent"),
        (false, true) => new("decoys", DoctorStatus.Warn, $"{decoys.Placed} placed, held by the admin tier, but it can't listen on their endpoints (a port is taken), so a use goes unseen"),
    };

    /// <summary>The admin tier, when installed: running and which version, or a failure when nothing it does happens.</summary>
    static DoctorCheck AdminTierLine(AdminTierFacts tier) => tier.State switch
    {
        AdminTierState.Stopped => new(AdminTierCheck, DoctorStatus.Fail,
            "installed but stopped, so nothing it does happens: Set up again in the app's About page"),
        AdminTierState.NotAnswering => new(AdminTierCheck, DoctorStatus.Fail,
            "the service runs, but no answer came from it: it hung, or another program holds its pipe's name. Restart the PC; if it stays, Remove and Set up again in About"),
        AdminTierState.Older => new(AdminTierCheck, DoctorStatus.Warn,
            $"running version {tier.Status!.Version}, older than this Tiresias ({tier.AppVersion}): Update in the app's About page"),
        _ => new(AdminTierCheck, DoctorStatus.Ok, $"running, version {tier.Status!.Version}; features on: {tier.Features}"),
    };

    static DoctorCheck Vault(DoctorVault? vault)
    {
        const string name = "vault";
        if (vault is null)
            return new(name, DoctorStatus.Warn, "no vault file yet");
        if (vault.WithoutRecovery.Count > 0)
            return new(name, DoctorStatus.Fail, $"{vault.WithoutRecovery.Count} of {vault.Secrets} secrets have no recovery wrap: {string.Join(", ", vault.WithoutRecovery)}");
        if (vault.WithoutHello.Count > 0)
            return new(name, DoctorStatus.Warn, $"{vault.WithoutHello.Count} of {vault.Secrets} secrets can't be unlocked with Hello: {string.Join(", ", vault.WithoutHello)}");
        if (vault.Unbound is { Count: > 0 } unbound)
            return new(name, DoctorStatus.Fail, $"{unbound.Count} of {vault.Secrets} secrets aren't bound to their services' settings yet, so the broker refuses them: "
                + $"{string.Join(", ", unbound)}. Unlock in the Tiresias app and approve, or run tir vault migrate");
        return new(name, DoctorStatus.Ok, $"{vault.Secrets} secrets, all with Hello and recovery wraps, bound to their services' settings");
    }

    /// <returns><c>null</c> for an empty file, one without keys, or one that is sealed and clean: nothing to report.</returns>
    /// <remarks>
    /// A plaintext file is a warning, not a failure: it is what .NET does by default, the app works,
    /// and sealing it breaks any app that doesn't use Tiresias.Extensions.Configuration yet. A file of
    /// settings only (<see cref="SecretsContents"/>) has nothing to seal, so it is an Ok line.
    /// </remarks>
    static DoctorCheck? UserSecretsFile(DoctorFile file)
    {
        var id = UserSecretsIdOf(file.Path);
        var name = $"user secrets {id}";
        switch (SecretsFile.Classify(file.Text))
        {
            case SecretsFileKind.Plain:
                var document = Parse(file.Text!);
                var keys = UserSecretsVault.FlattenKeys(document);
                return SecretsContents.Of(document) switch
                {
                    SecretsContent.Empty => null,
                    SecretsContent.Settings => new(name, DoctorStatus.Ok, $"holds settings, not secrets: {Keys(keys.Count)}"),
                    _ => new(name, DoctorStatus.Warn, $"in plain text: {Keys(keys.Count)} any program running as you can read. Seal it once the project uses Tiresias.Extensions.Configuration: run the app once, or use Seal now in the secrets editor",
                        new ReviewUserSecrets(id), Position.Plaintext, Position.SealedApproved, "user secrets files in plain text", KeyNames(keys)),
                };
            case SecretsFileKind.Invalid:
                return new(name, DoctorStatus.Fail, "not valid JSON; apps reading it will fail at startup", new ReviewUserSecrets(id), Kind: "user secrets files that aren't valid JSON");
            case SecretsFileKind.Sealed:
                JsonObject? plain;
                try
                {
                    plain = SecretsFile.Read(file.Text!).PlainAdditions;
                }
                catch (Exception e) when (e is InvalidDataException or FormatException or JsonException or InvalidOperationException)
                {
                    return new(name, DoctorStatus.Fail, $"sealed envelope unreadable ({e.Message})", new ReviewUserSecrets(id), Kind: "sealed user secrets files that can't be read");
                }
                if (plain is null)
                    return null;
                var added = UserSecretsVault.FlattenKeys(plain);
                return new(name, DoctorStatus.Warn, $"sealed, but {added.Count} plaintext key(s) were added beside it; they are sealed on the next run",
                    new ReviewUserSecrets(id), Position.Plaintext, Position.SealedApproved, "sealed user secrets files with plaintext keys added beside them", KeyNames(added));
            default:
                return null;
        }
    }

    static DoctorCheck? Project(DoctorFile file)
    {
        if (file.Text is null || !UserSecretsId().IsMatch(file.Text))
            return null;
        return file.Text.Contains(ReferenceConfigurationPackage.Package, StringComparison.Ordinal)
            ? null
            : new($"project {file.Path}", DoctorStatus.Warn, "sets <UserSecretsId> but doesn't reference Tiresias.Extensions.Configuration, so its secrets.json stays plaintext",
                new ReferenceConfigurationPackage(file.Path), Position.Plaintext, Position.SealedApproved,
                "projects that set <UserSecretsId> but don't reference Tiresias.Extensions.Configuration");
    }

    static string Keys(int count) => count == 1 ? "1 key" : $"{count} keys";

    /// <summary>A file's key names, order aside: a dismissal bound to them lapses when a key is added.</summary>
    static string KeyNames(IEnumerable<string> keys) => string.Join('\n', keys.Order(StringComparer.Ordinal));

    static JsonNode? Parse(string text) =>
        JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

    [GeneratedRegex(@"<UserSecretsId>\s*[^<\s]+\s*</UserSecretsId>")]
    private static partial Regex UserSecretsId();
}
