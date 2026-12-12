using System.Collections.ObjectModel;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Tiresias.Access;
using Tiresias.Agent;
using Tiresias.App.Logic;
using Tiresias.Client;
using Tiresias.Policy;
using Tiresias.Vault;

namespace Tiresias.App.Views;

/// <summary>
/// The vault's services, as <c>tir service list|add|remove</c> sees them: slug, upstream and grants,
/// never a secret value. Adding goes through <see cref="ServicePlanner"/>, the same decision as the
/// CLI, and its problems are shown beside the field they are about. A new secret's value is typed
/// into a password box, so the window stays out of screen capture; the value is dropped when the
/// agent locks or the window closes. In solo mode the broker uses a saved service from its next
/// request.
/// </summary>
public partial class ServicesPage : UserControl
{
    readonly ServicesViewModel model = new();

    public ServicesPage()
    {
        InitializeComponent();
        DataContext = model;
        App.Current.Host.StateChanged += OnAgentStateChanged;
        Unloaded += (_, _) =>
        {
            App.Current.Host.StateChanged -= OnAgentStateChanged;
            model.Value = "";
        };
    }

    void OnAgentStateChanged() => Dispatcher.BeginInvoke(model.RefreshLockState);

    /// <summary>The add form, from <i>What do you need?</i>; <paramref name="upstream"/> fills in the address.</summary>
    public void Add(string? upstream) => model.Add(upstream);

    /// <summary>Set up a SQL Server, from <i>What do you need?</i>.</summary>
    public void SetUpSqlServer() => model.SetUpSql();

    /// <summary>Set up a RavenDB, from <i>What do you need?</i>.</summary>
    public void SetUpRaven() => model.SetUpRaven(null);

}

/// <param name="IsSql">A SQL Server service, which Open in SSMS acts on.</param>
public sealed record ServiceRow(string Slug, string Upstream, string Grants, bool IsSql = false)
{
    public IReadOnlyList<DetailField> Details =>
    [
        new(Text.Get("Services_ColSlug"), Slug),
        new(Text.Get("Services_ColUpstream"), Upstream),
        new(Text.Get("Services_ColGrants"), Grants),
    ];
}

public sealed partial class ServicesViewModel : ObservableObject
{
    /// <summary>The window this model drives, so a question opens over it.</summary>
    static Window? Owner() => Application.Current.Windows.OfType<StatusWindow>().FirstOrDefault();

    bool attempted;

    public ServicesViewModel()
    {
        Reload();
        RefreshLockState();
    }

    public ObservableCollection<ServiceRow> Rows { get; } = [];

    /// <summary>Secret names already in the vault, to pick from instead of typing a new value.</summary>
    public ObservableCollection<string> Secrets { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RemoveCommand), nameof(EditCommand), nameof(UsageCommand), nameof(OpenInSsmsCommand))]
    public partial ServiceRow? SelectedRow { get; set; }

    [ObservableProperty]
    public partial string State { get; set; } = "";

    [ObservableProperty]
    public partial string Message { get; set; } = "";

    [ObservableProperty]
    public partial bool NeedsUnlock { get; set; }

    /// <summary>The last Open in SSMS found no SSMS, so the Get SSMS link shows beside the message.</summary>
    [ObservableProperty]
    public partial bool OffersSsmsDownload { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsListing))]
    public partial bool IsAdding { get; set; }

    public bool IsListing => !IsAdding;

    /// <summary>The service the form edits, as the planner described it; <c>null</c> while adding one.</summary>
    ServiceInput? editing;

    [ObservableProperty]
    public partial string FormHeading { get; set; } = Text.Get("Services_AddHeading");

    /// <summary>Editing keeps the name: renaming would break every reference to it.</summary>
    [ObservableProperty]
    public partial bool SlugLocked { get; set; }

    [ObservableProperty]
    public partial string Slug { get; set; } = "";

    [ObservableProperty]
    public partial string Upstream { get; set; } = "";

    [ObservableProperty]
    public partial string Secret { get; set; } = "";

    [ObservableProperty]
    public partial string Value { get; set; } = "";

    [ObservableProperty]
    public partial string Methods { get; set; } = "GET";

    [ObservableProperty]
    public partial string Allow { get; set; } = "";

    [ObservableProperty]
    public partial bool Elevation { get; set; }

    [ObservableProperty]
    public partial bool NeedsValue { get; set; }

    [ObservableProperty]
    public partial string SecretHint { get; set; } = "";

    [ObservableProperty]
    public partial string AllowHint { get; set; } = "";

    [ObservableProperty]
    public partial string SlugError { get; set; } = "";

    [ObservableProperty]
    public partial string UpstreamError { get; set; } = "";

    [ObservableProperty]
    public partial string SecretError { get; set; } = "";

    [ObservableProperty]
    public partial string ValueError { get; set; } = "";

    [ObservableProperty]
    public partial string MethodsError { get; set; } = "";

    [ObservableProperty]
    public partial string AllowError { get; set; } = "";

    /// <summary>Locked, the value just typed is forgotten, as the secrets editor forgets its values.</summary>
    public void RefreshLockState()
    {
        var unlocked = App.Current.Host.Keys.IsUnlocked;
        if (!unlocked)
            Value = "";
        NeedsUnlock = !unlocked;
        State = Text.Get(unlocked ? "Services_StateUnlocked" : "Services_StateLocked");
    }

    [RelayCommand]
    async Task UnlockAsync()
    {
        await App.Current.UnlockAsync(PromptReason.Services, interactive: true);
        RefreshLockState();
    }

    /// <summary>Adding starts from <i>What do you need?</i>, which leads back here for the kinds this window sets up.</summary>
    [RelayCommand]
    void ChooseNeed() => App.Current.ShowWindow<NeedsWindow>();

    public void Add(string? upstream)
    {
        Open(null);
        Upstream = upstream ?? "";
    }

    /// <summary>Opens the form empty to add a service, or filled in to edit <paramref name="existing"/>.</summary>
    void Open(ServiceInput? existing)
    {
        editing = existing;
        FormHeading = existing is null ? Text.Get("Services_AddHeading") : Text.Format("Services_EditHeading", existing.Slug);
        SlugLocked = existing is not null;
        Slug = existing?.Slug ?? "";
        Upstream = existing?.Upstream ?? "";
        Secret = existing?.Secret ?? "";
        Value = "";
        Methods = existing?.Methods is { } methods ? string.Join(", ", methods) : "GET";
        Allow = existing?.Allow is { } allow ? string.Join("\n", allow) : "";
        Elevation = existing?.RequiresElevation ?? false;
        attempted = false;
        ClearErrors();
        Message = "";
        IsAdding = true;
        Hints();
    }

    [RelayCommand]
    void Cancel()
    {
        editing = null;
        Value = "";
        IsAdding = false;
        Message = "";
    }

    [RelayCommand(CanExecute = nameof(CanRemove))]
    async Task Remove()
    {
        if (SelectedRow is not { } row)
            return;
        if (!AskWindow.Confirm(Owner(), Text.Get("Services_RemoveConfirmTitle"), Text.Format("Services_RemoveConfirmBody", row.Slug), Text.Get("Services_Remove")))
            return;
        try
        {
            if (!await PolicyApproval.ApplyAsync(Owner(), [], [row.Slug], confirmed: true))
                return;
            AppLog.Info($"service {row.Slug} removed");
            Reload();
            Message = Text.Format("Services_Removed", row.Slug);
        }
        catch (InvalidOperationException e)
        {
            Message = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException
            or System.Security.Cryptography.CryptographicException)
        {
            ProblemWindow.Show(e, "removing a service");
        }
    }

    bool CanRemove() => SelectedRow is not null;

    [RelayCommand(CanExecute = nameof(CanRemove))]
    void Usage()
    {
        if (SelectedRow is { } row && Load()?.FindService(row.Slug) is { } service)
            new UsageWindow(service) { Owner = Owner() }.ShowDialog();
    }

    bool CanOpenInSsms() => SelectedRow is { IsSql: true };

    /// <summary>SSMS as the workday lease's temporary login; locking or quitting clears the password from the clipboard at once.</summary>
    [RelayCommand(CanExecute = nameof(CanOpenInSsms))]
    async Task OpenInSsms()
    {
        if (SelectedRow is not { } row)
            return;
        OffersSsmsDownload = false;
        if (App.Current.Host.Keys.Hello is null)
            await App.Current.UnlockAsync(PromptReason.Services, interactive: true);
        RefreshLockState();
        if (App.Current.Host.Keys.Hello is null)
        {
            Message = Text.Get("Services_Ssms_Locked");
            return;
        }
        var outcome = await Ssms.OpenAsync(row.Slug, ApproveSsmsAsync, ct: App.Current.Lifetime);
        AppLog.Info($"ssms {row.Slug}: {outcome.Status}");
        OffersSsmsDownload = outcome.Status == SsmsStatus.NotInstalled;
        Message = SsmsMessage.Of(outcome);
    }

    static async Task<SignedApproval?> ApproveSsmsAsync(AccessRequest request, IReadOnlyList<string> lines, CancellationToken ct)
    {
        if (!await App.Current.Consent.AskSsmsAsync(request.ServiceSlug, lines, ct))
            return null;
        // The demo has no lease to sign with; Ssms's demo machine checks the request, not a signature.
        if (DemoMode.On)
            return new SignedApproval(Approval.ForMint("demo", request, DateTimeOffset.UtcNow).Canonical(), []);
        if (App.Current.Host.Keys.Hello is not { } hello)
            return null;
        try
        {
            return Approvals.Mint(hello, request);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    [RelayCommand]
    static void GetSsms()
    {
        if (!DemoMode.On)
            Desktop.Open("https://aka.ms/ssms");
    }

    public void SetUpSql()
    {
        var window = new SqlServerWindow { Owner = Owner() };
        window.Saved += slug =>
        {
            Reload();
            SelectedRow = Rows.FirstOrDefault(r => r.Slug == slug);
            Message = Text.Format("Services_SqlSaved", slug);
        };
        window.ShowDialog();
    }

    /// <summary>
    /// How the selected service is edited: in Set up a RavenDB when that saved it, else in the add
    /// form when that can show it faithfully (one grant, no body limit, no logins); otherwise not.
    /// </summary>
    (RavenSetupInput? Raven, ServiceInput? Http) Editable()
    {
        if (SelectedRow is not { } row || Load()?.FindService(row.Slug) is not { } service)
            return default;
        return RavenSetupPlanner.Recognize(service) is { } raven ? (raven, null) : (null, ServicePlanner.Describe(service));
    }

    static VaultDocument? Load()
    {
        try
        {
            return VaultEditor.Load();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            return null;
        }
    }

    bool CanEdit() => Editable() is not (null, null);

    [RelayCommand(CanExecute = nameof(CanEdit))]
    void Edit()
    {
        switch (Editable())
        {
            case ({ } raven, _):
                SetUpRaven(raven);
                break;
            case (_, { } http):
                Open(http);
                break;
        }
    }

    public void SetUpRaven(RavenSetupInput? existing)
    {
        var window = new RavenServerWindow(existing) { Owner = Owner() };
        window.Saved += slug =>
        {
            Reload();
            SelectedRow = Rows.FirstOrDefault(r => r.Slug == slug);
            Message = Text.Format("Services_RavenSaved", slug);
        };
        window.ShowDialog();
    }

    [RelayCommand]
    async Task Save()
    {
        attempted = true;
        VaultDocument vault;
        try
        {
            vault = VaultEditor.Load();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            ProblemWindow.Show(e, "reading the vault");
            return;
        }
        var plan = Validate(vault);
        if (plan.Service is not { } service)
            return;
        if (plan.NeedsSecret)
        {
            if (App.Current.Host.Keys.Hello is not { } hello)
            {
                ValueError = Text.Get("Services_ValueLocked");
                return;
            }
            if (Value.Length == 0)
            {
                ValueError = Text.Get("Services_ValueEmpty");
                return;
            }
            var bytes = Encoding.UTF8.GetBytes(Value);
            try
            {
                VaultEditor.SealSecret(plan.SecretSlug, bytes, hello);
            }
            catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException
                or InvalidDataException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
            {
                ProblemWindow.Show(e, "sealing a service's secret");
                return;
            }
            finally
            {
                Array.Clear(bytes);
            }
            AppLog.Info($"secret {plan.SecretSlug} sealed for service {service.Slug}");
        }
        var edited = editing is not null;
        try
        {
            if (!await PolicyApproval.ApplyAsync(Owner(), [service], []))
            {
                Message = Text.Get("Policy_Declined");
                return;
            }
        }
        catch (InvalidOperationException e)
        {
            Message = e.Message;
            return;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException
            or System.Security.Cryptography.CryptographicException)
        {
            ProblemWindow.Show(e, edited ? "saving a service" : "adding a service");
            return;
        }
        AppLog.Info($"service {service.Slug} {(edited ? "changed" : "added")}");
        Value = "";
        editing = null;
        IsAdding = false;
        Reload();
        SelectedRow = Rows.FirstOrDefault(r => r.Slug == service.Slug);
        Message = Text.Format(edited ? "Services_Saved" : plan.AllowsEveryPath ? "Services_AddedEveryPath" : "Services_Added", service.Slug);
    }

    partial void OnSlugChanged(string value) => Changed();

    partial void OnUpstreamChanged(string value) => Changed();

    partial void OnSecretChanged(string value) => Changed();

    partial void OnMethodsChanged(string value) => Changed();

    partial void OnAllowChanged(string value) => Changed();

    partial void OnValueChanged(string value)
    {
        if (value.Length > 0)
            ValueError = "";
    }

    /// <summary>Hints follow every keystroke; problems only after the first Save, so an empty form isn't all red.</summary>
    void Changed()
    {
        if (!IsAdding)
            return;
        Hints();
        if (attempted)
        {
            try
            {
                Validate(VaultEditor.Load());
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
            {
                // Save reports it; typing shouldn't.
            }
        }
    }

    void Hints()
    {
        var secret = Secret.Trim().Length > 0 ? Secret.Trim() : Slug.Trim();
        var known = Secrets.Contains(secret);
        NeedsValue = secret.Length > 0 && !known;
        SecretHint = secret.Length == 0 ? Text.Get("Services_SecretHint")
            : known ? Text.Format("Services_SecretExists", secret)
            : Text.Format("Services_SecretNew", secret);
        AllowHint = Text.Get(Allow.Trim().Length == 0 ? "Services_AllowEveryPath" : "Services_AllowHint");
    }

    ServicePlan Validate(VaultDocument vault)
    {
        // Deny patterns and the grant's name aren't in the form; an edit keeps them as they were.
        var plan = ServicePlanner.Plan(new ServiceInput(
            Slug, Upstream, Secret,
            [Methods],
            Allow.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            editing?.Deny,
            editing?.Grant,
            Elevation), vault, editing?.Slug);
        ClearErrors();
        foreach (var problem in plan.Problems)
        {
            var text = Explain(problem);
            switch (problem.Field)
            {
                case ServiceField.Slug or ServiceField.Grant:
                    SlugError = Join(SlugError, text);
                    break;
                case ServiceField.Upstream:
                    UpstreamError = Join(UpstreamError, text);
                    break;
                case ServiceField.Secret:
                    SecretError = Join(SecretError, text);
                    break;
                case ServiceField.Methods:
                    MethodsError = Join(MethodsError, text);
                    break;
                default:
                    AllowError = Join(AllowError, text);
                    break;
            }
        }
        return plan;

        static string Join(string existing, string text) => existing.Length == 0 ? text : $"{existing}\n{text}";
    }

    /// <summary>The planner's problem in the app's words, which talk about fields rather than <c>tir</c>'s options.</summary>
    static string Explain(ServiceProblem problem) => problem.Kind switch
    {
        ServiceProblemKind.SlugInvalid => Text.Get("Services_ProblemSlugInvalid"),
        ServiceProblemKind.SlugTaken => Text.Format("Services_ProblemSlugTaken", problem.Value),
        ServiceProblemKind.UpstreamInvalid => Text.Format("Services_ProblemUpstreamInvalid", problem.Detail),
        ServiceProblemKind.UpstreamNotHttps => Text.Format("Services_ProblemUpstreamNotHttps", problem.Detail),
        ServiceProblemKind.SecretInvalid => Text.Get("Services_ProblemSecretInvalid"),
        ServiceProblemKind.GrantInvalid => Text.Get("Services_ProblemGrantInvalid"),
        ServiceProblemKind.MethodInvalid => Text.Format("Services_ProblemMethodInvalid", problem.Value),
        ServiceProblemKind.AllowInvalid or ServiceProblemKind.DenyInvalid => Text.Format("Services_ProblemPatternInvalid", problem.Value, problem.Detail),
        _ => problem.Message,
    };

    void ClearErrors() => SlugError = UpstreamError = SecretError = ValueError = MethodsError = AllowError = "";

    void Reload()
    {
        Rows.Clear();
        Secrets.Clear();
        VaultDocument vault;
        try
        {
            vault = VaultEditor.Load();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
        {
            Message = Text.Get("Services_Unreadable");
            AppLog.Error(e, "services: vault unreadable");
            return;
        }
        foreach (var secret in vault.Secrets.Select(s => s.Slug).Order(StringComparer.Ordinal))
            Secrets.Add(secret);
        foreach (var service in vault.Services.OrderBy(s => s.Slug, StringComparer.Ordinal))
            Rows.Add(new(service.Slug, service.Upstream.ToString(), string.Join("\n", service.Grants.Select(g => Describe(g, vault))), service.Upstream.Scheme == "mssql"));
        if (Rows.Count == 0)
            Message = Text.Get("Services_None");
    }

    static string Describe(Grant grant, VaultDocument vault)
    {
        var text = Text.Format("Services_Grant", grant.Name, string.Join(", ", grant.Rule.Methods.Order(StringComparer.Ordinal)),
            string.Join("  ", grant.Rule.Allow), grant.SecretSlug);
        if (grant.RequiresElevation)
            text += Text.Get("Services_GrantElevated");
        if (vault.FindSecret(grant.SecretSlug) is null)
            text += Text.Get("Services_GrantSecretMissing");
        return text;
    }
}

/// <summary>An <see cref="SsmsOutcome"/> in the app's words, from <c>Strings.resx</c>.</summary>
static class SsmsMessage
{
    public static string Of(SsmsOutcome outcome)
    {
        var target = outcome.Database is { } db ? $"{outcome.Server}/{db}" : outcome.Server ?? "";
        var message = outcome.Status switch
        {
            SsmsStatus.Opened when outcome.Detail is not null => Text.Format("Services_Ssms_NotCopied", target, outcome.Login ?? ""),
            SsmsStatus.Opened => Text.Format("Services_Ssms_Opened", target, outcome.Login ?? ""),
            SsmsStatus.Demo => Text.Format("Services_Ssms_Demo", target, outcome.Login ?? ""),
            SsmsStatus.NotInstalled => Text.Get("Services_Ssms_NotInstalled"),
            SsmsStatus.NotSql => Text.Format("Services_Ssms_NotSql", outcome.Service),
            SsmsStatus.NoLoginGrant => Text.Format("Services_Ssms_NoLoginGrant", outcome.Service),
            SsmsStatus.UnknownGrant => Text.Format("Services_Ssms_UnknownGrant", outcome.Service, outcome.Grant ?? ""),
            SsmsStatus.Locked => Text.Get("Services_Ssms_Locked"),
            SsmsStatus.BrokerFailed => Text.Format("Services_Ssms_BrokerFailed", outcome.Detail ?? ""),
            SsmsStatus.LaunchFailed => Text.Format("Services_Ssms_LaunchFailed", outcome.Detail ?? ""),
            _ => Text.Get("Services_Ssms_NotApproved"),
        };
        if (!outcome.Ok)
            return message;
        var notes = outcome.Notes.Select(note => note switch
        {
            SsmsNote.GrantDowngraded => Text.Get("Services_Ssms_NoteDowngraded"),
            SsmsNote.TickTrustServerCertificate => Text.Get("Services_Ssms_NoteTrust"),
            SsmsNote.TickEncrypt => Text.Get("Services_Ssms_NoteEncrypt"),
            SsmsNote.TickEncryptStrict => Text.Get("Services_Ssms_NoteEncryptStrict"),
            SsmsNote.NoDatabase => Text.Get("Services_Ssms_NoteNoDatabase"),
            _ => Text.Get("Services_Ssms_NoteShared"),
        });
        return string.Join("\n", notes.Prepend(message));
    }
}
