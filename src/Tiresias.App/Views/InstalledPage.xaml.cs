using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Tiresias.Agent;
using Tiresias.App.Logic;
using Tiresias.Client;

namespace Tiresias.App.Views;

/// <summary>
/// The installed-apps list with what Tiresias knows of each program's use (docs/attack-surface.md,
/// <b>Installed</b>). It changes nothing by itself: a program winget installed, and a dotnet or npm
/// global tool, can be updated or uninstalled through its manager after the user approves the exact
/// command (#106); any other program is uninstalled in Settings, which runs its own uninstaller.
/// </summary>
public partial class InstalledPage : UserControl
{
    public InstalledPage()
    {
        InitializeComponent();
        var model = new InstalledViewModel();
        DataContext = model;
        Loaded += async (_, _) => await model.LoadCommand.ExecuteAsync(null);
    }

    void OnOpenSettings(object sender, RoutedEventArgs e) => Desktop.Open("ms-settings:appsfeatures");

    async void OnAnalyzeAi(object sender, RoutedEventArgs e) =>
        await AiAnalysisWindow.OpenAsync(Window.GetWindow(this), AiAnalysisScope.Surface);

    void OnTrust(object sender, RoutedEventArgs e) => (DataContext as InstalledViewModel)?.ToggleTrust();

    async void OnUpdate(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected.Update: { } fix } model)
            await model.RunAsync(Window.GetWindow(this), fix);
    }

    async void OnUninstall(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected.Uninstall: { } fix } model)
            await model.RunAsync(Window.GetWindow(this), fix);
    }

    void OnSearchOnline(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected: { } row })
            Desktop.Open(InstalledDetails.SearchOnline(row.Name, row.Version).AbsoluteUri);
    }

    void OnOsv(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected.Osv: { } page })
            Desktop.Open(page.AbsoluteUri);
    }

    void OnCopy(object sender, RoutedEventArgs e)
    {
        if (DataContext is not InstalledViewModel { Selected: not null } model)
            return;
        try
        {
            Clipboard.SetText(model.DetailsText());
        }
        catch (System.Runtime.InteropServices.ExternalException ex)
        {
            // Another program has the clipboard open; the user can press again.
            AppLog.Error(ex, "copying the installed details");
        }
    }

    void OnReveal(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected.Extension.Folder: { } folder })
            Desktop.Reveal(folder);
    }

    async void OnRecycle(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { Selected.Extension.Folder: { } folder } model)
            await model.RecycleAsync(Window.GetWindow(this), folder);
    }

    async void OnCleanUp(object sender, RoutedEventArgs e)
    {
        if (DataContext is InstalledViewModel { CleanUpFolder: { } folder } model)
            await model.RecycleAsync(Window.GetWindow(this), folder);
    }
}

/// <param name="ShortUse">The list's column: a date or a few words.</param>
/// <param name="Use">The details panel's line: what is known of its use, in full.</param>
/// <param name="Icon">The icon its entry names; <c>null</c> shows a generic one.</param>
/// <param name="ProgramFile">The file whose signature the panel checks when the row is selected.</param>
/// <param name="InstalledOn">The install date, or why it isn't known.</param>
/// <param name="IsNew">Installed in the last <see cref="InstalledFilter.NewDays"/> days.</param>
/// <param name="Mark">What its program file's signature says (<see cref="ProgramMarks"/>).</param>
/// <param name="Tool">The global tool it is, which the online lookups ask about; <c>null</c> for a program or an extension.</param>
/// <param name="Update">Its manager's update, when it knows a newer version (<see cref="PackageActions"/>).</param>
/// <param name="Uninstall">Its manager's uninstall, when its manager is known.</param>
/// <param name="Removal">How to remove it, or why it can't be, in words.</param>
/// <param name="Verified">Its checked publisher (a valid signature's, an extension's marketplace's), which trust is given to; <c>null</c> for none.</param>
/// <param name="Trust">Whether the user trusts <paramref name="Verified"/>, for the list's Publisher column and picker.</param>
/// <param name="Extension">The extension it is; <c>null</c> for a program or a tool.</param>
public sealed record InstalledRow(string Name, string Version, string For, string ShortUse, string Use, string Reached, string Folder, ImageSource? Icon,
    string Publisher, string? ProgramFile, string InstalledOn, bool IsNew, ProgramMark Mark, GlobalTool? Tool = null, PackageFix? Update = null,
    PackageFix? Uninstall = null, string Removal = "", Publisher? Verified = null, PublisherTrust Trust = PublisherTrust.Unverified,
    InstalledExtension? Extension = null)
{
    /// <summary>Who put an extension there, or that it is a leftover; empty for a program or a tool, which hides the line.</summary>
    public string Source => Extension is { } e && InstalledDetails.Source(e) is var (key, argument) ? Text.Format(key, argument) : "";

    public Visibility SourceVisibility => Extension is null ? Visibility.Collapsed : Visibility.Visible;

    /// <summary>Built in, Policy or Left behind beside an extension's name; empty hides it.</summary>
    public string Badge => Extension is { } e && InstalledDetails.Badge(e) is { } key ? Text.Get(key) : "";

    public Visibility BadgeVisibility => Badge.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

    /// <summary>OSV.dev's page for a global tool, to check the lookup's answer; <c>null</c> hides its button.</summary>
    public Uri? Osv => Tool is { } tool ? InstalledDetails.OsvPage(tool) : null;

    public Visibility OsvVisibility => Osv is null ? Visibility.Collapsed : Visibility.Visible;

    public Visibility RevealVisibility => Extension?.Folder is { } folder && (Directory.Exists(folder) || File.Exists(folder)) ? Visibility.Visible : Visibility.Collapsed;

    /// <summary>A leftover's own folder can go to the Recycle Bin.</summary>
    public Visibility RecycleVisibility => Extension is { Leftover: not ExtensionLeftover.None, Folder: { } folder } && Directory.Exists(folder)
        ? Visibility.Visible : Visibility.Collapsed;

    public string TrustTip => Text.Get(InstalledTrust.Tip(Trust));

    public Visibility TrustedVisibility => Trust == PublisherTrust.Trusted ? Visibility.Visible : Visibility.Collapsed;

    public Visibility VerifiedVisibility => Trust == PublisherTrust.Verified ? Visibility.Visible : Visibility.Collapsed;

    public string UpdateLabel => Update is null ? "" : PackageActions.Target(Update) is { } version
        ? Text.Format(PackageActions.Ask(Update).Button, version) : Text.Get(PackageActions.Ask(Update).Button);

    public string UninstallLabel => Uninstall is null ? "" : Text.Format(PackageActions.Ask(Uninstall).Button, Uninstall.Command.Manager);

    public Visibility UpdateVisibility => Update is null ? Visibility.Collapsed : Visibility.Visible;

    public Visibility UninstallVisibility => Uninstall is null ? Visibility.Collapsed : Visibility.Visible;

    public string Spoken => string.Join(". ", new[] { Name, IsNew ? NewTip : null, MarkTip(Mark), Badge.Length > 0 ? Badge : null, TrustTip, Use }.OfType<string>());

    public static string NewTip => Text.Format("Installed_ShowNew", InstalledFilter.NewDays);

    /// <summary>What a mark says, for its tooltip and a screen reader; <c>null</c> for none.</summary>
    public static string? MarkTip(ProgramMark mark) => mark switch
    {
        ProgramMark.Unsigned => Text.Get("Installed_UnsignedTip"),
        ProgramMark.BuiltByYou => Text.Get("Program_BuiltByYouTip"),
        _ => null,
    };

    public Visibility NewVisibility => IsNew ? Visibility.Visible : Visibility.Collapsed;

    public Visibility UnsignedVisibility => Mark == ProgramMark.Unsigned ? Visibility.Visible : Visibility.Collapsed;

    public Visibility BuiltByYouVisibility => Mark == ProgramMark.BuiltByYou ? Visibility.Visible : Visibility.Collapsed;

    public Visibility IconVisibility => Icon is null ? Visibility.Collapsed : Visibility.Visible;

    public Visibility GenericIconVisibility => Icon is null ? Visibility.Visible : Visibility.Collapsed;
}

public sealed partial class InstalledViewModel : ObservableObject
{
    IReadOnlyList<InstalledProgram> all = [];

    /// <summary>Icons by the entry's <c>DisplayIcon</c>, read with the list, off the UI thread.</summary>
    IReadOnlyDictionary<string, ImageSource> icons = new Dictionary<string, ImageSource>();

    public IReadOnlyList<Choice<InstalledView>> Filters { get; } =
    [
        new(Text.Get("Installed_ShowAll"), InstalledView.All),
        new(Text.Get("Installed_ShowUnused"), InstalledView.Unused),
        new(Text.Get("Installed_ShowUnsigned"), InstalledView.Unsigned),
        new(Text.Format("Installed_ShowNew", InstalledFilter.NewDays), InstalledView.New),
        new(Text.Get("Installed_ShowExtensions"), InstalledView.Extensions),
        new(Text.Get("Installed_ShowTools"), InstalledView.Tools),
    ];

    public IReadOnlyList<Choice<PublisherFilter>> PublisherFilters { get; } =
    [
        new(Text.Get("Installed_PublisherAll"), PublisherFilter.All),
        new(Text.Get("Installed_PublisherTrusted"), PublisherFilter.Trusted),
        new(Text.Get("Installed_PublisherVerified"), PublisherFilter.Verified),
        new(Text.Get("Installed_PublisherUnverified"), PublisherFilter.Unverified),
    ];

    [ObservableProperty]
    public partial PublisherFilter PublisherView { get; set; }

    partial void OnPublisherViewChanged(PublisherFilter value) => Apply();

    IReadOnlyList<AddOn> extensions = [], tools = [];

    /// <summary>What winget installed, from the day's listing, to match programs against.</summary>
    IReadOnlyList<WingetPackage> winget = [];

    /// <summary>Joined to a domain, Entra ID or device management: machine-wide software is then the administrator's.</summary>
    bool managed;

    /// <summary>Runs a package fix once the user approves it, then lists everything again; a failure is said in a dialog.</summary>
    public async Task RunAsync(Window? owner, PackageFix fix)
    {
        if (await PackageRun.ApproveAndRunAsync(owner, fix) is not { } outcome)
            return;
        if (!outcome.Done)
            AskWindow.Tell(owner, null, outcome.Message);
        await LoadAsync();
    }

    /// <summary>
    /// Moves a leftover's folder, or all of a host's at once, to the Recycle Bin once the user agrees,
    /// then lists everything again. Nothing loads it, and the Recycle Bin gives it back.
    /// </summary>
    public async Task RecycleAsync(Window? owner, string folder)
    {
        if (!AskWindow.Confirm(owner, Text.Get("Installed_RecycleHeading"), Text.Format("Installed_RecycleBody", folder), Text.Get("Installed_RecycleAction")))
            return;
        if (!await Task.Run(() => Desktop.Recycle(folder)))
            AskWindow.Tell(owner, null, Text.Format("Installed_RecycleFailed", folder));
        await LoadAsync();
    }

    /// <summary>The folder that holds every leftover of the selected one's host; <c>null</c> hides Clean up.</summary>
    public string? CleanUpFolder { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CleanUpVisibility))]
    public partial string CleanUpLabel { get; set; } = "";

    public Visibility CleanUpVisibility => CleanUpLabel.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

    void ShowCleanUp(InstalledRow? row)
    {
        List<InstalledExtension> leftovers = row?.Extension is { Leftover: ExtensionLeftover.HostMissing } selected
            ? extensions.Select(a => a.Extension).OfType<InstalledExtension>().Where(e => e.Leftover == ExtensionLeftover.HostMissing && e.Host == selected.Host).ToList()
            : [];
        CleanUpFolder = leftovers.Count > 1 ? InstalledDetails.LeftoverRoot(leftovers) : null;
        CleanUpLabel = CleanUpFolder is null ? "" : Text.Format("Installed_CleanUp", leftovers.Count, row!.Extension!.Host.Name);
    }

    /// <summary>The details panel as text for the clipboard, each value under the caption the panel shows.</summary>
    public string DetailsText()
    {
        if (Selected is not { } row)
            return "";
        return InstalledDetails.Copy(row.Name,
        [
            (Text.Get("Installed_ColVersion"), row.Version),
            (Text.Get("Installed_ColFor"), row.For),
            (Text.Get("Installed_ColSource"), row.Source),
            (Text.Get("Installed_ColInstalledOn"), row.InstalledOn),
            (Text.Get("Installed_ColUse"), row.Use),
            (Text.Get("Installed_ColReached"), row.Reached),
            (Text.Get("Installed_ColFolder"), row.Folder),
            (Text.Get("Installed_ColPublisher"), row.Publisher),
            (Text.Get("Installed_ColSigner"), Signer),
            (Text.Get("Installed_ColTrust"), Trust),
            (Text.Get("Installed_ColOnline"), Online),
            (Text.Get("Installed_ColOsv"), row.Osv?.AbsoluteUri ?? ""),
            (Text.Get("Installed_ColRemove"), row.Removal),
        ]);
    }

    /// <summary>When the global tools were listed; <c>null</c> until read.</summary>
    DateTimeOffset? toolsListed;

    public ObservableCollection<InstalledRow> Rows { get; } = [];

    [ObservableProperty]
    public partial InstalledView View { get; set; }

    [ObservableProperty]
    public partial string Search { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DetailsVisibility))]
    public partial InstalledRow? Selected { get; set; }

    public Visibility DetailsVisibility => Selected is null ? Visibility.Collapsed : Visibility.Visible;

    /// <summary>Who signed the selected program, checked offline: from the scan of the whole list once it has reached the file, else on its own.</summary>
    [ObservableProperty]
    public partial string Signer { get; set; } = "";

    /// <summary>
    /// Each program file's signature and whether it looks like the user's own build, filled by the
    /// scan after the list loads (off the UI thread) and by a selection it hasn't reached.
    /// </summary>
    readonly ConcurrentDictionary<string, (bool? Valid, string? Signer, Publisher? Publisher, bool BuiltByYou)> signatures = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Developer tools show, so an own build is marked as such (read with the list).</summary>
    bool developerTools;

    static (bool? Valid, string? Signer, Publisher? Publisher, bool BuiltByYou) Check(string file)
    {
        var (valid, signer, publisher) = MachineProbe.Signature(file);
        return (valid, signer, publisher, MachineProbe.BuiltByYou(file, valid, signer));
    }

    /// <summary>Non-zero while the scan of the list's signatures runs; each load bumps it, so an older scan's end doesn't count.</summary>
    int scanning;

    /// <summary>The selected program's checked publisher, which the trust line speaks of; <c>null</c> without a valid signature.</summary>
    Publisher? publisher;

    /// <summary>Whether the selected program's publisher is trusted, in words.</summary>
    [ObservableProperty]
    public partial string Trust { get; set; } = "";

    /// <summary>Trust or Stop trusting for the selected program's publisher; empty hides the button.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TrustButtonVisibility))]
    public partial string TrustButton { get; set; } = "";

    public Visibility TrustButtonVisibility => TrustButton.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

    void ShowTrust(Publisher? value)
    {
        publisher = value;
        var (key, argument, button) = InstalledDetails.Trust(value, DismissalStore.Load());
        Trust = argument is null ? Text.Get(key) : Text.Format(key, argument);
        TrustButton = button is null ? "" : Text.Format(button, value!.Name);
    }

    /// <summary>Trusts the selected program's publisher, or stops: Home re-sorts its findings when shown again.</summary>
    public void ToggleTrust()
    {
        if (publisher is not { } current)
            return;
        try
        {
            DismissalStore.Update(d => d.Trusts(current) ? d.Distrust(current.Key) : d.Trust(current, DateTimeOffset.Now));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            AppLog.Error(e, "saving a trusted publisher");
        }
        ShowTrust(current);
        // The Publisher column and picker follow.
        Apply();
    }

    /// <summary>The online lookups' saved answers, read with the list; <c>null</c> while they are off.</summary>
    TrustLookups? lookups;

    /// <summary>What the online lookups said about the selected global tool.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OnlineVisibility))]
    public partial string Online { get; set; } = "";

    public Visibility OnlineVisibility => Online.Length == 0 ? Visibility.Collapsed : Visibility.Visible;

    void ShowOnline(InstalledRow? row)
    {
        if (row?.Tool is not { } tool)
        {
            Online = "";
            return;
        }
        var (key, arguments) = InstalledDetails.Online(tool, lookups);
        Online = arguments.Length == 0 ? Text.Get(key) : Text.Format(key, arguments);
    }

    bool isOnline = AppSettings.Load().OnlineLookups;

    /// <summary>
    /// The Check online switch, saved as it changes. On asks at once; off forgets every answer, so no
    /// finding stands on one.
    /// </summary>
    public bool IsOnline
    {
        get => isOnline;
        set
        {
            if (isOnline == value)
                return;
            isOnline = value;
            (AppSettings.Load() with { OnlineLookups = value }).Save();
            OnPropertyChanged();
            _ = AskOnlineAsync();
        }
    }

    async Task AskOnlineAsync()
    {
        var on = isOnline;
        lookups = await Task.Run(async () =>
        {
            if (!on)
            {
                TrustLookupStore.Clear();
                return null;
            }
            return await TrustLookupStore.RefreshAsync(ToolInventory.Current().Tools, () => AppSettings.Load().OnlineLookups);
        });
        ShowOnline(Selected);
    }

    async partial void OnSelectedChanged(InstalledRow? value)
    {
        ShowOnline(value);
        ShowCleanUp(value);
        if (value?.ProgramFile is not { } file)
        {
            Signer = Text.Get("Installed_SignerUnknown");
            // An extension's marketplace publisher can be trusted as its findings' can.
            ShowTrust(value?.Verified);
            return;
        }
        if (!signatures.TryGetValue(file, out var signature))
        {
            Signer = Text.Get("Installed_SignerChecking");
            signature = signatures[file] = await Task.Run(() => Check(file));
        }
        var (key, argument) = InstalledDetails.Signer(signature.Valid, signature.Signer, ProgramMarks.Of(signature.Valid, signature.BuiltByYou, developerTools));
        if (Selected != value)
            return;
        Signer = argument is null ? Text.Get(key) : Text.Format(key, argument);
        ShowTrust(signature.Publisher);
    }

    ProgramMark Mark(string file) => signatures.TryGetValue(file, out var s) ? ProgramMarks.Of(s.Valid, s.BuiltByYou, developerTools) : ProgramMark.None;

    [ObservableProperty]
    public partial string Summary { get; set; } = Text.Get("Installed_Loading");

    [ObservableProperty]
    public partial bool IsEmpty { get; set; }

    public string EmptyText { get; } = Text.Get("Installed_Empty");

    partial void OnViewChanged(InstalledView value) => Apply();

    partial void OnSearchChanged(string value) => Apply();

    [RelayCommand]
    async Task LoadAsync()
    {
        (all, icons, developerTools, winget, managed) = await Task.Run(() =>
        {
            var probe = new MachineProbe();
            var entries = probe.UninstallEntries().ToArray();
            var runs = probe.ProgramRuns(Doctor.RunsAsked(probe.StartupEntries(), entries, []));
            var programs = Doctor.InstalledPrograms(entries, runs, probe.CredentialUses(), DateTimeOffset.UtcNow);
            Dictionary<string, ImageSource> read = new(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in programs.Select(p => p.Entry).Where(e => e.Icon is not null && e.IconLocation is not null))
                if (!read.ContainsKey(entry.Icon!) && Desktop.SmallIcon(entry.IconLocation!.Value.Path, entry.IconLocation.Value.Index) is { } image)
                    read[entry.Icon!] = image;
            return (programs, (IReadOnlyDictionary<string, ImageSource>)read, DeveloperSignals.View().Shown, probe.WingetPackages(), probe.Management.IsManaged);
        });
        signatures.Clear();
        var scan = ++generation;
        scanning = scan;
        Apply();
        var addOns = LoadAddOnsAsync();
        await ScanSignaturesAsync(scan);
        await addOns;
    }

    /// <summary>Extensions and the day's global tools listing, which takes seconds when a day has passed: read after the programs show.</summary>
    async Task LoadAddOnsAsync()
    {
        (extensions, tools, toolsListed, winget) = await Task.Run(() =>
        {
            var probe = new MachineProbe();
            var snapshot = ToolInventory.Current();
            return (InstalledAddOns.Extensions(probe.Extensions(), probe.CredentialUses(), DateTimeOffset.UtcNow), InstalledAddOns.Tools(snapshot), (DateTimeOffset?)snapshot.At,
                snapshot.WingetPackages);
        });
        lookups = isOnline ? await Task.Run(async () => await TrustLookupStore.RefreshAsync(ToolInventory.Current().Tools, () => AppSettings.Load().OnlineLookups)) : null;
        Apply();
    }

    int generation;

    /// <summary>
    /// Checks every program file's signature, a few at a time, so Unsigned can be marked and picked;
    /// an offline check takes a moment, so the list shows first and the marks follow.
    /// </summary>
    async Task ScanSignaturesAsync(int scan)
    {
        var files = all.Select(p => p.Entry.ProgramFile).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        await Task.Run(() => Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 4 },
            file => signatures.TryAdd(file, Check(file))));
        if (scan != generation)
            return;
        scanning = 0;
        Apply();
    }

    void Apply()
    {
        var selected = Selected?.Name;
        Rows.Clear();
        var dismissals = DismissalStore.Load();
        if (View is InstalledView.Extensions or InstalledView.Tools)
        {
            var list = View == InstalledView.Extensions ? extensions : tools;
            foreach (var row in InstalledAddOns.Filter(list, Search).Select(a => Row(a, dismissals)).Where(r => InstalledTrust.Keeps(PublisherView, r.Trust)))
                Rows.Add(row);
            Selected = Rows.FirstOrDefault(r => r.Name == selected);
            IsEmpty = Rows.Count == 0;
            Summary = View == InstalledView.Extensions
                ? Text.Format("Installed_SummaryExtensions", extensions.Count, extensions.Count(e => e.Reached.Count > 0))
                    + (extensions.Count(e => e.Extension?.Leftover is not (null or ExtensionLeftover.None)) is > 0 and var left
                        ? ", " + Text.Format("Installed_SummaryLeftovers", left) : "")
                : toolsListed is { } listed ? Text.Format("Installed_SummaryTools", tools.Count, listed.ToLocalTime().ToString("g", CultureInfo.CurrentCulture))
                : Text.Get("Installed_Loading");
            return;
        }
        var today = DateOnly.FromDateTime(DateTime.Today);
        foreach (var row in InstalledFilter.Apply(all, Search, View, today, Mark)
                     .Select(p => Row(p, p.Entry.Icon is { } icon ? icons.GetValueOrDefault(icon) : null, today, dismissals))
                     .Where(r => InstalledTrust.Keeps(PublisherView, r.Trust)))
            Rows.Add(row);
        Selected = Rows.FirstOrDefault(r => r.Name == selected);
        IsEmpty = Rows.Count == 0;
        Summary = Text.Format("Installed_Summary", all.Count, all.Count(p => p.Use == ProgramUse.Unused))
            + ", " + (scanning != 0 ? Text.Get("Installed_SummaryScanning") : Text.Format("Installed_SummaryUnsigned", all.Count(p => InstalledFilter.IsUnsigned(p.Entry, Mark))))
            + ", " + Text.Format("Installed_SummaryNew", all.Count(p => InstalledFilter.IsNew(p.Entry, today)), InstalledFilter.NewDays);
    }

    InstalledRow Row(InstalledProgram program, ImageSource? icon, DateOnly today, Dismissals dismissals)
    {
        var date = program.LastOpened?.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        var shortUse = program.Use switch
        {
            ProgramUse.Unused => Text.Format("Installed_ShortUnused", date!),
            ProgramUse.Background => Text.Get("Installed_ShortBackground"),
            ProgramUse.NotRecorded => Text.Get("Installed_ShortNotRecorded"),
            _ => date ?? Text.Get("Installed_ShortRecentNoRun"),
        };
        var (update, uninstall) = PackageActions.For(program.Entry, winget, managed);
        var verified = program.Entry.ProgramFile is { } file && signatures.TryGetValue(file, out var signature) && signature.Valid == true ? signature.Publisher : null;
        return new(program.Entry.Name, program.Entry.Version ?? "", Text.Get(program.Entry.Machine ? "Installed_ForEveryone" : "Installed_ForYou"),
            shortUse, UseText(program), program.Reached.Count > 0 ? string.Join(", ", program.Reached) : Text.Get("Installed_ReachedNone"),
            program.Entry.Folder ?? Text.Get("Installed_FolderUnknown"), icon, program.Entry.Publisher ?? Text.Get("Installed_PublisherUnknown"),
            program.Entry.ProgramFile,
            program.Entry.InstalledOn?.ToString("d", CultureInfo.CurrentCulture) ?? Text.Get("Installed_InstalledOnUnknown"),
            InstalledFilter.IsNew(program.Entry, today), InstalledFilter.Mark(program.Entry, Mark), Update: update, Uninstall: uninstall,
            Removal: Words(InstalledDetails.Removal(program.Entry, uninstall, managed)), Verified: verified, Trust: InstalledTrust.Of(verified, dismissals));
    }

    static string Words((string Key, string[] Arguments) text) => text.Arguments.Length == 0 ? Text.Get(text.Key) : Text.Format(text.Key, text.Arguments);

    /// <summary>An extension or tool: no file, signature, icon or install date of its own here; "For" names its host or manager.</summary>
    static InstalledRow Row(AddOn addOn, Dismissals dismissals)
    {
        var updated = addOn.Updated?.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        var (update, uninstall) = addOn.Tool is { } tool ? PackageActions.For(tool) : (null, null);
        var removal = addOn.Extension is { } extension ? InstalledDetails.Removal(extension)
            : addOn.Tool is { } listed ? InstalledDetails.Removal(listed, uninstall) : (Key: "Installed_RemoveSettings", Arguments: Array.Empty<string>());
        return new(addOn.Name, addOn.Version ?? "", addOn.In,
            updated is null ? Text.Get("Installed_ShortUpdatedUnknown") : Text.Format("Installed_ShortUpdated", updated),
            updated is null ? Text.Get("Installed_UseAddOnUnknown") : Text.Format("Installed_UseAddOn", updated),
            addOn.Reached.Count > 0 ? string.Join(", ", addOn.Reached) : Text.Get("Installed_ReachedNone"),
            addOn.Extension?.Folder ?? Text.Get("Installed_FolderUnknown"), null, addOn.Publisher ?? Text.Get("Installed_PublisherUnknown"), null,
            Text.Get("Installed_InstalledOnUnknown"), false, ProgramMark.None, addOn.Tool, update, uninstall,
            Words(removal), addOn.Verified, InstalledTrust.Of(addOn.Verified, dismissals), addOn.Extension);
    }

    static string UseText(InstalledProgram program)
    {
        var date = program.LastOpened?.ToLocalTime().ToString("d", CultureInfo.CurrentCulture);
        return program.Use switch
        {
            ProgramUse.Unused => Text.Format("Installed_UseUnused", date!),
            ProgramUse.Background => Text.Get("Installed_UseBackground"),
            ProgramUse.NotRecorded => Text.Get("Installed_UseNotRecorded"),
            _ => date ?? Text.Get("Installed_UseRecentNoRun"),
        };
    }
}
