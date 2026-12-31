using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using Tiresias.Agent;
using Tiresias.App.Logic;

namespace Tiresias.App.Views;

/// <summary>
/// Which Tiresias this is: version, where it runs from, since when, and this version's release
/// notes. A development build adds what a tester needs: the commit, build time and configuration.
/// </summary>
public partial class AboutPage : UserControl
{
    public sealed record Fact(string Name, string Value);

    readonly List<Fact> facts = [];

    public AboutPage()
    {
        InitializeComponent();
        var build = AppBuild.Current;
        Heading.Text = Text.Format("About_Heading", Text.Of(build.Label));
        Summary.Text = Text.Get(build.Installed ? "About_Installed" : "About_Development");
#if DEBUG
        if (DemoMode.On)
        {
            Summary.Text += Environment.NewLine + Environment.NewLine + Text.Get("About_Demo");
            Add("About_DemoScenario", $"{Demo.Scenario}: {Demo.Description}");
            Add("About_DemoMachine", DemoMode.Profile!);
        }
#endif

        Add("About_Version", build.Version);
        if (build.Development)
        {
            Add("About_Commit", build.Commit ?? Text.Get("About_Unknown"));
            Add("About_Built", $"{AppBuild.BuiltAt:g} ({AppBuild.Configuration})");
        }
        else
            Add("About_Since", AppBuild.Since.ToString("g", CultureInfo.CurrentCulture));
        Add("About_Mode", Text.Get(TrayStatus.Describe(App.Current.Snapshot()).Mode is null ? "Status_ModeNone" : "Status_ModeSolo"));
        Add("About_Folder", build.Folder);
        Add("About_Data", KeyringStore.Directory);
        Add("About_Runtime", $"{RuntimeInformation.FrameworkDescription}, {RuntimeInformation.ProcessArchitecture}");
        Add("About_Windows", Environment.OSVersion.VersionString);
        Facts.ItemsSource = facts;

        NotesHeading.Text = build.Installed ? Text.Format("About_NotesHeading", build.Version) : Text.Get("About_NotesUnreleased");
        Notes.Text = AppBuild.Notes() ?? Text.Get("About_NoNotes");

        // A development build never registers itself: its folder goes stale with the next build.
        DeveloperToolsBox.SelectedIndex = (int)AppSettings.Load().DeveloperTools;
        ShowDeveloperTools();
        var settings = AppSettings.Load();
        AzSignOutIdleBox.ItemsSource = AzSignOutPlan.IdleChoices.Select(m => Text.Format("AzSignOut_Minutes", m)).ToList();
        AzSignOutIdleBox.SelectedIndex = AzSignOutPlan.IdleChoices.IndexOf(AzSignOutPlan.IdleMinutes(settings.AzSignOutIdleMinutes));
        AzSignOutBox.SelectedIndex = (int)settings.AzSignOut;
        ShowAzSignOut(settings.AzSignOut);
        // Without the Azure CLI there is nothing to offer; a setting left on still shows, saying so.
        AzSignOutCard.Visibility = !DemoMode.On && settings.AzSignOut == AzSignOut.Off && AzureCliSignOut.Program is null ? Visibility.Collapsed : Visibility.Visible;
        StartWithWindowsBox.IsChecked = StartWithWindows.IsOn;
        StartWithWindowsBox.IsEnabled = build.Installed;
        StartWithWindowsNote.Text = Text.Get(build.Installed ? "Status_StartWithWindowsNote" : "Status_StartWithWindowsDev");

        PageButton.Content = Text.Get(build.Installed ? "About_ReleasePage" : "About_CommitPage");
        PageButton.Visibility = build.Installed || AppBuild.CommitPage is not null ? Visibility.Visible : Visibility.Collapsed;

        Loaded += async (_, _) => await ShowAdminTierAsync();
        Loaded += (_, _) =>
        {
            App.Current.Alerts.Changed += OnAlertsChanged;
            App.Current.AutoMode.Changed += OnAutoModeChanged;
            ShowAlerts();
            ShowAutoMode();
        };
        Unloaded += (_, _) =>
        {
            App.Current.Alerts.Changed -= OnAlertsChanged;
            App.Current.AutoMode.Changed -= OnAutoModeChanged;
        };
    }

    void OnAutoModeChanged() => Dispatcher.BeginInvoke(ShowAutoMode);

    void ShowAutoMode()
    {
        var auto = App.Current.AutoMode;
        AutoModeText.Text = Text.Of(AutoModeCard.Describe(auto.Opened, auto.Config, AppAutoMode.Narrowing, auto.KeepOnSessionLock));
        AutoModeTest.Visibility = auto.Config?.HasAnyEndpoint == true ? Visibility.Visible : Visibility.Collapsed;
        var canPause = auto.Opened && auto.Config is { } cfg && (cfg.Mode != Tiresias.AutoMode.AutoModeLevel.Off || cfg.BackgroundOnLock);
        AutoModePause.Visibility = canPause ? Visibility.Visible : Visibility.Collapsed;
        AutoModePause.Content = Text.Get(auto.Paused ? "AutoMode_Resume" : "AutoMode_Pause");
    }

    async void OnAutoModeConfigure(object sender, RoutedEventArgs e)
    {
        if (!App.Current.Host.Keys.IsUnlocked && !(await App.Current.UnlockAsync(PromptReason.AutoMode, interactive: true)).Ok)
            return;
        var window = new AutoModeWindow { Owner = Window.GetWindow(this) };
        if (window.ShowDialog() == true)
        {
            AutoModeOutcome.Text = Text.Get("AutoMode_Saved");
            ShowAutoMode();
        }
    }

    async void OnAutoModeTest(object sender, RoutedEventArgs e)
    {
        var config = App.Current.AutoMode.Config;
        if (config is null || !config.HasAnyEndpoint)
        {
            AutoModeOutcome.Text = Text.Get("AutoMode_TestNone");
            return;
        }
        AutoModeTest.IsEnabled = false;
        AutoModeOutcome.Text = Text.Get("AutoMode_Testing");
        try
        {
            var results = new List<string>();
            foreach (var endpoint in new[] { config.Primary, config.Fast }.OfType<Tiresias.AutoMode.AutoModeEndpoint>())
            {
                var check = await App.Current.AutoMode.Judge.TestEndpointAsync(endpoint, CancellationToken.None);
                results.Add(Text.Of(AutoModeCard.TestOutcome(check)));
            }
            AutoModeOutcome.Text = string.Join(Environment.NewLine, results);
        }
        finally
        {
            AutoModeTest.IsEnabled = true;
        }
    }

    void OnAutoModePause(object sender, RoutedEventArgs e)
    {
        var auto = App.Current.AutoMode;
        auto.SetPaused(!auto.Paused);
        ShowAutoMode();
    }

    /// <summary>A sink as the card's row binds it.</summary>
    public sealed record AlertRow(string Id, string Detail, string MuteLabel)
    {
        public IReadOnlyList<DetailField> Details => [new(Text.Get("Alerts_ColName"), Id), new(Text.Get("Alerts_ColDetail"), Detail)];
    }

    void OnAlertsChanged() => Dispatcher.BeginInvoke(ShowAlerts);

    void ShowAlerts()
    {
        LocalRefusals.IsChecked = App.Refusals.Enabled;
        LocalRefusals.IsEnabled = !DemoMode.On;
        var alerts = App.Current.Alerts;
        var config = alerts.Center.Config;
        AlertsText.Text = Text.Of(AlertsCard.Describe(alerts.Opened, config));
        AlertSinks.ItemsSource = AlertsCard.Rows(config, AppAlerts.Narrowing, alerts.Center.Sender.IsStopped)
            .Select(r => new AlertRow(r.Id, Text.Of(r.Detail), Text.Get(r.Muted ? "Alerts_Unmute" : "Alerts_Mute"))).ToList();
        AlertsAddLcdHub.Visibility = AlertsCard.HasLcdHub(config?.Live(AppAlerts.Narrowing)) ? Visibility.Collapsed : Visibility.Visible;
    }

    async void OnLocalRefusals(object sender, RoutedEventArgs e)
    {
        var enable = LocalRefusals.IsChecked == true;
        LocalRefusals.IsEnabled = false;
        App.Refusals.Enabled = enable && !DemoMode.On && (App.Current.Host.Keys.IsUnlocked ||
            (await App.Current.UnlockAsync(PromptReason.Alerts, interactive: true)).Ok);
        ShowAlerts();
    }

    async void OnAlertAdd(object sender, RoutedEventArgs e)
    {
        // Adding widens what leaves the machine: it is a sealed save, so it needs Windows Hello.
        if (!App.Current.Host.Keys.IsUnlocked && !(await App.Current.UnlockAsync(PromptReason.Alerts, interactive: true)).Ok)
            return;
        var form = sender == AlertsAddNtfy ? SinkForm.Ntfy : sender == AlertsAddLcdHub ? SinkForm.LcdHub : SinkForm.Webhook;
        var window = new AlertSinkWindow(form) { Owner = Window.GetWindow(this) };
        if (window.ShowDialog() == true)
            AlertsOutcome.Text = Text.Format("Alerts_Added", window.AddedId);
    }

    async void OnAlertTest(object sender, RoutedEventArgs e)
    {
        var button = (Button)sender;
        var id = (string)button.Tag;
        button.IsEnabled = false;
        AlertsOutcome.Text = Text.Format("Alerts_Testing", id);
        try
        {
            var result = await App.Current.Alerts.Center.SendTestAsync(id, CancellationToken.None);
            AlertsOutcome.Text = Text.Of(AlertsCard.Outcome(id, result));
            ShowAlerts();
        }
        finally
        {
            button.IsEnabled = true;
        }
    }

    void OnAlertMute(object sender, RoutedEventArgs e)
    {
        var id = (string)((Button)sender).Tag;
        var muted = AlertsCard.Rows(App.Current.Alerts.Center.Config, AppAlerts.Narrowing, _ => false).FirstOrDefault(r => r.Id == id)?.Muted == true;
        App.Current.Alerts.Mute(id, !muted);
    }

    void OnAlertRemove(object sender, RoutedEventArgs e)
    {
        var id = (string)((Button)sender).Tag;
        if (!AskWindow.Confirm(Window.GetWindow(this), Text.Get("Alerts_RemoveHeading"), Text.Format("Alerts_RemoveBody", id), Text.Get("Alerts_Remove")))
            return;
        try
        {
            App.Current.Alerts.Remove(id, App.Current.Host.Keys.Hello);
            AlertsOutcome.Text = Text.Format("Alerts_Removed", id);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Error(ex, "alerts: removing a sink");
            AlertsOutcome.Text = Text.Get("Alerts_RemoveFailed");
        }
    }

    async Task ShowAdminTierAsync()
    {
        var tier = await Task.Run(AdminClient.FactsAsync);
        AdminTierText.Text = Text.Of(AdminTierCard.Describe(tier));
        var actions = AdminTierCard.Actions(tier.State);
        AdminTierSetUp.Visibility = actions.Contains(AdminTierAction.SetUp) ? Visibility.Visible : Visibility.Collapsed;
        AdminTierUpdate.Visibility = actions.Contains(AdminTierAction.Update) ? Visibility.Visible : Visibility.Collapsed;
        AdminTierRemove.Visibility = actions.Contains(AdminTierAction.Remove) ? Visibility.Visible : Visibility.Collapsed;
    }

    async void OnAdminTierInstall(object sender, RoutedEventArgs e) => await RunAdminTierAsync("install");

    async void OnAdminTierRemove(object sender, RoutedEventArgs e) => await RunAdminTierAsync("remove");

    async Task RunAdminTierAsync(string verb)
    {
        AdminTierSetUp.IsEnabled = AdminTierUpdate.IsEnabled = AdminTierRemove.IsEnabled = false;
        try
        {
            var result = await AdminTierElevation.RunAsync(verb);
            AdminTierOutcome.Text = Text.Of(AdminTierCard.Outcome(result, removing: verb == "remove"));
            await ShowAdminTierAsync();
        }
        finally
        {
            AdminTierSetUp.IsEnabled = AdminTierUpdate.IsEnabled = AdminTierRemove.IsEnabled = true;
        }
    }

    void OnDeveloperTools(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || DeveloperToolsBox.SelectedIndex < 0)
            return;
        (AppSettings.Load() with { DeveloperTools = (DeveloperToolsSetting)DeveloperToolsBox.SelectedIndex }).Save();
        ShowDeveloperTools();
        (Window.GetWindow(this) as StatusWindow)?.DeveloperToolsChanged();
    }

    void ShowDeveloperTools()
    {
        var view = DeveloperSignals.View();
        DeveloperToolsReason.Text = view.Because.Count > 0 ? Text.Format("DevTools_Because", DeveloperSignals.Reasons(view))
            : view.Shown ? "" : AppSettings.Load().DeveloperTools == DeveloperToolsSetting.Auto ? Text.Get("DevTools_NotFound") : "";
    }

    void OnAzSignOut(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || AzSignOutBox.SelectedIndex < 0 || AzSignOutIdleBox.SelectedIndex < 0)
            return;
        var setting = (AzSignOut)AzSignOutBox.SelectedIndex;
        (AppSettings.Load() with { AzSignOut = setting, AzSignOutIdleMinutes = AzSignOutPlan.IdleChoices[AzSignOutIdleBox.SelectedIndex] }).Save();
        App.Current.AzureCli.Reload();
        ShowAzSignOut(setting);
    }

    /// <summary>The idle time only beside the idle choice; the note says what the choice does, or that there is no az to run.</summary>
    void ShowAzSignOut(AzSignOut setting)
    {
        AzSignOutIdleBox.Visibility = setting == AzSignOut.Idle ? Visibility.Visible : Visibility.Collapsed;
        // A demo has no programs of its own, and never runs the real one.
        AzSignOutNote.Text = !DemoMode.On && AzureCliSignOut.Program is null ? Text.Get("AzSignOut_NotFound") : Text.Get(setting switch
        {
            AzSignOut.OnLock => "AzSignOut_OnLockNote",
            AzSignOut.Idle => "AzSignOut_IdleNote",
            _ => "AzSignOut_OffNote",
        });
    }

    void OnStartWithWindows(object sender, RoutedEventArgs e)
    {
        if (IsLoaded && !StartWithWindows.Set(StartWithWindowsBox.IsChecked == true))
            StartWithWindowsNote.Text = Text.Get("Status_StartWithWindowsFailed");
    }

    void Add(string key, string value) => facts.Add(new(Text.Get(key), value));

    void OnDataFolder(object sender, RoutedEventArgs e) => Desktop.OpenDataFolder();

    void OnGitHub(object sender, RoutedEventArgs e) => Desktop.Open(AppBuild.Repository);

    async void OnCheckUpdates(object sender, RoutedEventArgs e)
    {
        if (App.Current.Updates is { } updates)
            await updates.CheckNowAsync();
    }

    void OnPage(object sender, RoutedEventArgs e) => Desktop.Open(AppBuild.Current.Installed ? AppBuild.ReleasePage : AppBuild.CommitPage!);

    void OnCopy(object sender, RoutedEventArgs e)
    {
        var text = new StringBuilder().AppendLine(Heading.Text);
        foreach (var fact in facts)
            text.AppendLine(CultureInfo.CurrentCulture, $"{fact.Name}: {fact.Value}");
        if (Window.GetWindow(this) is StatusWindow status)
            text.AppendLine().Append(status.Details());
        try
        {
            Clipboard.SetText(text.ToString());
        }
        catch (COMException)
        {
            // The clipboard is busy; pressing again works.
        }
    }

}
