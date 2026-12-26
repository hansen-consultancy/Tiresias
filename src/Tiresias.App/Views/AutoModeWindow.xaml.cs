using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using Tiresias.App.Logic;
using Tiresias.AutoMode;

namespace Tiresias.App.Views;

/// <summary>
/// Configures autonomous mode and opt-in OpenAI-compatible AI (<c>automode.json</c>, sealed with the
/// unlocked Windows Hello wrapper). Every AI capability is off by default and works with any
/// OpenAI-compatible <c>/v1/chat/completions</c> endpoint (cloud provider, self-hosted cluster, or
/// local server). Excluded from screen capture because endpoint URLs and API keys carry credentials.
/// </summary>
public partial class AutoModeWindow : Window
{
    readonly AutoModeConfig current;

    public AutoModeWindow()
    {
        InitializeComponent();
        Desktop.ExcludeFromCapture(this, evenInDemo: true);
        current = App.Current.AutoMode.Config ?? AutoModeConfig.Off;

        BackgroundBox.IsChecked = current.BackgroundOnLock;
        ModeBox.SelectedIndex = (int)current.Mode;
        RawValuesBox.IsChecked = current.AllowRawValues;
        SurfaceAiBox.IsChecked = current.AllowSurfaceAnalysis;
        AnomalyAiBox.IsChecked = current.AllowAnomalyAnalysis;
        RedactPathsBox.IsChecked = current.RedactUserPaths;
        RoutingBox.SelectedIndex = (int)current.Routing;

        if (current.Primary is { } primary)
        {
            PrimaryUrlBox.Text = primary.Url.OriginalString;
            PrimaryModelBox.Text = primary.Model;
            PrimaryTimeoutBox.Text = primary.TimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            PrimaryKeyHint.Visibility = ClearPrimaryKeyBox.Visibility = primary.ApiKey is not null ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            PrimaryTimeoutBox.Text = "20";
            PrimaryKeyHint.Visibility = ClearPrimaryKeyBox.Visibility = Visibility.Collapsed;
        }

        if (current.Fast is { } fast)
        {
            FastUrlBox.Text = fast.Url.OriginalString;
            FastModelBox.Text = fast.Model;
            FastTimeoutBox.Text = fast.TimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            FastKeyHint.Visibility = ClearFastKeyBox.Visibility = fast.ApiKey is not null ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            FastTimeoutBox.Text = "10";
            FastKeyHint.Visibility = ClearFastKeyBox.Visibility = Visibility.Collapsed;
        }

        UpdatePanelVisibility();
    }

    void OnAiSelectionChanged(object sender, SelectionChangedEventArgs e) => UpdatePanelVisibility();

    void OnAiToggleChanged(object sender, RoutedEventArgs e) => UpdatePanelVisibility();

    void UpdatePanelVisibility()
    {
        if (EndpointsPanel is null || RawValuesPanel is null)
            return;
        var isGuardian = ModeBox.SelectedIndex == (int)AutoModeLevel.Guardian;
        var anyAi = isGuardian || SurfaceAiBox.IsChecked == true || AnomalyAiBox.IsChecked == true;
        RawValuesPanel.Visibility = isGuardian ? Visibility.Visible : Visibility.Collapsed;
        EndpointsPanel.Visibility = anyAi || current.HasAnyEndpoint ? Visibility.Visible : Visibility.Collapsed;
    }

    async void OnSave(object sender, RoutedEventArgs e)
    {
        var mode = (AutoModeLevel)Math.Max(0, ModeBox.SelectedIndex);
        var routing = (AutoModeRouting)Math.Max(0, RoutingBox.SelectedIndex);
        var (config, problem) = AutoModeCard.Build(
            BackgroundBox.IsChecked == true,
            mode,
            RawValuesBox.IsChecked == true,
            SurfaceAiBox.IsChecked == true,
            AnomalyAiBox.IsChecked == true,
            RedactPathsBox.IsChecked == true,
            routing,
            PrimaryUrlBox.Text,
            PrimaryModelBox.Text,
            PrimaryKeyBox.Password,
            PrimaryTimeoutBox.Text,
            ClearPrimaryKeyBox.IsChecked == true,
            current.Primary,
            FastUrlBox.Text,
            FastModelBox.Text,
            FastKeyBox.Password,
            FastTimeoutBox.Text,
            ClearFastKeyBox.IsChecked == true,
            current.Fast);

        if (problem is not null)
        {
            Message.Text = Text.Of(problem);
            return;
        }
        if (App.Current.Host.Keys.Hello is not { } hello)
        {
            Message.Text = Text.Get("AutoMode_Locked");
            return;
        }

        SaveButton.IsEnabled = false;
        try
        {
            await Task.Run(() => App.Current.AutoMode.Save(config!, hello));
            if (config!.BackgroundOnLock)
                _ = App.Current.Host.EnsureContinuousLeaseAsync();
            DialogResult = true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or IOException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException)
        {
            AppLog.Error(ex, "automode: saving configuration");
            Message.Text = Text.Format("AutoMode_SaveFailed", ex.Message);
            SaveButton.IsEnabled = true;
        }
    }
}
