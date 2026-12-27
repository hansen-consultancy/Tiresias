using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using Tiresias.App.Logic;
using Tiresias.AutoMode;

namespace Tiresias.App.Views;

/// <summary>Which opt-in AI security review <see cref="AiAnalysisWindow"/> runs.</summary>
public enum AiAnalysisScope
{
    Surface,
    Anomalies,
}

/// <summary>
/// Runs and displays an opt-in AI security review (installed software &amp; extensions, or activity &amp;
/// findings anomaly detection). Sends nothing until the user has unlocked Tiresias and explicitly opted
/// in to that capability in <see cref="AutoModeWindow"/>.
/// </summary>
public partial class AiAnalysisWindow : Window
{
    public sealed record FindingRow(string Severity, string Category, string Subject, string Title, string Evidence, string Recommendation)
    {
        public IReadOnlyList<DetailField> Details =>
        [
            new(Text.Get("AiAnalysis_ColSeverity"), Severity),
            new(Text.Get("AiAnalysis_ColCategory"), Category),
            new(Text.Get("AiAnalysis_ColSubject"), Subject),
            new(Text.Get("AiAnalysis_ColTitle"), Title),
            new(Text.Get("AiAnalysis_ColEvidence"), Evidence),
            new(Text.Get("AiAnalysis_ColRecommendation"), Recommendation),
        ];
    }

    readonly AiAnalysisScope scope;
    volatile bool closed;
    AiAnalysisReport? latest;

    public AiAnalysisWindow(AiAnalysisScope scope)
    {
        InitializeComponent();
        Desktop.ExcludeFromCapture(this);
        this.scope = scope;
        Title = Heading.Text = Text.Get(scope == AiAnalysisScope.Surface ? "AiAnalysis_SurfaceTitle" : "AiAnalysis_AnomalyTitle");
        Closed += (_, _) => closed = true;
        Loaded += async (_, _) => await RunAsync();
    }

    public static async Task OpenAsync(Window? owner, AiAnalysisScope scope)
    {
        if (!App.Current.Host.Keys.IsUnlocked && !(await App.Current.UnlockAsync(PromptReason.AutoMode, interactive: true)).Ok)
            return;
        var window = new AiAnalysisWindow(scope) { Owner = owner };
        window.ShowDialog();
    }

    async Task RunAsync()
    {
        var config = App.Current.AutoMode.Config ?? AutoModeConfig.Off;
        var optedIn = scope == AiAnalysisScope.Surface ? config.AllowSurfaceAnalysis : config.AllowAnomalyAnalysis;
        if (!optedIn || !config.HasAnyEndpoint)
        {
            FindingsGrid.Visibility = Visibility.Collapsed;
            SignalsCard.Visibility = Visibility.Collapsed;
            EmptyText.Text = Text.Get(scope == AiAnalysisScope.Surface ? "AiAnalysis_OptInSurface" : "AiAnalysis_OptInAnomaly");
            EmptyText.Visibility = Visibility.Visible;
            StatusText.Text = Text.Get("AiAnalysis_OptInHeading");
            OptInButton.IsEnabled = true;
            RunButton.IsEnabled = false;
            CopyButton.IsEnabled = false;
            return;
        }

        OptInButton.IsEnabled = false;
        RunButton.IsEnabled = false;
        CopyButton.IsEnabled = false;
        FindingsGrid.ItemsSource = null;
        EmptyText.Visibility = Visibility.Collapsed;
        StatusText.Text = Text.Get("AiAnalysis_Running");

        using var cts = new CancellationTokenSource();
        EventHandler cancelOnClose = (_, _) => cts.Cancel();
        Closed += cancelOnClose;
        try
        {
            if (closed)
                return;
            var report = scope == AiAnalysisScope.Surface
                ? await App.Current.AutoMode.AnalyzeInstalledAsync(cts.Token)
                : await App.Current.AutoMode.AnalyzeAnomaliesAsync(cts.Token);
            latest = report;
            StatusText.Text = Text.Format("AiAnalysis_SummaryLine", report.ModelUsed, (int)report.Elapsed.TotalMilliseconds, report.Summary);
            if (report.DeterministicSignals.Count > 0)
            {
                SignalsText.Text = string.Join(Environment.NewLine, report.DeterministicSignals.Select(s => "• " + s));
                SignalsCard.Visibility = Visibility.Visible;
            }
            else
            {
                SignalsCard.Visibility = Visibility.Collapsed;
            }

            var rows = report.Findings.Select(f => new FindingRow(
                f.Severity.ToString(), f.Category.ToString(), f.Subject, f.Title, f.Evidence, f.Recommendation)).ToList();
            FindingsGrid.ItemsSource = rows;
            FindingsGrid.Visibility = rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (rows.Count == 0)
            {
                EmptyText.Text = Text.Get("AiAnalysis_Clean");
                EmptyText.Visibility = Visibility.Visible;
            }
            else
            {
                FindingsGrid.SelectedIndex = 0;
            }
            CopyButton.IsEnabled = true;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or System.Net.Http.HttpRequestException)
        {
            AppLog.Error(ex, "ai-analysis");
            StatusText.Text = Text.Format("AiAnalysis_Failed", ex.Message);
        }
        finally
        {
            Closed -= cancelOnClose;
            OptInButton.IsEnabled = true;
            RunButton.IsEnabled = true;
        }
    }

    async void OnConfigure(object sender, RoutedEventArgs e)
    {
        var dialog = new AutoModeWindow { Owner = this };
        if (dialog.ShowDialog() == true)
            await RunAsync();
    }

    async void OnRunAgain(object sender, RoutedEventArgs e) => await RunAsync();

    void OnCopy(object sender, RoutedEventArgs e)
    {
        if (latest is not { } report)
            return;
        var sb = new StringBuilder()
            .AppendLine(Heading.Text)
            .AppendLine(CultureInfo.CurrentCulture, $"{report.ModelUsed} ({(int)report.Elapsed.TotalMilliseconds} ms)")
            .AppendLine(report.Summary);
        if (report.DeterministicSignals.Count > 0)
        {
            sb.AppendLine();
            foreach (var signal in report.DeterministicSignals)
                sb.AppendLine(CultureInfo.CurrentCulture, $"- {signal}");
        }
        foreach (var f in report.Findings)
        {
            sb.AppendLine()
              .AppendLine(CultureInfo.CurrentCulture, $"[{f.Severity}] ({f.Category}) {f.Subject}: {f.Title}");
            if (f.Evidence.Length > 0)
                sb.AppendLine(CultureInfo.CurrentCulture, $"  Evidence: {f.Evidence}");
            if (f.Recommendation.Length > 0)
                sb.AppendLine(CultureInfo.CurrentCulture, $"  Action:   {f.Recommendation}");
        }
        try
        {
            Clipboard.SetText(sb.ToString());
        }
        catch (COMException)
        {
        }
    }
}
