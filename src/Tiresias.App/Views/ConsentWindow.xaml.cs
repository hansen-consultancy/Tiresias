using System.Diagnostics;
using System.ComponentModel;
using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;

namespace Tiresias.App.Views;

/// <summary>What one consent screen shows.</summary>
/// <param name="Program">The executable asking, as the pipe or the connection identified it; <c>null</c> when it couldn't be.</param>
/// <param name="Items">User secrets: the keys (never values). A placeholder: the consent lines tir prints.</param>
/// <param name="AllowSession">Offer "Allow for this session": user secrets only, where the agent remembers the answer.</param>
/// <param name="Unlock">Tiresias is locked: the one way forward is "Unlock with Windows Hello" (or Deny), and there is no list.</param>
/// <param name="Command">The command line about to run, shown under the heading.</param>
public sealed record ConsentView(string Heading, string? Program, string ListLabel, IReadOnlyList<string> Items, string Note, bool AllowSession, bool Unlock = false, string? Command = null)
{
    public bool CanReportIncident { get; init; } = true;

    public static ConsentView ForEnvironment(string program, IReadOnlyList<string>? commandLine, IReadOnlyList<string> terms, string? caller, bool allowSession = false) =>
        new(Text.Format("Consent_Environment_Heading", program), caller, Text.Format("Consent_Environment_ListLabel", terms.Count),
            terms, Text.Get("Consent_Environment_Note"), AllowSession: allowSession,
            // Keep argument boundaries and control characters visible in the command field.
            Command: commandLine is { Count: > 0 } ? string.Join(' ', commandLine.Select(arg => JsonSerializer.Serialize(arg))) : null);
}

/// <summary>Both Deny and Dismissed refuse access. Only Deny is an explicit choice.</summary>
public enum ConsentChoice
{
    Deny,
    AllowOnce,
    AllowForSession,
    /// <summary>"This wasn't me": deny, lock, and block the program.</summary>
    NotMe,
    Dismissed,
}

/// <summary>
/// The consent dialog: topmost, names the program and lists what it gets, and answers Deny when it
/// is closed, times out, or the session locks (the caller cancels the token).
/// </summary>
public partial class ConsentWindow : Window
{
    readonly TaskCompletionSource<ConsentChoice> answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly DispatcherTimer tick = new() { Interval = TimeSpan.FromSeconds(1) };
    readonly DispatcherTimer settle = new() { Interval = TimeSpan.FromMilliseconds(500) };
    readonly DateTimeOffset deadline;
    readonly string? program;

    ConsentWindow(ConsentView view, TimeSpan timeout, int waiting)
    {
        InitializeComponent();
        deadline = DateTimeOffset.Now + timeout;
        Heading.Text = SanitizeDisplay(view.Heading);
        if (view.Command is { Length: > 0 } command)
        {
            Command.Text = SanitizeDisplay(command, 2048);
            CommandPanel.Visibility = Visibility.Visible;
        }
        ProgramLabel.Text = Text.Get("Consent_ProgramLabel");
        ProgramName.Text = view.Program is null ? Text.Get("Consent_ProgramUnknown") : SanitizeDisplay(Path.GetFileName(view.Program));
        ProgramFolder.Text = view.Program is null ? "" : SanitizeDisplay(Path.GetDirectoryName(view.Program) ?? "");
        ProgramFolder.Visibility = ProgramFolder.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        program = view.Program;
        OpenFolderLine.Visibility = File.Exists(view.Program) ? Visibility.Visible : Visibility.Collapsed;
        ListLabel.Text = SanitizeDisplay(view.ListLabel);
        Items.ItemsSource = view.Items.Count > 0 ? view.Items.Select(item => SanitizeDisplay(item)).ToArray() : [Text.Get("Consent_NoKeys")];
        Items.Visibility = view.Unlock ? Visibility.Collapsed : Visibility.Visible;
        if (view.Unlock)
        {
            AllowOnceLabel.Text = Text.Get("Consent_Unlock");
            AllowOnceSays.Text = Text.Get("Consent_Unlock_Says");
        }
        Note.Text = waiting > 0 ? $"{view.Note} {Text.Format("Consent_Waiting", waiting)}" : view.Note;
        AllowSession.Visibility = view.AllowSession ? Visibility.Visible : Visibility.Collapsed;
        ReportIncident.Visibility = view.CanReportIncident ? Visibility.Visible : Visibility.Collapsed;
        (view.AllowSession ? AllowSession : AllowOnce).Style = (Style)FindResource("LeadChoice");
        // Brief settling delay on Allow buttons so a queued or fast-replacing dialog cannot hijack a click.
        AllowOnce.IsEnabled = false;
        AllowSession.IsEnabled = false;
        settle.Tick += (_, _) =>
        {
            settle.Stop();
            AllowOnce.IsEnabled = true;
            AllowSession.IsEnabled = true;
        };
        settle.Start();
        tick.Tick += (_, _) => UpdateCountdown();
        UpdateCountdown();
        tick.Start();
    }

    /// <summary>Strips control characters and Unicode Bidi overrides/isolates from untrusted display text.</summary>
    internal static string SanitizeDisplay(string text, int maxLength = 512)
    {
        var sb = new System.Text.StringBuilder(Math.Min(text.Length, maxLength));
        foreach (var ch in text)
        {
            if (sb.Length >= maxLength)
                break;
            if (char.IsControl(ch) || IsBidiControl(ch))
            {
                if (ch is '\r' or '\n' or '\t')
                    sb.Append(' ');
                continue;
            }
            sb.Append(ch);
        }
        return sb.ToString();
    }

    static bool IsBidiControl(char ch) => ch is (>= '\u202A' and <= '\u202E') or (>= '\u2066' and <= '\u2069') or '\u200E' or '\u200F' or '\u061C';

    /// <summary>Shows the dialog and completes with the answer; Deny when <paramref name="ct"/> is cancelled first.</summary>
    public static Task<ConsentChoice> AskAsync(ConsentView view, TimeSpan timeout, int waiting, CancellationToken ct)
    {
        var window = new ConsentWindow(view, timeout, waiting);
        var registration = ct.Register(() => window.Dispatcher.BeginInvoke(() => window.Finish(ConsentChoice.Dismissed)));
        window.answer.Task.ContinueWith(_ => registration.Dispose(), TaskScheduler.Default);
        window.Show();
        window.Activate();
        // Asked by a program in the background, Activate alone may leave the dialog behind the window the user is in.
        Tiresias.Agent.Foreground.Bring(new WindowInteropHelper(window).Handle);
        window.DenyButton.Focus();
        return window.answer.Task;
    }

    /// <summary>Explorer on the program's folder with the file selected, to look at it before answering.</summary>
    void OnOpenFolder(object sender, RoutedEventArgs e)
    {
        if (program is not null)
            Desktop.Reveal(program);
    }

    void UpdateCountdown()
    {
        var left = deadline - DateTimeOffset.Now;
        if (left <= TimeSpan.Zero)
        {
            Finish(ConsentChoice.Dismissed);
            return;
        }
        Countdown.Text = Text.Format("Consent_Countdown", $"{(int)left.TotalMinutes}:{left.Seconds:00}");
    }

    void Finish(ConsentChoice result)
    {
        if (!answer.TrySetResult(result))
            return;
        settle.Stop();
        tick.Stop();
        Close();
    }

    void OnAllowOnce(object sender, RoutedEventArgs e) => Finish(ConsentChoice.AllowOnce);

    void OnAllowSession(object sender, RoutedEventArgs e) => Finish(ConsentChoice.AllowForSession);

    void OnDeny(object sender, RoutedEventArgs e) => Finish(ConsentChoice.Deny);

    void OnNotMe(object sender, RoutedEventArgs e) => Finish(ConsentChoice.NotMe);

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            Finish(ConsentChoice.Dismissed);
        }
        else
            base.OnPreviewKeyDown(e);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        answer.TrySetResult(ConsentChoice.Dismissed);
        settle.Stop();
        tick.Stop();
        base.OnClosing(e);
    }
}
