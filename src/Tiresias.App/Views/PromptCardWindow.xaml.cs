using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using Tiresias.Agent;
using Tiresias.App.Logic;

namespace Tiresias.App.Views;

/// <summary>
/// The card that says why a Windows Hello or UAC prompt is about to show (docs/app-design.md,
/// rule 13). Windows puts none of our words in those prompts, so this is where the reason goes. It
/// normally never takes focus or a click: the prompt that follows must get the keyboard, and a card
/// that could be answered would look like the prompt itself. The exception is a Hello prompt the app
/// can't bring to the front (<see cref="PromptGate"/>): that card asks for a click on Continue first.
/// </summary>
public partial class PromptCardWindow : Window
{
    /// <summary>For a card that takes the front: set to whether the prompt may go ahead; false when cancelled or closed.</summary>
    readonly TaskCompletionSource<bool>? answered;

    PromptCardWindow(PromptCardView view, TaskCompletionSource<bool>? answered = null)
    {
        this.answered = answered;
        InitializeComponent();
        Heading.Text = ConsentWindow.SanitizeDisplay(Text.Of(view.Heading));
        Reason.Text = ConsentWindow.SanitizeDisplay(Text.Of(view.Reason));
        SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            SetWindowLongPtrW(hwnd, GwlExStyle, GetWindowLongPtrW(hwnd, GwlExStyle) | (answered is null ? WsExNoActivate : 0) | WsExToolWindow);
            var round = DwmcpRound;
            _ = DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref round, sizeof(int));
        };
        // Above the middle of the screen, where Windows centres both prompts, so the card sits just over them.
        // On every size change: the card grows when it asks for Continue.
        SizeChanged += (_, _) =>
        {
            var area = SystemParameters.WorkArea;
            Left = area.Left + (area.Width - ActualWidth) / 2;
            Top = Math.Max(area.Top + 16, area.Top + area.Height / 2 - PromptHalfHeight - ActualHeight);
        };
        Closed += (_, _) => answered?.TrySetResult(false);
    }

    /// <summary>How long a card waits for Continue before the prompt counts as cancelled.</summary>
    static readonly TimeSpan ClickTimeout = TimeSpan.FromMinutes(5);

    /// <summary>Tries to take the foreground; when Windows refuses, shows Continue and waits for it.</summary>
    void TakeFront()
    {
        if (Agent.Foreground.Bring(new WindowInteropHelper(this).Handle))
        {
            answered!.TrySetResult(true);
            return;
        }
        ClickFirst.Visibility = Visibility.Visible;
        ContinueButton.Focus();
    }

    void OnContinue(object sender, RoutedEventArgs e)
    {
        // The click gave this process the foreground, so the prompt can now be brought in front of it.
        ClickFirst.Visibility = Visibility.Collapsed;
        answered!.TrySetResult(true);
    }

    void OnCancel(object sender, RoutedEventArgs e) => Close();

    /// <summary>Roughly half of the Hello prompt's height, which is what the card keeps clear of below it.</summary>
    const double PromptHalfHeight = 250;

    /// <summary>
    /// Shows the card for <paramref name="why"/> and returns once it is on screen, so it is there
    /// before the prompt; disposing the result closes it. Callable from any thread. Outside the app
    /// (no <see cref="Application"/>: uninstalling, <c>tir</c>) it shows nothing.
    /// </summary>
    /// <exception cref="HelloException">The card asked for Continue (<see cref="PromptGate"/>) and was
    /// cancelled, closed or left for <see cref="ClickTimeout"/>: <see cref="HelloProblem.Cancelled"/>.</exception>
    public static IDisposable Show(PromptReason why, PromptKind kind)
    {
        if (Application.Current?.Dispatcher is not { } dispatcher || dispatcher.HasShutdownStarted)
            return Nothing.Instance;
        var view = PromptWhy.Describe(why, kind);
        if (dispatcher.CheckAccess())
        {
            var here = new PromptCardWindow(view);
            here.Show();
            // The caller is about to block this thread on the prompt: draw the card first.
            dispatcher.Invoke(static () => { }, DispatcherPriority.ContextIdle);
            return new Closer(dispatcher) { Card = here };
        }
        // Posted, not invoked: a UI thread blocked on something else (a pipe call) must not hold the
        // prompt back. The wait for the first paint is the only wait, and it is capped; past it the
        // prompt goes ahead and the card shows a moment late, or not at all if the prompt is answered first.
        var front = PromptGate.TakesFront(kind, onUiThread: false, Agent.Foreground.IsOurs());
        var drawn = new TaskCompletionSource();
        var closer = new Closer(dispatcher);
        var answer = front ? new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) : null;
        dispatcher.BeginInvoke(() =>
        {
            if (closer.Closed)
                return;
            var opened = new PromptCardWindow(view, answer);
            opened.ContentRendered += (_, _) => drawn.TrySetResult();
            closer.Card = opened;
            opened.Show();
            if (answer is not null)
                opened.TakeFront();
        });
        drawn.Task.Wait(TimeSpan.FromSeconds(1));
        // The calling thread is the background request's, so blocking it here holds only that request.
        if (answer is not null && !(answer.Task.Wait(ClickTimeout) && answer.Task.Result))
        {
            closer.Dispose();
            throw new HelloException(HelloProblem.Cancelled, "The card before the Windows Hello prompt was not continued.");
        }
        return closer;
    }

    /// <summary>Closes the card; its fields are touched on the dispatcher's thread only, so an open still queued is skipped.</summary>
    sealed class Closer(Dispatcher dispatcher) : IDisposable
    {
        int disposed;

        public Window? Card { get; set; }

        public bool Closed { get; private set; }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) == 0)
                dispatcher.BeginInvoke(() =>
                {
                    Closed = true;
                    Card?.Close();
                });
        }
    }

    sealed class Nothing : IDisposable
    {
        public static readonly Nothing Instance = new();

        public void Dispose()
        {
        }
    }

    const int GwlExStyle = -20;
    const nint WsExNoActivate = 0x08000000;
    const nint WsExToolWindow = 0x00000080;
    const int DwmwaWindowCornerPreference = 33;
    const int DwmcpRound = 2;

    [LibraryImport("user32.dll")]
    private static partial nint GetWindowLongPtrW(nint hwnd, int index);

    [LibraryImport("user32.dll")]
    private static partial nint SetWindowLongPtrW(nint hwnd, int index, nint value);

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint hwnd, int attribute, ref int value, int size);
}
