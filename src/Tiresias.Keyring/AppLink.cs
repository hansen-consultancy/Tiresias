using Tiresias.Access;
using Tiresias.Agent;

namespace Tiresias.Keyring;

/// <summary>Result of asking the running app to approve (and optionally sign) an operation.</summary>
sealed record AppConsentResult(bool HandledByApp, bool Approved, IReadOnlyList<SignedApproval>? SignedApprovals = null, string? Message = null);

/// <summary>
/// When the Tiresias app runs, it is the agent for this session: <c>tir</c> asks it for consent,
/// unlocks and locks through it, rather than opening a second Hello session and lease of its own.
/// Without the app, every call here reports that and the command carries on in the terminal.
/// </summary>
static class AppLink
{
    /// <summary>
    /// Long enough for the user to answer, plus requests queued ahead of this one; the app denies a
    /// dialog nobody answers well before this.
    /// </summary>
    static readonly TimeSpan ConsentWait = TimeSpan.FromMinutes(10);

    /// <returns>The app's state line, or <c>null</c> when it isn't running.</returns>
    public static async Task<string?> StateAsync() => (await PingAsync())?.State;

    /// <returns>The app's state and build, or <c>null</c> when it isn't running.</returns>
    public static Task<ControlReply?> PingAsync() => TryAsync(new(ControlRequest.Ping));

    /// <summary>Asks for approval of what <paramref name="lines"/> describe: in the app's dialog when it runs, otherwise here.</summary>
    /// <param name="lines">Already printed by the caller; the app shows them in its dialog.</param>
    public static async Task<bool> ApproveAsync(string title, IReadOnlyList<string> lines)
    {
        var result = await ApproveAndSignAsync(title, lines, approvals: null);
        return result.HandledByApp ? result.Approved : Terminal.Confirm("Approve?");
    }

    /// <summary>
    /// Asks the running app to approve (via session grant, Guardian, or consent dialog) and sign the
    /// requested broker operations with its held Hello key, avoiding an extra Windows Hello prompt and
    /// working while the workstation screen is locked.
    /// </summary>
    public static async Task<AppConsentResult> ApproveAndSignAsync(string title, IReadOnlyList<string> lines,
        IReadOnlyList<ControlApprovalSpec>? approvals, string? directory = null, IReadOnlyList<string>? command = null)
    {
        ControlReply? reply;
        try
        {
            if (await StateAsync() is null)
                return new(HandledByApp: false, Approved: false);
            Console.Error.WriteLine("Waiting for your answer in the Tiresias app...");
            reply = await TryAsync(new(ControlRequest.Consent, lines, title, Directory: directory, Approvals: approvals, Command: command), ConsentWait);
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("No answer came from the Tiresias app, so this was not approved.");
            return new(HandledByApp: true, Approved: false);
        }
        if (reply is { Ok: true })
        {
            var detail = string.IsNullOrWhiteSpace(reply.Message) ? "" : $" ({reply.Message})";
            Console.Error.WriteLine(reply.Approved ? $"Approved in the Tiresias app{detail}." : $"Denied in the Tiresias app{detail}.");
            return new(HandledByApp: true, reply.Approved, reply.SignedApprovals, reply.Message);
        }
        if (reply is not null)
        {
            // When the app explicitly refused (e.g. locked while user is away), fail fast instead of hanging on stdin.
            if (approvals is not null)
            {
                Console.Error.WriteLine(reply.Message ?? "The Tiresias app refused this request.");
                return new(HandledByApp: true, Approved: false, Message: reply.Message);
            }
            if (reply.Message is { } message)
                Console.Error.WriteLine($"The Tiresias app couldn't ask: {message} Asking here instead.");
        }
        return new(HandledByApp: false, Approved: false);
    }

    /// <returns>The app's reply to unlock or lock, or <c>null</c> when it isn't running.</returns>
    public static Task<ControlReply?> SendAsync(string op, bool? background = null) =>
        // An unlock may wait for the user at the Windows Hello prompt.
        TryAsync(new(op, Background: background), TimeSpan.FromMinutes(3));

    /// <summary>The app being absent, or going away mid-call, both read as "not running".</summary>
    public static async Task<ControlReply?> TryAsync(ControlRequest request, TimeSpan? wait = null)
    {
        try
        {
            return await ControlClient.TryAsync(request, wait);
        }
        catch (IOException)
        {
            return null;
        }
    }
}
