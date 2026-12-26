using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Tiresias.Access;
using Tiresias.Protocol;

namespace Tiresias.Agent;

/// <summary>
/// One broker operation (<see cref="Approval.MintOp"/> or <see cref="Approval.TokenOp"/>) that <c>tir exec</c>
/// or <c>tir grant</c> asks the running unlocked app to approve and sign with its held Hello key,
/// avoiding a second Windows Hello prompt and working while the PC screen is locked.
/// </summary>
public sealed record ControlApprovalSpec(
    string Op,
    string Service,
    string Consumer,
    string Purpose,
    string? Ceiling = null,
    long DurationSeconds = 0);

/// <summary>
/// What <c>tir</c> asks the running tray app, over the agent's control pipe (same framing as
/// <see cref="AgentWire"/>, its own per-user pipe). Version 1.
/// </summary>
/// <param name="Lines">For <see cref="Consent"/>: the consent lines to show, as <c>tir</c> would print them. For <see cref="Environment"/>: the command line to run.</param>
/// <param name="Title">For <see cref="Consent"/>: what is being approved, e.g. <c>tir exec gh</c>. For <see cref="Environment"/>: the program that will run.</param>
/// <param name="Directory">For <see cref="Environment"/>, <see cref="ShellEnvironment"/> and <see cref="Consent"/>: the working directory.</param>
/// <param name="Shell">For <see cref="ShellEnvironment"/>: the terminal's shell process id. Believed only when it is an ancestor of the caller.</param>
/// <param name="AskAgain">For <see cref="ShellEnvironment"/>: ask even though the user said no in this terminal.</param>
/// <param name="Devcontainer">For <see cref="Environment"/>: the folder whose <c>devcontainer.json</c> asks for a ticket, which the app checks again. An older app ignores it and hands out no ticket.</param>
/// <param name="Approvals">For <see cref="Consent"/>: broker operations to sign when approved, with <paramref name="Command"/> naming any command <c>tir exec</c> will start.</param>
/// <param name="Command">For <see cref="Consent"/> from <c>tir exec</c>: the exact command argv about to run.</param>
/// <param name="Background">For <see cref="Unlock"/> or <see cref="AutoPause"/>: request a continuous background lease or pause state.</param>
public sealed record ControlRequest(string Op, IReadOnlyList<string>? Lines = null, string? Title = null, int V = ControlRequest.Version,
    string? Directory = null, int? Shell = null, bool AskAgain = false, IReadOnlyList<string>? Names = null, string? Devcontainer = null,
    IReadOnlyList<ControlApprovalSpec>? Approvals = null, IReadOnlyList<string>? Command = null, bool? Background = null)
{
    public const int Version = 1;
    public const string Ping = "ping";
    public const string Consent = "consent";
    public const string Unlock = "unlock";
    public const string Lock = "lock";
    /// <summary>Bring the app's window forward: a second start of the same copy sends this, then exits.</summary>
    public const string Show = "show";
    /// <summary>Quit so another copy (a development build, the installed app) can take over the session.</summary>
    public const string Quit = "quit";
    /// <summary><c>tir run</c>: the sealed environment variables for one process, after the user allows it.</summary>
    public const string Environment = "environment";
    /// <summary>The terminal hook: the sealed variables for a shell and its directory, asked once per shell session.</summary>
    public const string ShellEnvironment = "shell-environment";
    /// <summary>The NuGet credential plugin: <see cref="Title"/> is the source URI, <see cref="AskAgain"/> means the feed refused the last answer.</summary>
    public const string NuGetCredential = "nuget-credential";
    /// <summary><c>tir env get</c>: a placeholder for the one variable in <see cref="Names"/>, for the program that ran <c>tir</c>. Never a value.</summary>
    public const string Placeholder = "placeholder";
    /// <summary><c>tir auto status</c> / <c>reload</c>: inspect or reload the app's live auto-mode state.</summary>
    public const string AutoStatus = "auto-status";
    /// <summary><c>tir auto pause</c> / <c>resume</c>: pause or resume auto-mode in the running app.</summary>
    public const string AutoPause = "auto-pause";
}

/// <param name="Approved">For a consent: the user (or Guardian) allowed it.</param>
/// <param name="State">A one-line description of the agent's state, for <c>tir status</c>.</param>
/// <param name="Build">For a ping: the app's version, marked when it is a development build. Absent from apps before 0.1.0-preview.5.</param>
/// <param name="Folder">For a ping: where the running app's files are, which tells two copies apart.</param>
/// <param name="Variables">For an environment request the user allowed: the sealed variables, by name.</param>
/// <param name="Username">For a NuGet credential the user allowed: the user name the feed is given.</param>
/// <param name="Password">For a NuGet credential the user allowed: the sealed variable's value.</param>
/// <param name="ExpiresAt">For a placeholder the user allowed: when the broker lets it expire. Absent from older apps.</param>
/// <param name="SignedApprovals">For a consent with <see cref="ControlRequest.Approvals"/>: one signed broker approval per requested operation.</param>
public sealed record ControlReply(bool Ok, string? Message = null, bool Approved = false, string? State = null, string? Build = null, string? Folder = null,
    IReadOnlyDictionary<string, string>? Variables = null, string? Username = null, string? Password = null, DateTimeOffset? ExpiresAt = null,
    IReadOnlyList<SignedApproval>? SignedApprovals = null);

/// <summary><c>tir</c>'s side of the control pipe.</summary>
public static partial class ControlClient
{
    public static string PipeName => $"tiresias.agent.{System.Environment.UserName}";

    /// <summary>Short: an absent app is normal and must not slow the CLI down.</summary>
    static readonly TimeSpan ConnectTimeout = TimeSpan.FromMilliseconds(300);

    /// <returns>The app's reply, or <c>null</c> when the app isn't running or the server is untrusted.</returns>
    /// <param name="replyTimeout">How long to wait for the answer: long for a consent, which waits for the user.</param>
    public static async Task<ControlReply?> TryAsync(ControlRequest request, TimeSpan? replyTimeout = null)
    {
        await using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds);
        }
        catch (Exception e) when (e is TimeoutException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
        if (!IsTrustedServer(pipe))
            return null;
        // The app may answer with a consent dialog or a Hello prompt: let it come to the front.
        PipeForeground.AllowServer(pipe);
        using var cts = new CancellationTokenSource(replyTimeout ?? TimeSpan.FromSeconds(30));
        await AgentWire.WriteAsync(pipe, request, cts.Token);
        return await AgentWire.ReadAsync<ControlReply>(pipe, cts.Token);
    }

    static bool IsTrustedServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
            return false;
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid)
            return false;
        var buffer = new char[1024];
        var size = buffer.Length;
        if (!QueryFullProcessImageNameW(process, 0, buffer, ref size))
            return false;
        var image = new string(buffer, 0, size);
        return RecoveryHelperImage.IsTrustedOwnBinary(image);
    }

    const uint ProcessQueryLimitedInformation = 0x1000;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int size);
}
