using System.Runtime.InteropServices;
using Tiresias.Agent;
using Tiresias.Client;

namespace Tiresias.Keyring;

/// <summary>
/// <c>tir sql ssms</c>: SSMS signed in as the workday lease's temporary SQL login, the password on
/// the clipboard for a short hold. <see cref="Ssms"/> does the work; this asks for consent in the
/// app (or here), signs with a Hello prompt, and words the outcome.
/// </summary>
static class SsmsCommand
{
    public static async Task<int> RunAsync(CommandLine args)
    {
        var slug = args.Require(2, "service");
        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler clearNow = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += clearNow;
        // Closing the console window, logging off or shutting down ends tir before the hold runs out:
        // clear in the handler, which Windows waits for.
        using var onClose = PosixSignalRegistration.Create(PosixSignal.SIGHUP, _ => Ssms.ClearClipboardNow());
        using var onShutdown = PosixSignalRegistration.Create(PosixSignal.SIGTERM, _ => Ssms.ClearClipboardNow());
        try
        {
            var outcome = await Ssms.OpenAsync(slug, async (request, lines, ct) =>
            {
                foreach (var line in lines)
                    Console.WriteLine(line);
                // Ctrl+C is caught (so a later hold can clear the clipboard), so it must also end the
                // consent wait: AppLink takes no token. Ssms reads the cancel as not approved.
                if (!await AppLink.ApproveAsync($"tir sql ssms {slug}", lines).WaitAsync(ct))
                    return null;
                using var hello = HelloKeyWrapper.Open(create: false);
                return Approvals.Mint(hello, request);
            }, args.Option("--ceiling"), args.Option("--purpose"), cts.Token);
            Print(outcome);
            if (!outcome.Cleared.IsCompleted)
            {
                Console.WriteLine($"Clearing the clipboard in {SsmsPlan.ClipboardHold.TotalSeconds:0} s (Ctrl+C clears it now).");
                await outcome.Cleared;
                Console.WriteLine("Clipboard cleared.");
            }
            return outcome.Ok ? 0 : 1;
        }
        finally
        {
            Console.CancelKeyPress -= clearNow;
        }
    }

    static void Print(SsmsOutcome outcome)
    {
        var detail = outcome.Detail is { } d ? $" ({d})" : "";
        switch (outcome.Status)
        {
            case SsmsStatus.Opened or SsmsStatus.Demo:
                Console.WriteLine($"SSMS opened on {outcome.Server}{(outcome.Database is { } db ? $"/{db}" : "")} as {outcome.Login} ({outcome.Service}/{outcome.Grant}).");
                if (outcome.Detail is null)
                    Console.WriteLine("The password is on the clipboard: paste it into SSMS's connect dialog. Don't tick Remember password.");
                else
                    Console.Error.WriteLine(outcome.Detail);
                foreach (var note in outcome.Notes)
                    Console.WriteLine(Note(note));
                break;
            case SsmsStatus.NotApproved:
                Console.Error.WriteLine($"Not approved{detail}.");
                break;
            case SsmsStatus.NotInstalled:
                Console.Error.WriteLine("SQL Server Management Studio isn't installed. Get it from https://aka.ms/ssms.");
                break;
            case SsmsStatus.NotSql:
                Console.Error.WriteLine($"'{outcome.Service}' isn't a SQL Server service in the vault{detail}.");
                break;
            case SsmsStatus.NoLoginGrant:
                Console.Error.WriteLine($"'{outcome.Service}' has no grant that hands out a login without elevation.");
                break;
            case SsmsStatus.UnknownGrant:
                Console.Error.WriteLine($"'{outcome.Service}' has no grant '{outcome.Grant}'.");
                break;
            case SsmsStatus.Locked:
                Console.Error.WriteLine("Tiresias is locked. Run: tir unlock");
                break;
            case SsmsStatus.BrokerFailed:
                Console.Error.WriteLine($"No SQL login{detail}.");
                break;
            case SsmsStatus.LaunchFailed:
                Console.Error.WriteLine($"SSMS didn't start{detail}.");
                break;
        }
    }

    static string Note(SsmsNote note) => note switch
    {
        SsmsNote.GrantDowngraded => "  The grant asked for doesn't hand out a login without elevation, so this is the lesser one.",
        SsmsNote.TickTrustServerCertificate => "  Tick Trust server certificate in the connect dialog.",
        SsmsNote.TickEncrypt => "  Set Encryption to Mandatory in the connect dialog.",
        SsmsNote.TickEncryptStrict => "  Set Encryption to Strict in the connect dialog.",
        SsmsNote.NoDatabase => "  No database named: SSMS connects to the login's default.",
        SsmsNote.LoginSharedForWorkday => "  Apps using this grant share the login; locking Windows or Tiresias ends it and disconnects SSMS.",
        _ => "",
    };
}
