using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Tiresias.AdminTier;
using Tiresias.Agent;
using Tiresias.Protocol;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

internal static partial class Program
{
    static int Main(string[] args)
    {
        if (!SetDefaultDllDirectories((uint)DllImportSearchPath.System32))
            return (int)AdminSetupResult.Failed;

        try
        {
            switch (args)
            {
                case ["--admin-tier", var verb] when verb is "install" or "remove" or "adopt-decoys" or "release-decoys":
                    return (int)AdminTierSetup.Run(verb, AppContext.BaseDirectory);
                case ["--admin-tier", "review-incidents", var id]
                    when long.TryParse(id, NumberStyles.None, CultureInfo.InvariantCulture, out var through) && through > 0:
                    return (int)ReviewIncidents(through);
                case ["--admin-tier", "unblock-program", var program]:
                    return (int)UnblockProgram(program);
                // Needs no elevation and changes nothing: the release pipeline checks that a signed helper
                // verifies its own signature, as install does before copying anything.
                case ["--admin-tier", "verify-self"]:
                    return (int)(RecoveryHelperImage.CurrentProcessSigner is null ? AdminSetupResult.Failed : AdminSetupResult.Done);
                default:
                    return (int)AdminSetupResult.Usage;
            }
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException
            or System.Security.SecurityException or System.ComponentModel.Win32Exception or ArgumentException
            or TimeoutException or OperationCanceledException)
        {
            return (int)AdminSetupResult.Failed;
        }
    }

    static AdminSetupResult ReviewIncidents(long through)
    {
        var history = ReadHistory();
        if (history?.Events.FirstOrDefault(e => e.Id == through) is not { } last)
            return AdminSetupResult.Failed;
        if (history.ReviewedThrough >= through)
            return AdminSetupResult.Done;
        var count = history.Events.Count(e => e.Id > history.ReviewedThrough && e.Id <= through);
        var when = last.Hit.At.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        if (!Confirm($"Mark {count} service incidents through {when} reviewed for the signed-in user? Their history will remain available in Activity."))
            return AdminSetupResult.Failed;
        var reply = Task.Run(() => AdminClient.SendAsync(AdminOps.EventsReview, new JsonObject { ["through"] = through })).GetAwaiter().GetResult();
        return AdminIncidentHistory.Page(reply) is { } result && result.ReviewedThrough >= through
            ? AdminSetupResult.Done : AdminSetupResult.Failed;
    }

    static AdminEvents? ReadHistory()
    {
        var installed = AdminClient.ServiceInstalled();
        if (installed != true)
            return installed == false ? new([], 0, 0) : null;
        return Task.Run(() => AdminIncidentHistory.ReadAsync(async after =>
        {
            var reply = await AdminClient.SendAsync(AdminOps.EventsHistory, new JsonObject { ["after"] = after });
            return AdminIncidentHistory.Page(reply);
        })).GetAwaiter().GetResult();
    }

    static AdminSetupResult UnblockProgram(string program)
    {
        if (!AdminArgs.ImagePath(program))
            return AdminSetupResult.Failed;
        var text = "Unblock this program for the signed-in user and allow it to request credentials again? "
            + "If the admin tier froze it, it is thawed and its network unblocked too.\n\n" + program;
        if (!Confirm(text))
            return AdminSetupResult.Failed;
        if (AdminDecoys.Thaw(program) != AdminSetupResult.Done)
            return AdminSetupResult.Failed;
        var reply = Task.Run(() => AdminClient.SendAsync(AdminOps.BlocksUnblock, new JsonObject { ["program"] = program })).GetAwaiter().GetResult();
        return reply?.Status == AdminStatus.Ok ? AdminSetupResult.Done : AdminSetupResult.Failed;
    }

    static bool Confirm(string action)
    {
        const uint yesNoDefaultNo = 0x0004 | 0x0020 | 0x0100 | 0x2000; // MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TASKMODAL
        return MessageBoxW(0, action, "Tiresias", yesNoDefaultNo) == 6; // IDYES
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint flags);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int MessageBoxW(nint owner, string text, string caption, uint options);
}
