using Tiresias.Agent;
using Velopack;

namespace Tiresias.App;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        // Handles Velopack's install, update and uninstall hooks (and exits for them) before any UI.
        VelopackApp.Build()
            .OnAfterInstallFastCallback(_ => StartWithWindows.Set(true))
            .OnBeforeUninstallFastCallback(_ =>
            {
                TirInstall.Remove();
                StartWithWindows.Set(false);
                RemoveAdminTier();
            })
            .Run();
        // Velopack starts the app in its version folder, and everything the app starts inherits the
        // working folder. A program still running there holds the folder, and the next update can't
        // move it (#149).
        Environment.CurrentDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var app = new App();
        app.InitializeComponent();
        app.Run();
        return 0;
    }

    /// <summary>Uninstalling the app takes the admin tier with it, behind its own UAC prompt; declined, it stays until removed by hand.</summary>
    static void RemoveAdminTier()
    {
        // Declined or failed, uninstalling goes on: the service runs from %ProgramFiles%, not from the app's folder.
        if (Task.Run(AdminClient.FactsAsync).GetAwaiter().GetResult().Installed)
            AdminTierElevation.Run("remove", TimeSpan.FromSeconds(20));
    }
}
