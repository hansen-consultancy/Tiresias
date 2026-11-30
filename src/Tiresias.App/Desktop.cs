using System.Diagnostics;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;
using Tiresias.Agent;
using Tiresias.App.Logic;

namespace Tiresias.App;

/// <summary>The bits of Windows the app touches directly: capture exclusion, the taskbar theme, shell links, the Recycle Bin.</summary>
static partial class Desktop
{
    const uint WdaExcludeFromCapture = 0x11;

    /// <summary>
    /// Keeps a window out of screenshots, screen recordings and screen sharing (it shows as black),
    /// for windows that can show a secret value or the recovery key. Not in demo mode, whose values are
    /// made up, unless the window takes real input there too (a recovery key, a server's real login).
    /// </summary>
    public static void ExcludeFromCapture(Window window, bool evenInDemo = false)
    {
        if (!DemoMode.On || evenInDemo)
            window.SourceInitialized += (_, _) => SetWindowDisplayAffinity(new WindowInteropHelper(window).Handle, WdaExcludeFromCapture);
    }

    /// <summary>Whether the taskbar is light, which picks the tray icon that stays visible on it.</summary>
    public static bool TaskbarIsLight()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        return key?.GetValue("SystemUsesLightTheme") is int value && value != 0;
    }

    public static void Open(string target)
    {
        try
        {
            Process.Start(new ProcessStartInfo(target) { UseShellExecute = true })?.Dispose();
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            AppLog.Error(e, $"could not open {target}");
        }
    }

    /// <summary>Opens Explorer with the file selected. Rejects quotes, control characters, UNC paths and missing paths.</summary>
    public static void Reveal(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('"', StringComparison.Ordinal) || path.Any(char.IsControl)
            || path.StartsWith(@"\\", StringComparison.Ordinal) || (!File.Exists(path) && !Directory.Exists(path)))
            return;
        try
        {
            var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            var start = new ProcessStartInfo(explorer) { UseShellExecute = false };
            start.ArgumentList.Add($"/select,{path}");
            Process.Start(start)?.Dispose();
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            AppLog.Error(e, $"could not show {path}");
        }
    }

    /// <summary>
    /// Runs the host's own <c>--uninstall-extension</c>. Its command is a batch file on <c>PATH</c>, so it
    /// goes through <c>cmd</c>; the id is checked to be a plain <c>publisher.name</c> first, because it
    /// comes from a file any program can write and <c>cmd</c> would act on metacharacters in it.
    /// </summary>
    /// <returns>Whether the command ran and reported success within a minute.</returns>
    public static async Task<bool> RemoveExtensionAsync(Tiresias.Client.RemoveExtension remove)
    {
        if (remove.Host.Cli is not { } cli || !Tiresias.Client.RemoveExtension.IsSafeId(remove.Id))
            return false;
        // The host's CLI would remove it from the real machine.
        if (DemoMode.On)
            return true;
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe")) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in new[] { "/d", "/c", cli, "--uninstall-extension", remove.Id })
            start.ArgumentList.Add(argument);
        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return false;
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
            await process.WaitForExitAsync(timeout.Token);
            return process.ExitCode == 0;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException)
        {
            AppLog.Error(e, $"could not run {remove.Instruction}");
            return false;
        }
    }

    /// <summary>
    /// Runs a package manager's command (<see cref="Tiresias.Client.PackageCommand"/>) in a console the
    /// user can watch and answer, elevated when it changes software installed for everyone, and
    /// returns its exit code; <c>null</c> when it didn't start or the administrator prompt was
    /// declined. Never in a demo: the manager would change the real machine.
    /// </summary>
    public static async Task<int?> RunPackageAsync(Tiresias.Client.PackageCommand command)
    {
        if (DemoMode.On)
            return 0;
        var (program, arguments) = command.Start;
        var resolved = ResolvePackageProgram(program);
        if (resolved is null)
            return null;
        var start = new ProcessStartInfo(resolved) { UseShellExecute = true, Verb = command.Administrator ? "runas" : "" };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);
        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return null;
            await process.WaitForExitAsync();
            return process.ExitCode;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            AppLog.Error(e, $"could not run {command.Text}");
            return null;
        }
    }

    /// <summary>Resolves known package managers to fixed system locations so CWD or user PATH cannot hijack elevation.</summary>
    static string? ResolvePackageProgram(string program)
    {
        if (program.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(Environment.SystemDirectory, "cmd.exe");
        if (program.Equals("winget", StringComparison.OrdinalIgnoreCase))
        {
            var local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "winget.exe");
            return File.Exists(local) ? local : null;
        }
        if (program.Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var host = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
            return File.Exists(host) ? host : program;
        }
        return program;
    }

    /// <summary>
    /// Turns one of the user's own log-on entries off the way Task Manager and Settings do, in
    /// <c>StartupApproved</c>, so Settings, Apps, Startup turns it back on. The entry itself stays.
    /// </summary>
    public static bool DisableStartup(Tiresias.Client.DisableStartup startup)
    {
        if (startup.Machine || !Tiresias.Client.DisableStartup.IsSafeItem(startup.Item))
            return false;
        var kind = startup.Where == Tiresias.Client.StartupEntry.StartupFolder ? "StartupFolder" : "Run";
        // 03 = turned off by the user, then the FILETIME it happened, as Task Manager writes it.
        byte[] value = [3, 0, 0, 0, .. BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc())];
        try
        {
            using var key = UserMachine.CurrentUser.CreateSubKey(Tiresias.Client.DisableStartup.ApprovedKey + kind);
            key.SetValue(startup.Item, value, RegistryValueKind.Binary);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            AppLog.Error(e, $"could not turn off {startup.Name} at log-on");
            return false;
        }
    }

    /// <summary>
    /// Saves one of the user's own uninstall entries to a <c>.reg</c> file beside the keyring, then
    /// deletes it. The key comes from the registry, so it is checked to be an Uninstall subkey first.
    /// </summary>
    /// <returns>The backup that puts it back; <c>null</c> when nothing was deleted.</returns>
    public static async Task<string?> RemoveEntryAsync(Tiresias.Client.RemoveEntry remove)
    {
        if (remove.Machine || !Tiresias.Client.RemoveEntry.IsSafeKey(remove.Key))
            return null;
        var folder = Path.Combine(KeyringStore.Directory, "removed-entries");
        var backup = Path.Combine(folder, $"{DateTime.Now:yyyyMMdd-HHmmss} {remove.BackupName}");
        if (DemoMode.On)
        {
            // reg.exe would export the real key; the made-up one has nothing worth putting back.
            Directory.CreateDirectory(folder);
            File.WriteAllText(backup, "Windows Registry Editor Version 5.00\r\n\r\n; demo mode: made-up entry\r\n");
            UserMachine.CurrentUser.DeleteSubKeyTree(remove.Subkey, throwOnMissingSubKey: false);
            return backup;
        }
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "reg.exe")) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in new[] { "export", remove.Key, backup, "/y" })
            start.ArgumentList.Add(argument);
        try
        {
            Directory.CreateDirectory(folder);
            using (var process = Process.Start(start))
            {
                if (process is null)
                    return null;
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await process.WaitForExitAsync(timeout.Token);
                if (process.ExitCode != 0 || !File.Exists(backup))
                    return null;
            }
            UserMachine.CurrentUser.DeleteSubKeyTree(remove.Subkey, throwOnMissingSubKey: false);
            return backup;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException
                                      or IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            AppLog.Error(e, $"could not remove the uninstall entry for {remove.Name}");
            return null;
        }
    }

    public static void OpenHelloSettings() => Open("ms-settings:signinoptions");

    public static void OpenDataFolder() => Open(KeyringStore.Directory);

    /// <summary>Sorts an exception into the problem the user is told about. The full exception goes to the log.</summary>
    public static ProblemKind Classify(Exception e) => e switch
    {
        HelloException { Problem: HelloProblem.NotSetUp } => ProblemKind.HelloNotSetUp,
        HelloException { Problem: HelloProblem.Cancelled } => ProblemKind.HelloCancelled,
        HelloException { Problem: HelloProblem.NotAccepted } => ProblemKind.HelloNotAccepted,
        HelloException { Problem: HelloProblem.CredentialMissing } => ProblemKind.HelloCredentialMissing,
        HelloException => ProblemKind.HelloUnavailable,
        HttpRequestException or TaskCanceledException => ProblemKind.BrokerUnreachable,
        JsonException or InvalidDataException or FormatException or CryptographicException => ProblemKind.VaultUnreadable,
        UnauthorizedAccessException or IOException => ProblemKind.FileAccess,
        _ => ProblemKind.Unexpected,
    };

    /// <summary>Moves a folder or a file to the Recycle Bin, quietly: the caller has asked already.</summary>
    /// <returns>Whether it went; one open in another program stays where it is.</returns>
    public static unsafe bool Recycle(string directory)
    {
        // The demo's files would land in the real Recycle Bin; anything outside its made-up machine stays.
        if (DemoMode.On)
        {
#if DEBUG
            if (!DemoScenario.Inside(DemoMode.Profile!, directory))
            {
                AppLog.Info("demo mode: left a path outside the made-up machine where it is");
                return false;
            }
#endif
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
            else
                File.Delete(directory);
            return true;
        }
        const uint Delete = 3;
        const ushort AllowUndo = 0x40, NoConfirmation = 0x10, Silent = 0x4, NoErrorUi = 0x400;
        // The shell takes a list of paths ended by an empty one.
        var from = directory + "\0\0";
        fixed (char* path = from)
        {
            var op = new ShellFileOperation { Function = Delete, From = path, Flags = AllowUndo | NoConfirmation | Silent | NoErrorUi };
            return SHFileOperation(&op) == 0 && op.AnyAborted == 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    unsafe struct ShellFileOperation
    {
        public nint Window;
        public uint Function;
        public char* From;
        public char* To;
        public ushort Flags;
        public int AnyAborted;
        public nint NameMappings;
        public char* ProgressTitle;
    }

    [LibraryImport("shell32.dll", EntryPoint = "SHFileOperationW")]
    private static unsafe partial int SHFileOperation(ShellFileOperation* operation);

    /// <summary>
    /// The small icon at <paramref name="index"/> in a program, library or <c>.ico</c> file, frozen so
    /// any thread can build it; <c>null</c> when there is none. The file is read as data, never run.
    /// </summary>
    public static System.Windows.Media.ImageSource? SmallIcon(string path, int index)
    {
        if (!File.Exists(path))
            return null;
        var small = new nint[1];
        if (ExtractIconEx(path, index, null, small, 1) == 0 || small[0] == 0)
            return null;
        try
        {
            var image = Imaging.CreateBitmapSourceFromHIcon(small[0], Int32Rect.Empty, System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
            image.Freeze();
            return image;
        }
        catch (Exception e) when (e is COMException or ArgumentException)
        {
            return null;
        }
        finally
        {
            DestroyIcon(small[0]);
        }
    }

    [LibraryImport("shell32.dll", EntryPoint = "ExtractIconExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint ExtractIconEx(string file, int index, nint[]? large, nint[]? small, uint icons);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint icon);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowDisplayAffinity(nint hwnd, uint affinity);
}
