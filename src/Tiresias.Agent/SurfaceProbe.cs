using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Tiresias.Client;

namespace Tiresias.Agent;

/// <summary>
/// The facts guided setup phase 5 judges, read from this machine without admin rights or the
/// network: extension metadata, log-on entries and their signatures, the activity logs, the
/// blocklist. Names, paths and metadata only; no file is read beyond its header or signature.
/// </summary>
static partial class SurfaceProbe
{
    /// <summary>
    /// VS Code and its forks, by the folder in the user profile that holds their extensions, and the
    /// folder their installers use under local <c>Programs</c> (for the user) and Program Files (for everyone).
    /// </summary>
    static readonly (string Folder, ExtensionHost Host, string Install)[] Hosts =
    [
        (".vscode", new("VS Code", "Code.exe", "code"), "Microsoft VS Code"),
        (".vscode-insiders", new("VS Code Insiders", "Code - Insiders.exe", "code-insiders"), "Microsoft VS Code Insiders"),
        (".cursor", new("Cursor", "Cursor.exe", "cursor"), "cursor"),
        (".windsurf", new("Windsurf", "Windsurf.exe", "windsurf"), "Windsurf"),
    ];

    /// <summary>Chromium browsers, by their user data folder under local or (Opera) roaming app data.</summary>
    static readonly (Environment.SpecialFolder Root, string Folder, ExtensionHost Host)[] Browsers =
    [
        (Environment.SpecialFolder.LocalApplicationData, @"Microsoft\Edge\User Data", new("Edge", "msedge.exe", null, "edge://extensions")),
        (Environment.SpecialFolder.LocalApplicationData, @"Google\Chrome\User Data", new("Chrome", "chrome.exe", null, "chrome://extensions")),
        (Environment.SpecialFolder.LocalApplicationData, @"BraveSoftware\Brave-Browser\User Data", new("Brave", "brave.exe", null, "brave://extensions")),
        (Environment.SpecialFolder.ApplicationData, @"Opera Software\Opera Stable", new("Opera", "opera.exe", null, "opera://extensions")),
        (Environment.SpecialFolder.ApplicationData, @"Opera Software\Opera GX Stable", new("Opera GX", "opera.exe", null, "opera://extensions")),
    ];

    static readonly ExtensionHost Firefox = new("Firefox", "firefox.exe", null, "about:addons");

    static readonly ExtensionHost VisualStudio = new("Visual Studio", "devenv.exe", null, "Extensions, Manage Extensions");

    /// <summary>The two PowerShells, by the folder in Documents that holds the user's modules.</summary>
    static readonly (string Folder, ExtensionHost Host)[] PowerShells =
    [
        ("PowerShell", new("PowerShell", "pwsh.exe", null, "Uninstall-PSResource or Uninstall-Module")),
        ("WindowsPowerShell", new("Windows PowerShell", "powershell.exe", null, "Uninstall-Module")),
    ];

    static readonly ExtensionHost NotepadPlusPlus = new("Notepad++", "notepad++.exe", null, "Plugins, Plugins Admin, Installed");

    public static IEnumerable<InstalledExtension> Extensions()
    {
        var profile = UserMachine.Folder(Environment.SpecialFolder.UserProfile);
        var local = UserMachine.Folder(Environment.SpecialFolder.LocalApplicationData);
        var roaming = UserMachine.Folder(Environment.SpecialFolder.ApplicationData);
        IEnumerable<InstalledExtension> found =
        [
            .. Hosts.SelectMany(h => EditorExtensions(h.Host, Path.Combine(profile, h.Folder, "extensions"), h.Install, local)),
            .. Browsers.SelectMany(b => ChromiumExtensions(b.Host, Path.Combine(UserMachine.Folder(b.Root), b.Folder))),
            .. Folders(Path.Combine(roaming, @"Mozilla\Firefox\Profiles")).SelectMany(p => Doctor.FirefoxExtensions(Firefox, ReadOrNull(Path.Combine(p, "extensions.json")))),
            .. Folders(Path.Combine(local, @"Microsoft\VisualStudio")).SelectMany(v => Folders(Path.Combine(v, "Extensions")))
                .Select(e => Path.Combine(e, "extension.vsixmanifest"))
                .Select(m => Doctor.VisualStudioExtension(VisualStudio, ReadOrNull(m), WriteTime(m))).OfType<InstalledExtension>(),
            .. PowerShells.SelectMany(p => PowerShellModules(p.Host, Path.Combine(UserMachine.Folder(Environment.SpecialFolder.MyDocuments), p.Folder, "Modules"))),
            .. JetBrainsPlugins(Path.Combine(roaming, "JetBrains")),
            .. NotepadPlusPlusPlugins(local),
        ];
        // The same extension in two profiles, or two Visual Studio versions, is one item; its newest copy speaks for it.
        return found.GroupBy(e => (e.Host, e.Id)).Select(g => g.OrderByDescending(e => e.Updated).First());
    }

    /// <summary>
    /// An editor's extensions from its <c>extensions.json</c>. When the editor itself is gone they are
    /// leftovers, and only those whose folder is still there are listed, so a clean-up shows at once.
    /// </summary>
    static IEnumerable<InstalledExtension> EditorExtensions(ExtensionHost host, string folder, string install, string local)
    {
        var found = Doctor.Extensions(host, ReadOrNull(Path.Combine(folder, "extensions.json")), folder).ToList();
        if (found.Count == 0 || Doctor.HostInstalled(host, HostFolders(install, local), File.Exists))
            return found;
        return found.Where(e => e.Folder is null || Directory.Exists(e.Folder)).Select(e => e with { Leftover = ExtensionLeftover.HostMissing });
    }

    /// <summary>
    /// Where an editor may be installed: its installers' usual folders, every uninstall entry's
    /// <c>InstallLocation</c>, and the folders on <c>PATH</c> (its <c>bin</c> holds its command). A demo
    /// reads none of the real machine's.
    /// </summary>
    static IEnumerable<string> HostFolders(string install, string local)
    {
        yield return Path.Combine(local, "Programs", install);
        if (DemoMode.On)
            yield break;
        foreach (var root in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
            yield return Path.Combine(Environment.GetFolderPath(root), install);
        foreach (var location in InstallLocations())
            yield return location;
        foreach (var folder in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                     .Select(Environment.ExpandEnvironmentVariables).Where(Path.IsPathFullyQualified))
            yield return folder;
    }

    /// <summary>Every uninstall entry's <c>InstallLocation</c>, quotes trimmed: a local path, never a share.</summary>
    static IEnumerable<string> InstallLocations()
    {
        List<string> found = [];
        foreach (var (hive, view) in new[] { (RegistryHive.CurrentUser, RegistryView.Default), (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32) })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var uninstall = root.OpenSubKey(UninstallKey);
                if (uninstall is null)
                    continue;
                foreach (var name in uninstall.GetSubKeyNames())
                {
                    using var key = uninstall.OpenSubKey(name);
                    if (key?.GetValue("InstallLocation") is string { Length: > 0 } location
                        && location.Trim().Trim('"') is var path && Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal))
                        found.Add(path);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                // A hive that can't be read names no install folder; the others still count.
            }
        }
        return found;
    }

    /// <summary>
    /// Each profile's (<c>Default</c>, <c>Profile 1</c>...) extensions, each at its newest version folder.
    /// The user data folder itself counts as a profile too: older Opera keeps its one profile there.
    /// Unpacked ones, loaded from a folder elsewhere, are named only in the profile's preferences.
    /// </summary>
    static IEnumerable<InstalledExtension> ChromiumExtensions(ExtensionHost host, string userData)
    {
        var profiles = Folders(userData).Where(p => Path.GetFileName(p) is "Default" || Path.GetFileName(p).StartsWith("Profile ", StringComparison.Ordinal))
            .Prepend(userData).ToList();
        return
        [
            .. profiles.SelectMany(p => PackedChromiumExtensions(host, p)),
            .. profiles.SelectMany(p => new[] { "Secure Preferences", "Preferences" }
                .SelectMany(f => Doctor.UnpackedChromiumExtensions(host, ReadOrNull(Path.Combine(p, f)), ReadOrNull, InProgramFolder))),
        ];
    }

    /// <summary>
    /// A profile's packed extensions, each with who put it there as the profile's preferences record it
    /// (<see cref="Doctor.ChromiumSources"/>); one they don't name is a folder the browser left behind.
    /// </summary>
    static IEnumerable<InstalledExtension> PackedChromiumExtensions(ExtensionHost host, string profile)
    {
        var recorded = new[] { "Secure Preferences", "Preferences" }.Select(f => Doctor.ChromiumSources(ReadOrNull(Path.Combine(profile, f))))
            .OfType<IReadOnlyDictionary<string, ExtensionSource>>().ToList();
        return Folders(Path.Combine(profile, "Extensions"))
            .Select(e => Folders(e).Select(v => (Folder: v, Created: CreationTime(v))).OrderByDescending(v => v.Created).FirstOrDefault())
            .Where(v => v.Folder is not null)
            .Select(v => Doctor.ChromiumExtension(host, Path.GetFileName(Path.GetDirectoryName(v.Folder)!), ReadOrNull(Path.Combine(v.Folder, "manifest.json")),
                locale => ReadOrNull(Path.Combine(v.Folder, "_locales", locale, "messages.json")), v.Created) is { } extension
                ? recorded.Select(r => r.TryGetValue(extension.Id, out var source) ? source : (ExtensionSource?)null).FirstOrDefault(s => s is not null) is { } known
                    ? extension with { Folder = v.Folder, Source = known }
                    : extension with { Folder = v.Folder, Leftover = recorded.Any(r => r.Count > 0) ? ExtensionLeftover.Unlisted : ExtensionLeftover.None }
                : null)
            .OfType<InstalledExtension>();
    }

    /// <summary>Inside an installed program's folder: Program Files, or the user's local <c>Programs</c>.</summary>
    static bool InProgramFolder(string folder) =>
        new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Path.Combine(UserMachine.Folder(Environment.SpecialFolder.LocalApplicationData), "Programs"),
        }.Where(p => p.Length > 0).Any(p => folder.StartsWith(p.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase));

    /// <summary>Each module at its newest version folder, or the module folder itself when it has none.</summary>
    static IEnumerable<InstalledExtension> PowerShellModules(ExtensionHost host, string modules) =>
        Folders(modules).Select(module =>
        {
            var version = Doctor.NewestModuleVersion(Folders(module).Select(Path.GetFileName)!);
            var folder = version is null ? module : Path.Combine(module, version);
            return Doctor.PowerShellModule(host, Path.GetFileName(module), version, ReadOrNull(Path.Combine(folder, "PSGetModuleInfo.xml")), CreationTime(folder));
        }).OfType<InstalledExtension>();
    /// <summary>
    /// The plugins of the newest settings folder of each JetBrains IDE: a <c>.jar</c> in <c>plugins</c>,
    /// or a folder there whose <c>lib</c> holds the jar with the plugin's <c>META-INF/plugin.xml</c>.
    /// </summary>
    static IEnumerable<InstalledExtension> JetBrainsPlugins(string jetBrains) =>
        Folders(jetBrains).Select(f => (Folder: f, Ide: Doctor.JetBrainsIde(Path.GetFileName(f))))
            .Where(f => f.Ide is not null)
            .GroupBy(f => f.Ide!.Value.Host)
            .Select(g => g.MaxBy(f => f.Ide!.Value.Version))
            .SelectMany(ide => Entries(Path.Combine(ide.Folder, "plugins")).Select(plugin => Directory.Exists(plugin)
                ? Doctor.JetBrainsPlugin(ide.Ide!.Value.Host, Files(Path.Combine(plugin, "lib"), "*.jar")
                    .OrderByDescending(j => Path.GetFileNameWithoutExtension(j).StartsWith(Path.GetFileName(plugin), StringComparison.OrdinalIgnoreCase))
                    .Select(PluginXml).FirstOrDefault(x => x is not null), CreationTime(plugin))
                : plugin.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ? Doctor.JetBrainsPlugin(ide.Ide!.Value.Host, PluginXml(plugin), WriteTime(plugin)) : null))
            .OfType<InstalledExtension>();

    /// <summary>A jar's <c>META-INF/plugin.xml</c>, read without unpacking anything else; <c>null</c> when it has none.</summary>
    static string? PluginXml(string jar)
    {
        const int MaxBytes = 1024 * 1024;
        try
        {
            using var zip = System.IO.Compression.ZipFile.OpenRead(jar);
            if (zip.GetEntry("META-INF/plugin.xml") is not { Length: <= MaxBytes } entry)
                return null;
            using var stream = entry.Open();
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            while (true)
            {
                var read = stream.Read(chunk, 0, chunk.Length);
                if (read == 0)
                    break;
                if (buffer.Length + read > MaxBytes)
                    return null;
                buffer.Write(chunk, 0, read);
            }
            return System.Text.Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Notepad++ plugins: those of an install in Program Files (not in demo mode, which never reads
    /// this machine's), and those Notepad++ loads for the user from local app data.
    /// </summary>
    static IEnumerable<InstalledExtension> NotepadPlusPlusPlugins(string local) =>
        (DemoMode.On ? [] : new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
                .Select(f => Path.Combine(Environment.GetFolderPath(f), "Notepad++", "plugins")))
            .Append(Path.Combine(local, "Notepad++", "plugins"))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .SelectMany(Folders)
            .Select(folder => (Folder: folder, Dll: Path.Combine(folder, Path.GetFileName(folder) + ".dll")))
            .Where(p => File.Exists(p.Dll))
            .Select(p => Doctor.NotepadPlusPlusPlugin(NotepadPlusPlus, Path.GetFileName(p.Folder), FileVersion(p.Dll), Signature(p.Dll).Publisher?.Name, WriteTime(p.Dll)))
            .OfType<InstalledExtension>();

    static string? FileVersion(string file)
    {
        try
        {
            return FileVersionInfo.GetVersionInfo(file).FileVersion;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    static IEnumerable<string> Entries(string path)
    {
        try
        {
            return Directory.Exists(path) ? Directory.GetFileSystemEntries(path) : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    static IEnumerable<string> Files(string path, string pattern)
    {
        try
        {
            return Directory.Exists(path) ? Directory.GetFiles(path, pattern) : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    static IEnumerable<string> Folders(string path)
    {
        try
        {
            return Directory.Exists(path) ? Directory.GetDirectories(path) : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    static DateTimeOffset? CreationTime(string folder)
    {
        try
        {
            return new DateTimeOffset(Directory.GetCreationTimeUtc(folder), TimeSpan.Zero);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    static DateTimeOffset? WriteTime(string file)
    {
        try
        {
            return File.Exists(file) ? new DateTimeOffset(File.GetLastWriteTimeUtc(file), TimeSpan.Zero) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    /// <summary>
    /// The log-on entries that are on: the Run keys and the Startup folder. Those turned off in Task
    /// Manager or Settings are left out.
    /// </summary>
    public static IEnumerable<StartupEntry> StartupEntries() => StartupEntries(all: false);

    /// <summary>
    /// Everything that starts at log-on, for the Startup list: the Run keys and Startup folder, those
    /// turned off too, and the scheduled tasks with a log-on trigger the user can see.
    /// </summary>
    public static IEnumerable<StartupEntry> AllStartupEntries() => [.. StartupEntries(all: true), .. ScheduledTasks.AtLogOn()];

    static List<StartupEntry> StartupEntries(bool all)
    {
        var tray = TrayPrograms();
        List<StartupEntry> entries = [];
        foreach (var (hive, where) in new[] { (UserMachine.CurrentUser, StartupEntry.RunKey), (UserMachine.LocalMachine, StartupEntry.MachineRunKey) })
        {
            using var key = hive?.OpenSubKey(RunKey);
            using var approved = hive?.OpenSubKey(DisableStartup.ApprovedKey + "Run");
            if (key is null)
                continue;
            foreach (var name in key.GetValueNames())
            {
                var on = !Doctor.StartupTurnedOff(approved?.GetValue(name) as byte[]);
                if ((on || all) && key.GetValue(name) is string command && Doctor.ExecutableIn(Environment.ExpandEnvironmentVariables(command)) is { } path)
                    entries.Add(Entry(name, where, path, name, tray, on));
            }
        }
        var folder = UserMachine.Folder(Environment.SpecialFolder.Startup);
        using var approvedFiles = UserMachine.CurrentUser.OpenSubKey(DisableStartup.ApprovedKey + "StartupFolder");
        if (Directory.Exists(folder))
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                var item = Path.GetFileName(file);
                var on = !Doctor.StartupTurnedOff(approvedFiles?.GetValue(item) as byte[]);
                if (!on && !all)
                    continue;
                if (Path.GetExtension(file).Equals(".exe", StringComparison.OrdinalIgnoreCase))
                    entries.Add(Entry(Path.GetFileNameWithoutExtension(file), StartupEntry.StartupFolder, file, item, tray, on));
                else if (Path.GetExtension(file).Equals(".lnk", StringComparison.OrdinalIgnoreCase) && ShortcutTarget(file) is { } target)
                    entries.Add(Entry(Path.GetFileNameWithoutExtension(file), StartupEntry.StartupFolder, target, item, tray, on));
            }
        return entries;
    }

    internal static StartupEntry Entry(string name, string where, string path, string? item, HashSet<string> tray, bool on)
    {
        // Signature reads local files only; a program on a share still gets its verdict, so unsigned stays a warning.
        var (valid, signer, publisher) = Signature(path);
        if (valid is null && File.Exists(path))
            valid = IsSigned(path);
        return new(name, where, path, valid, item, tray.Contains(path), on, OwnBuild.Looks(path, valid, signer, BuildDisk.Instance), publisher);
    }

    /// <summary>Programs that have shown an icon in the notification area, from the taskbar's own record of them.</summary>
    internal static HashSet<string> Tray() => TrayPrograms();

    /// <summary>Programs that have shown an icon in the notification area, from the taskbar's own record of them.</summary>
    static HashSet<string> TrayPrograms()
    {
        HashSet<string> paths = new(StringComparer.OrdinalIgnoreCase);
        using var icons = UserMachine.CurrentUser.OpenSubKey(@"Control Panel\NotifyIconSettings");
        if (icons is null)
            return paths;
        foreach (var name in icons.GetSubKeyNames())
        {
            using var icon = icons.OpenSubKey(name);
            if (icon?.GetValue("ExecutablePath") is string { Length: > 0 } path && ResolveKnownFolder(path) is { } resolved)
                paths.Add(resolved);
        }
        return paths;
    }

    /// <summary>A path that may start with a known folder's id, as the shell records them; <c>null</c> when the id isn't one this reads.</summary>
    static string? ResolveKnownFolder(string path)
    {
        if (!path.StartsWith('{', StringComparison.Ordinal) || path.IndexOf('}', StringComparison.Ordinal) is not (> 0 and var close))
            return path;
        return Guid.TryParse(path[..(close + 1)], out var id) && KnownFolder(id) is { } folder ? folder.TrimEnd('\\') + path[(close + 1)..] : null;
    }

    static string? KnownFolder(Guid id) => KnownFolders.TryGetValue(id, out var folder) && Environment.GetFolderPath(folder) is { Length: > 0 } path ? path : null;

    /// <summary>The known folders UserAssist names programs under.</summary>
    static readonly Dictionary<Guid, Environment.SpecialFolder> KnownFolders = new()
    {
        [new("6D809377-6AF0-444B-8957-A3773F02200E")] = Environment.SpecialFolder.ProgramFiles,
        [new("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E")] = Environment.SpecialFolder.ProgramFilesX86,
        [new("1AC14E77-02E7-4E5D-B744-2EB1AE5198B7")] = Environment.SpecialFolder.System,
        [new("D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27")] = Environment.SpecialFolder.SystemX86,
        [new("F38BF404-1D43-42F2-9305-67DE0B28FC23")] = Environment.SpecialFolder.Windows,
    };

    /// <summary>When the user last started each program from Explorer, the Start menu or the taskbar (UserAssist, per user, no admin).</summary>
    public static IEnumerable<ProgramRun> ProgramRuns()
    {
        const string executables = @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count";
        using var key = UserMachine.CurrentUser.OpenSubKey(executables);
        if (key is null)
            return [];
        return Doctor.UserAssistRuns([.. key.GetValueNames().Select(n => (n, key.GetValue(n) as byte[]))], KnownFolder);
    }

    /// <summary>
    /// The global tools each package manager on <c>PATH</c> lists, given half a minute each; a manager
    /// that is missing, slow or fails lists none. Slow, so <see cref="ToolInventory"/> keeps one listing a
    /// day. A demo lists none: these are the real machine's tools.
    /// </summary>
    public static IEnumerable<GlobalTool> GlobalTools() => DemoMode.On ? [] :
        Doctor.ToolManagers.SelectMany(m => Doctor.GlobalTools(m.Manager, Output(m.Manager, m.Arguments)));

    /// <summary>What winget installed and what it would update, from its source's own listing; none without winget, and none in a demo.</summary>
    public static IReadOnlyList<WingetPackage> WingetPackages() => DemoMode.On ? [] :
        Packages.WingetList(Output(Packages.WingetListing.Manager, Packages.WingetListing.Arguments));

    /// <summary>What a fixed command prints. <c>npm</c> is a batch file, so it goes through <c>cmd</c>; no argument comes from the machine.</summary>
    static string? Output(string program, string[] arguments)
    {
        var resolved = program switch
        {
            "npm" => Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            "winget" when File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "winget.exe")) =>
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps", "winget.exe"),
            "dotnet" when File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe")) =>
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"),
            _ => program,
        };
        var start = new ProcessStartInfo(resolved);
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        foreach (var argument in program == "npm" ? ["/d", "/c", "npm", .. arguments] : arguments)
            start.ArgumentList.Add(argument);
        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return null;
            var output = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(TimeSpan.FromSeconds(30)))
            {
                process.Kill(entireProcessTree: true);
                return null;
            }
            return output.Result;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return null;
        }
    }

    const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    /// <summary>
    /// The uninstall entries a person would see in Settings, machine (64- and 32-bit) and user, each
    /// with whether the uninstaller its command names and its folder exist. Windows components and
    /// updates are left out: they aren't apps. A Windows Installer entry names <c>msiexec</c>, which
    /// says nothing about the program's own files, so its uninstaller is <c>null</c>.
    /// </summary>
    public static IEnumerable<UninstallEntry> UninstallEntries()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string[] unseen = [.. TrayPrograms(), .. ServicePrograms(), .. StartupEntries().Select(e => e.Path!),
            .. (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(Environment.ExpandEnvironmentVariables).Where(Path.IsPathFullyQualified)];
        List<UninstallEntry> entries = [];
        foreach (var (hive, view, prefix) in new[]
        {
            (RegistryHive.CurrentUser, RegistryView.Default, @"HKCU\" + UninstallKey),
            (RegistryHive.LocalMachine, RegistryView.Registry64, @"HKLM\" + UninstallKey),
            (RegistryHive.LocalMachine, RegistryView.Registry32, @"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        })
        {
            using var root = DemoMode.On ? null : RegistryKey.OpenBaseKey(hive, view);
            var top = root ?? (hive == RegistryHive.CurrentUser ? UserMachine.CurrentUser : null);
            using var uninstall = top?.OpenSubKey(UninstallKey);
            if (uninstall is null)
                continue;
            foreach (var name in uninstall.GetSubKeyNames())
            {
                using var key = uninstall.OpenSubKey(name);
                if (key?.GetValue("DisplayName") is not string { Length: > 0 } display
                    || key.GetValue("SystemComponent") is 1 || key.GetValue("ParentKeyName") is not null
                    || key.GetValue("UninstallString") is not string command)
                    continue;
                command = Environment.ExpandEnvironmentVariables(command).Trim();
                var uninstaller = Doctor.ExecutableIn(command);
                if (uninstaller is null || !Path.IsPathFullyQualified(uninstaller) || Path.GetFileName(uninstaller).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
                    uninstaller = null;
                var location = key.GetValue("InstallLocation") is string { Length: > 0 } l ? Environment.ExpandEnvironmentVariables(l.Trim().Trim('"')) : null;
                var folder = location is not null && Path.IsPathFullyQualified(location) ? location : Path.GetDirectoryName(uninstaller);
                var own = folder is not null && !SameOrUnder(folder, windows) ? folder : null;
                entries.Add(new($@"{prefix}\{name}", display, key.GetValue("DisplayVersion") as string, uninstaller,
                    uninstaller is not null && File.Exists(uninstaller), folder is not null && Directory.Exists(folder), command,
                    own, own is not null && (unseen.Any(p => SameOrUnder(p, own)) || HasDriver(own)),
                    key.GetValue("DisplayIcon") is string { Length: > 0 } icon ? Environment.ExpandEnvironmentVariables(icon) : null,
                    key.GetValue("Publisher") as string is { Length: > 0 } publisher ? publisher.Trim() : null,
                    UninstallEntry.ParseInstallDate(key.GetValue("InstallDate") as string) ?? CreatedOn(own)));
            }
        }
        return entries;
    }

    static bool SameOrUnder(string path, string folder) =>
        path.TrimEnd('\\').Equals(folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) || Tiresias.UserSecrets.ProjectIndex.IsUnder(path, folder);

    /// <summary>When a program's own folder was created, for an entry without an <c>InstallDate</c>.</summary>
    static DateOnly? CreatedOn(string? folder)
    {
        try
        {
            return folder is not null && Directory.Exists(folder) ? DateOnly.FromDateTime(Directory.GetCreationTime(folder)) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Whether a folder holds a driver package, which Windows loads without anyone opening it.</summary>
    static bool HasDriver(string folder)
    {
        try
        {
            return Directory.Exists(folder) && (Directory.EnumerateFiles(folder, "*.sys").Any() || Directory.EnumerateFiles(folder, "*.inf").Any());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>The programs Windows services run, from their <c>ImagePath</c>; readable without admin.</summary>
    static IEnumerable<string> ServicePrograms()
    {
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services is null)
            return [];
        List<string> paths = [];
        foreach (var name in services.GetSubKeyNames())
        {
            using var service = services.OpenSubKey(name);
            if (service?.GetValue("ImagePath") is string image && Doctor.ExecutableIn(Environment.ExpandEnvironmentVariables(image)) is { } path
                && Path.IsPathFullyQualified(path))
                paths.Add(path);
        }
        return paths;
    }

    public static IEnumerable<DecoyUseRecord> DecoyUses()
    {
        var service = AdminIncidents.History() ?? throw new IOException("The admin service incident history is unavailable.");
        return Doctor.DecoyUses(Lines(AgentHost.ActivityPath)).Concat(service.Events.Where(e => e.Routine is null).Select(e =>
            new DecoyUseRecord(e.Hit.Program, new DecoyTouch(e.Hit, e.Parents).What, e.Hit.At, e.Frozen)));
    }

    public static IEnumerable<CredentialUse> CredentialUses() =>
        Doctor.CredentialUses(Lines(AgentHost.ActivityPath).Concat(Lines(SoloBroker.AuditPath)));

    public static IEnumerable<string> BlockedPrograms()
    {
        var service = AdminProgramBlocks.ListAsync().GetAwaiter().GetResult();
        var local = Doctor.BlockedPaths(ReadOrNull(Path.Combine(KeyringStore.Directory, "blocklist.json")));
        return (service ?? []).Select(p => p.Path).Concat(local).Distinct(StringComparer.OrdinalIgnoreCase).Where(File.Exists);
    }

    static string? ReadOrNull(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>A log's lines, shared with its writer; none when it is missing or locked.</summary>
    static string[] Lines(string path)
    {
        try
        {
            if (!File.Exists(path))
                return [];
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>Where a shortcut points, through the shell's own link reader; <c>null</c> when it can't be read.</summary>
    static string? ShortcutTarget(string lnk)
    {
        try
        {
            if (Type.GetTypeFromProgID("WScript.Shell") is not { } type)
                return null;
            dynamic shell = Activator.CreateInstance(type)!;
            try
            {
                string target = shell.CreateShortcut(lnk).TargetPath;
                return string.IsNullOrEmpty(target) ? null : target;
            }
            finally
            {
                Marshal.FinalReleaseComObject(shell);
            }
        }
        catch (Exception e) when (e is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or InvalidCastException)
        {
            return null;
        }
    }

    /// <summary>
    /// Whether the file carries a valid embedded Authenticode signature, checked offline (no revocation
    /// or URL retrieval). Windows' own files are signed by catalog, which this doesn't read, so they
    /// count as unchecked rather than unsigned; so do Store apps, signed as a package and started
    /// through an alias the check can't open.
    /// </summary>
    /// <summary>
    /// Whether a local file's embedded signature is valid (offline, as <see cref="IsSigned"/>), the
    /// name of who signed it, and, only when valid, the <see cref="Publisher"/> trust can be given to.
    /// The name comes from the signer's certificate and is shown only next to the verdict: an invalid
    /// signature can name anyone.
    /// </summary>
    public static (bool? Valid, string? Signer, Publisher? Publisher) Signature(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            return (null, null, null);
        if (DemoMode.Signers.TryGetValue(path, out var demo))
            return (true, demo.Name, demo);
        if (!File.Exists(path))
            return (null, null, null);
        var valid = IsSigned(path);
        try
        {
            // Reads the embedded signer certificate only; whether to believe it is WinVerifyTrust's call above.
#pragma warning disable SYSLIB0057
            using var certificate = new System.Security.Cryptography.X509Certificates.X509Certificate2(
                System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var name = certificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, forIssuer: false);
            return (valid, name, valid == true ? Publisher.Signed(certificate.Subject, name) : null);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return (valid, null, null);
        }
    }

    static unsafe bool? IsSigned(string path)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programFilesApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps") + Path.DirectorySeparatorChar;
        var localApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "WindowsApps") + Path.DirectorySeparatorChar;
        if ((windows.Length > 0 && path.StartsWith(windows + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            || path.StartsWith(programFilesApps, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(localApps, StringComparison.OrdinalIgnoreCase))
            return null;
        return VerifyEmbeddedSignature(path);
    }

    // The recovery launcher inspects the verified signer before Windows releases its provider state.
    // The inventory's path-only check keeps its original offline policy.
    internal static unsafe bool VerifyEmbeddedSignature(string path, nint handle = 0, Func<nint, bool>? acceptSigner = null)
    {
        var settings = new SignatureSettings { Size = (uint)sizeof(SignatureSettings), Flags = 1 }; // WSS_VERIFY_SPECIFIC, primary signature
        fixed (char* file = path)
        {
            var info = new FileInfo { Size = (uint)sizeof(FileInfo), Path = file, Handle = handle };
            var data = new TrustData
            {
                Size = (uint)sizeof(TrustData),
                UiChoice = 2, // WTD_UI_NONE
                RevocationChecks = acceptSigner is null ? 0u : 1u,
                UnionChoice = 1, // WTD_CHOICE_FILE
                File = &info,
                StateAction = 1, // WTD_STATEACTION_VERIFY
                ProviderFlags = acceptSigner is null ? 0x10u | 0x1000u : 0x80u | 0x2000u, // offline inventory, or chain revocation excluding the root and no MD2/MD4
                SignatureSettings = acceptSigner is null ? 0 : (nint)(&settings),
            };
            var action = GenericVerifyV2;
            try
            {
                return WinVerifyTrust(-1, &action, &data) == 0 && (acceptSigner is null || acceptSigner(data.StateData));
            }
            finally
            {
                data.StateAction = 2; // WTD_STATEACTION_CLOSE
                _ = WinVerifyTrust(-1, &action, &data);
            }
        }
    }

    static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    unsafe struct FileInfo
    {
        public uint Size;
        public char* Path;
        public nint Handle;
        public Guid* KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct SignatureSettings
    {
        public uint Size, Index, Flags, SecondaryCount, VerifiedIndex;
        public nint CryptoPolicy;
    }

    [StructLayout(LayoutKind.Sequential)]
    unsafe struct TrustData
    {
        public uint Size;
        public nint PolicyCallbackData;
        public nint SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public FileInfo* File;
        public uint StateAction;
        public nint StateData;
        public nint UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public nint SignatureSettings;
    }

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int WinVerifyTrust(nint window, Guid* action, TrustData* data);
}
