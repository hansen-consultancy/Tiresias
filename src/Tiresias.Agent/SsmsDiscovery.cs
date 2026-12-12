using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;
using Tiresias.Client;

namespace Tiresias.Agent;

/// <summary>
/// Where SSMS is installed: SSMS 21 and later through the Visual Studio installer's vswhere, the
/// 32-bit SSMS 18 to 20 through App Paths (both registry views) and their default folders. Read-only;
/// <see cref="SsmsPlan.ChooseExe"/> picks the newest.
/// </summary>
static class SsmsDiscovery
{
    public static string? Find() => SsmsPlan.ChooseExe([.. FromVsWhere(), .. FromRegistry(), .. FromFolders()], File.Exists);

    static IEnumerable<SsmsCandidate> FromVsWhere()
    {
        var vswhere = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft Visual Studio\Installer\vswhere.exe");
        if (!File.Exists(vswhere))
            return [];
        var start = new ProcessStartInfo(vswhere)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
        };
        foreach (var argument in new[] { "-products", "Microsoft.VisualStudio.Product.Ssms", "-sort", "-format", "json", "-utf8" })
            start.ArgumentList.Add(argument);
        try
        {
            using var process = Process.Start(start);
            if (process is null)
                return [];
            var output = process.StandardOutput.ReadToEndAsync();
            if (!process.WaitForExit(TimeSpan.FromSeconds(10)) || !output.Wait(TimeSpan.FromSeconds(1)))
            {
                process.Kill();
                return [];
            }
            using var json = JsonDocument.Parse(output.Result);
            return json.RootElement.ValueKind != JsonValueKind.Array ? [] :
                json.RootElement.EnumerateArray()
                    .Select(i => new SsmsCandidate(
                        i.TryGetProperty("installationVersion", out var v) && Version.TryParse(v.GetString(), out var version) ? version : null,
                        i.TryGetProperty("productPath", out var p) && p.GetString() is { Length: > 0 } path ? path
                            : i.TryGetProperty("installationPath", out var root) && root.GetString() is { Length: > 0 } dir ? Path.Combine(dir, @"Common7\IDE\Ssms.exe") : ""))
                    .Where(c => c.Path.Length > 0)
                    .ToArray();
        }
        catch (Exception e) when (e is Win32Exception or IOException or JsonException or InvalidOperationException or AggregateException)
        {
            return [];
        }
    }

    static IEnumerable<SsmsCandidate> FromRegistry()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            string? path;
            try
            {
                using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var key = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Ssms.exe", writable: false);
                path = key?.GetValue(null) as string;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                path = null;
            }
            // Only a local, fully qualified path is looked at; ChooseExe checks the rest.
            if (path?.Trim().Trim('"') is { Length: > 0 } local && Path.IsPathFullyQualified(local) && !local.StartsWith(@"\\", StringComparison.Ordinal))
                yield return Versioned(local);
        }
    }

    static IEnumerable<SsmsCandidate> FromFolders()
    {
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        foreach (var major in new[] { 18, 19, 20 })
        {
            var path = Path.Combine(programs, $@"Microsoft SQL Server Management Studio {major}\Common7\IDE\Ssms.exe");
            if (File.Exists(path))
                yield return Versioned(path);
        }
    }

    static SsmsCandidate Versioned(string path)
    {
        try
        {
            return new(File.Exists(path) && Version.TryParse(FileVersionInfo.GetVersionInfo(path).ProductVersion?.Split(' ', '+')[0], out var v) ? v : null, path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return new(null, path);
        }
    }
}
