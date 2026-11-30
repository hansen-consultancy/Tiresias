using System.ComponentModel;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Tiresias.AdminTier;

namespace Tiresias.Agent;

/// <summary>
/// <c>Tiresias.exe --admin-tier install|remove|release-decoys</c>, run elevated after a UAC prompt: carries out
/// <see cref="AdminInstallPlan"/>. The service's files go to <c>%ProgramFiles%</c>, never run from
/// the app's per-user folder; its state folder is made, or made again, so that only SYSTEM and
/// Administrators control it.
/// </summary>
public static class AdminTierSetup
{
    public static string InstallFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tiresias", "Admin");

    static string StateRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Tiresias");

    static string StateFolder => Path.Combine(StateRoot, "Admin");

    /// <summary>Where the app carries the service's files: its own <c>admin\</c> folder, filled by the publish.</summary>
    public static string SourceFolder(string appFolder) => Path.Combine(appFolder, "admin");

    const string Binary = "tiresias-admin.exe";

    public static AdminSetupResult Run(string verb, string appFolder)
    {
        try
        {
            var service = AdminService.Query();
            switch (verb)
            {
                case "install":
                    if (!File.Exists(Path.Combine(SourceFolder(appFolder), Binary)))
                        return AdminSetupResult.FilesMissing;
                    foreach (var step in AdminInstallPlan.Install(service.Facts))
                        if (!Do(step, service, appFolder))
                            return AdminSetupResult.DidNotStart;
                    return AdminSetupResult.Done;
                case "remove":
                    var handedBack = true;
                    var undone = true;
                    foreach (var step in AdminInstallPlan.Remove(service.Facts))
                        if (step == AdminInstallStep.Teardown)
                            AdminDecoys.Teardown();
                        else if (step == AdminInstallStep.HandBackDecoys)
                            handedBack = !Trusted(StateFolder) || AdminDecoys.HandBackAll(StateFolder);
                        else if (step == AdminInstallStep.UndoFreezes)
                            undone = !Trusted(StateFolder) || AdminFreezes.UndoAll(StateFolder);
                        else if (step != AdminInstallStep.DeleteStateFolder || handedBack && undone)
                            Do(step, service, appFolder);
                    return handedBack && undone ? AdminSetupResult.Done : AdminSetupResult.Failed;
                case "release-decoys":
                    return AdminDecoys.Release();
                case "adopt-decoys":
                    return AdminDecoys.Adopt();
                default:
                    return AdminSetupResult.Usage;
            }
        }
        catch (Exception e) when (e is Win32Exception or IOException or UnauthorizedAccessException or TimeoutException or InvalidOperationException)
        {
            return AdminSetupResult.Failed;
        }
    }

    /// <returns><c>false</c> when the service stopped again instead of running.</returns>
    static bool Do(AdminInstallStep step, AdminService.State service, string appFolder)
    {
        switch (step)
        {
            case AdminInstallStep.StopService:
                AdminService.Stop();
                break;
            case AdminInstallStep.CopyFiles:
                Retry(() => CopyFiles(SourceFolder(appFolder), InstallFolder, onlyBinary: Binary));
                break;
            case AdminInstallStep.SecureStateFolder:
                Secure(StateRoot);
                Secure(StateFolder);
                break;
            case AdminInstallStep.CreateService or AdminInstallStep.ConfigureService:
                AdminService.CreateOrConfigure(Path.Combine(InstallFolder, Binary), service.Exists);
                break;
            case AdminInstallStep.StartService:
                return AdminService.Start();
            case AdminInstallStep.DeleteService:
                AdminService.Delete();
                break;
            case AdminInstallStep.DeleteFiles:
                Retry(() => DeleteTree(InstallFolder));
                DeleteIfEmpty(Path.GetDirectoryName(InstallFolder)!);
                break;
            case AdminInstallStep.DeleteStateFolder:
                // Only a folder that is ours: anything else under that name was put there by someone else, and is left alone.
                if (Trusted(StateRoot) && Trusted(StateFolder))
                    DeleteTree(StateFolder);
                if (Trusted(StateRoot))
                    DeleteIfEmpty(StateRoot);
                break;
        }
        return true;
    }

    /// <summary>
    /// Copies the source tree without following anything: the user can write to it, and this runs
    /// elevated. Any link in it fails the install (<see cref="AdminCopySource"/>); each file is
    /// checked on its open handle and copied from that handle, so it can't be swapped in between.
    /// When the running installer carries a machine-trusted Authenticode signature, every copied
    /// executable must carry a machine-trusted one on its open handle, and Tiresias's own the exact
    /// same signer thumbprint.
    /// </summary>
    internal static void CopyFiles(string from, string to, string? onlyBinary = null, string? requiredSignedBinary = null)
    {
        var expectedSigner = RecoveryHelperImage.CurrentProcessSigner?.Thumbprint;
        if (expectedSigner is null && !RecoveryHelperImage.UnsignedBuild)
            Refuse(Environment.ProcessPath ?? "this installer", "carries a signature that does not verify");
        string root;
        using (var folder = SourceHandle.Open(from, directory: true))
        {
            Refuse(from, AdminCopySource.FolderRefusal(folder.Attributes));
            root = folder.FinalPath;
        }
        DeleteTree(to);
        CopyTree(from, to, root, onlyBinary, requiredSignedBinary ?? onlyBinary, expectedSigner);
    }

    static void CopyTree(string from, string to, string root, string? onlyBinary, string? requiredSignedBinary, string? expectedSigner)
    {
        Directory.CreateDirectory(to);
        var options = new EnumerationOptions { AttributesToSkip = 0, RecurseSubdirectories = false, IgnoreInaccessible = false };
        var matchedRequired = requiredSignedBinary is null;
        foreach (var entry in new DirectoryInfo(from).EnumerateFileSystemInfos("*", options))
        {
            if (onlyBinary is not null && !entry.Name.Equals(onlyBinary, StringComparison.OrdinalIgnoreCase))
                continue;
            var target = Path.Combine(to, entry.Name);
            if (entry.Attributes.HasFlag(FileAttributes.Directory))
            {
                Refuse(entry.FullName, AdminCopySource.FolderRefusal(entry.Attributes));
                CopyTree(entry.FullName, target, root, onlyBinary: null, requiredSignedBinary: null, expectedSigner);
                continue;
            }
            using var file = SourceHandle.Open(entry.FullName, directory: false);
            Refuse(entry.FullName, AdminCopySource.Refusal(root, file.Attributes, file.Links, file.FinalPath));
            var isRequiredBinary = requiredSignedBinary is not null && entry.Name.Equals(requiredSignedBinary, StringComparison.OrdinalIgnoreCase);
            if (expectedSigner is not null && (isRequiredBinary || entry.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
            {
                // Tiresias's own executables carry this installer's signer. The runtime's and others'
                // (createdump.exe) carry their publisher's; they need only a machine-trusted one.
                var identity = RecoveryHelperImage.TryVerifiedIdentity(entry.FullName, file.Handle.DangerousGetHandle());
                if (identity is null)
                    Refuse(entry.FullName, "does not carry a machine-trusted signature");
                else if ((isRequiredBinary || IsOwnExecutable(entry.Name))
                    && !string.Equals(identity.Value.Thumbprint, expectedSigner, StringComparison.OrdinalIgnoreCase))
                    Refuse(entry.FullName, "does not carry a matching machine-trusted signature");
            }
            if (isRequiredBinary)
                matchedRequired = true;
            using var source = new FileStream(file.Handle, FileAccess.Read);
            using var copy = new FileStream(target, FileMode.CreateNew, FileAccess.Write);
            source.CopyTo(copy);
        }
        if (!matchedRequired)
            Refuse(Path.Combine(from, requiredSignedBinary!), "is missing");
    }

    /// <summary>tir.exe, tir-shim.exe, Tiresias.exe, tiresias-admin.exe, nuget-plugin-tiresias.exe, and any later one named alike.</summary>
    internal static bool IsOwnExecutable(string name) =>
        name.StartsWith("tir", StringComparison.OrdinalIgnoreCase) || name.Contains("tiresias", StringComparison.OrdinalIgnoreCase);

    static void Refuse(string path, string? reason)
    {
        if (reason is not null)
            throw new InvalidOperationException($"Not copied, the install stops: {path} {reason}.");
    }

    /// <summary>
    /// Makes the folder one that only SYSTEM and Administrators control. A user can create folders in
    /// <c>%ProgramData%</c>, so one already there that isn't ours is moved aside (Administrators may
    /// rename any child of it) rather than used: its owner could change its ACL back.
    /// </summary>
    internal static void Secure(string folder)
    {
        var info = new DirectoryInfo(folder);
        if (info.Exists && !Trusted(folder))
            info.MoveTo($"{folder}.untrusted-{DateTime.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)}");
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Administrators);
        foreach (var sid in new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), Administrators })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(folder).Create(security);
        // Someone may have made it between the check and the create: it must be ours now, or nothing is written into it.
        if (!Trusted(folder))
            throw new InvalidOperationException($"{folder} was made by someone else while it was being set up.");
        new DirectoryInfo(folder).SetAccessControl(security);
    }

    static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>Reads a previous registration so the administrator can verify its surviving placements.</summary>
    internal static AdminHeldDecoys? LegacyDecoys(string sid)
    {
        if (!AdminArgs.UserSid(sid) || !Trusted(StateRoot) || !Trusted(StateFolder))
            return null;
        var path = Path.Combine(StateFolder, "decoys", sid + ".json");
        return File.Exists(path) && AdminHeldDecoys.Parse(File.ReadAllText(path)) is { Verified: false } legacy ? legacy : null;
    }

    static bool Trusted(string folder)
    {
        var info = new DirectoryInfo(folder);
        if (!info.Exists)
            return false;
        var owner = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier))?.Value;
        return AdminFolders.Trusted(info.Attributes.HasFlag(FileAttributes.ReparsePoint), owner);
    }

    static void DeleteTree(string folder)
    {
        if (Directory.Exists(folder))
            Directory.Delete(folder, recursive: true);
    }

    static void DeleteIfEmpty(string folder)
    {
        if (Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any())
            Directory.Delete(folder);
    }

    /// <summary>A service process that has just stopped can hold its files a moment longer.</summary>
    internal static void Retry(Action act)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                act();
                return;
            }
            catch (Exception e) when (attempt < 10 && e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(500);
            }
        }
    }
}
