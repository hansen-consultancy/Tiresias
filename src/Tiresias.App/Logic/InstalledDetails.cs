using Tiresias.Client;

namespace Tiresias.App.Logic;

/// <summary>What the Installed page's details panel says beyond the list: who signed it, where to look it up.</summary>
public static class InstalledDetails
{
    /// <summary>
    /// The string key (and its argument) for a program file's signature. A name from a signature that
    /// doesn't verify is shown only as a claim, since anyone can write any name into one.
    /// </summary>
    /// <param name="mark">The program's mark: an own build says so.</param>
    public static (string Key, string? Argument) Signer(bool? valid, string? signer, ProgramMark mark = ProgramMark.None) => (valid, signer) switch
    {
        (false, null) when mark == ProgramMark.BuiltByYou => ("Program_NotSignedBuiltByYou", null),
        (null, _) => ("Installed_SignerUnknown", null),
        (true, { Length: > 0 }) => ("Installed_SignedBy", signer),
        (true, _) => ("Installed_SignedNoName", null),
        (false, { Length: > 0 }) => ("Installed_SignedInvalid", signer),
        (false, _) => ("Installed_NotSigned", null),
    };

    /// <summary>
    /// The string keys for the panel's trust line and its button (each with the publisher's name):
    /// only a valid signature's publisher can be trusted, so a claimed name never gets a button.
    /// </summary>
    public static (string Key, string? Argument, string? Button) Trust(Publisher? publisher, Dismissals dismissals) => publisher switch
    {
        null => ("Installed_TrustNone", null, null),
        _ when dismissals.Trusts(publisher) => ("Installed_Trusted", publisher.Name, "Finding_StopTrustingName"),
        _ => ("Installed_NotTrusted", null, "Installed_TrustButton"),
    };

    /// <summary>
    /// The string key and arguments for what the online lookups said about a global tool
    /// (docs/attack-surface.md#trust), shown beside the offline signer.
    /// </summary>
    /// <param name="lookups">The saved answers; <c>null</c> while lookups are off.</param>
    public static (string Key, string[] Arguments) Online(GlobalTool tool, TrustLookups? lookups) =>
        lookups is null ? ("Installed_OnlineOff", [])
        : PackageQuery.Of(tool) is not { } package ? ("Installed_OnlineCantCheck", [])
        : lookups.For(package) switch
        {
            null => ("Installed_OnlineNotYet", []),
            { Advisories.Count: 0, At: var at } => ("Installed_OnlineClean", [Doctor.OsvSource, Date(at)]),
            { Advisories: var advisories, At: var at } => ("Installed_OnlineVulnerable",
                [Doctor.OsvSource, Date(at), string.Join(", ", advisories.Select(a => a.Id))]),
        };

    /// <summary>
    /// OSV.dev's own page for the package, which lists every advisory it knows for it, so the user can
    /// check what the lookup said; <c>null</c> for a tool no source knows.
    /// </summary>
    public static Uri? OsvPage(GlobalTool tool) =>
        PackageQuery.Of(tool) is { } package
            ? new($"https://osv.dev/list?q={Uri.EscapeDataString(package.Name)}&ecosystem={Uri.EscapeDataString(package.Ecosystem)}")
            : null;

    /// <summary>The string key and argument of an extension's Source line: who put it there, or that it is only a leftover.</summary>
    public static (string Key, string Argument) Source(InstalledExtension extension) => (extension.Leftover, extension.Source) switch
    {
        (ExtensionLeftover.HostMissing, _) => ("Installed_SourceHostMissing", extension.Host.Name),
        (ExtensionLeftover.Unlisted, _) => ("Installed_SourceUnlisted", extension.Host.Name),
        (_, ExtensionSource.Component) => ("Installed_SourceComponent", extension.Host.Name),
        (_, ExtensionSource.Bundled) => ("Installed_SourceBundled", extension.Host.Name),
        (_, ExtensionSource.OtherProgram) => ("Installed_SourceOtherProgram", extension.Host.Name),
        (_, ExtensionSource.Policy) => ("Installed_SourcePolicy", extension.Host.Name),
        _ => ("Installed_SourceUser", extension.Host.Name),
    };

    /// <summary>The string key of the short mark beside an extension's name in the list; <c>null</c> for one the user installed.</summary>
    public static string? Badge(InstalledExtension extension) => (extension.Leftover, extension.Source) switch
    {
        (not ExtensionLeftover.None, _) => "Installed_BadgeLeftover",
        (_, ExtensionSource.Component) => "Installed_BadgeBuiltIn",
        (_, ExtensionSource.Policy) => "Installed_BadgePolicy",
        _ => null,
    };

    /// <summary>The string key and arguments of how to remove an extension, or why it can't be.</summary>
    public static (string Key, string[] Arguments) Removal(InstalledExtension extension)
    {
        var host = extension.Host.Name;
        var page = extension.Host.ExtensionsPage ?? host;
        return (extension.Leftover, extension.Source) switch
        {
            (ExtensionLeftover.HostMissing, _) => ("Installed_RemoveHostMissing", [host]),
            (ExtensionLeftover.Unlisted, _) => ("Installed_RemoveUnlisted", [host]),
            (_, ExtensionSource.Component) => ("Installed_RemoveComponent", [host, page]),
            (_, ExtensionSource.Policy) => ("Installed_RemovePolicy", [host]),
            (_, ExtensionSource.Bundled) => ("Installed_RemoveBundled", [host, page]),
            (_, ExtensionSource.OtherProgram) => ("Installed_RemoveOtherProgram", [host, page]),
            _ when extension.Host.Cli is { } cli && RemoveExtension.IsSafeId(extension.Id) =>
                ("Installed_RemoveCli", [host, $"{cli} --uninstall-extension {extension.Id}"]),
            _ => ("Installed_RemoveByHand", [host, page]),
        };
    }

    /// <summary>The string key and arguments of how to remove a program: its manager's button, else Settings, else the administrator.</summary>
    /// <param name="managed">The PC is managed: machine-wide software is the administrator's.</param>
    public static (string Key, string[] Arguments) Removal(UninstallEntry entry, PackageFix? uninstall, bool managed) =>
        uninstall is not null ? ("Installed_RemoveWinget", [])
        : entry.Machine && managed ? ("Installed_RemoveManaged", [])
        : ("Installed_RemoveSettings", []);

    /// <summary>The string key and arguments of how to remove a global tool: its manager's command.</summary>
    public static (string Key, string[] Arguments) Removal(GlobalTool tool, PackageFix? uninstall) =>
        uninstall is not null ? ("Installed_RemoveTool", [uninstall.Command.Text]) : ("Installed_RemoveToolByHand", [tool.Manager]);

    /// <summary>
    /// The one folder that holds every leftover of a host, which a clean-up moves to the Recycle Bin at
    /// once (<c>~\.vscode\extensions</c>); <c>null</c> when they don't share one, or their folders aren't known.
    /// </summary>
    public static string? LeftoverRoot(IReadOnlyList<InstalledExtension> leftovers) =>
        leftovers.Count > 0 && leftovers.All(e => e.Leftover == ExtensionLeftover.HostMissing && e.Folder is not null)
        && leftovers.Select(e => Path.GetDirectoryName(e.Folder!)).Distinct(StringComparer.OrdinalIgnoreCase).ToList() is [{ Length: > 0 } root]
            ? root : null;

    /// <summary>The details panel as text for the clipboard: the name, then one <c>Label: value</c> line for each value it has.</summary>
    public static string Copy(string name, IEnumerable<(string Label, string Value)> lines) =>
        string.Join(Environment.NewLine, lines.Where(l => !string.IsNullOrWhiteSpace(l.Value)).Select(l => $"{l.Label}: {l.Value}").Prepend(name));

    static string Date(DateTimeOffset at) => at.ToLocalTime().ToString("d", System.Globalization.CultureInfo.CurrentCulture);

    /// <summary>
    /// A web search for the program by name and version; nothing else about the PC goes in it.
    /// DuckDuckGo, because it doesn't tie the search to an account.
    /// </summary>
    public static Uri SearchOnline(string name, string? version) =>
        new("https://duckduckgo.com/?q=" + Uri.EscapeDataString(string.IsNullOrWhiteSpace(version) ? $"\"{name}\"" : $"\"{name}\" {version}"));
}
