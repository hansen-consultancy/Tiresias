using Tiresias.AutoMode;
using Tiresias.UserSecrets;
using Tiresias.Vault;

namespace Tiresias.Agent;

/// <summary>
/// <c>%LOCALAPPDATA%\Tiresias\automode.json</c>: background-on-lock and LLM Guardian configuration,
/// sealed for Windows Hello and the recovery key.
/// </summary>
public static class AutoModeStore
{
    public static string FilePath => Path.Combine(KeyringStore.Directory, "automode.json");

    /// <summary>Whether a sealed auto-mode file exists here, for recovery restore. No prompt.</summary>
    public static bool IsSealed => File.Exists(FilePath) && Protocol.SecretsFile.Classify(File.ReadAllText(FilePath)) == Protocol.SecretsFileKind.Sealed;

    /// <inheritdoc cref="AutoModeFile.Open"/>
    public static (AutoModeConfig? Config, int Version) Open(IKeyWrapper hello) =>
        AutoModeFile.Open(File.Exists(FilePath) ? File.ReadAllText(FilePath) : null, hello);

    /// <summary>Seals <paramref name="config"/> as the version after <paramref name="loadedVersion"/>.</summary>
    public static void Save(AutoModeConfig config, int loadedVersion, IKeyWrapper hello)
    {
        var recovery = RecoveryKey.Wrapper()
            ?? throw new InvalidOperationException("No recovery key yet, so nothing can be sealed. Create it first (first-run wizard, or tir recovery init).");
        Directory.CreateDirectory(KeyringStore.Directory);
        var temp = FilePath + ".tmp";
        File.WriteAllText(temp, AutoModeFile.Seal(config, loadedVersion, hello, recovery));
        File.Move(temp, FilePath, overwrite: true);
    }

    public static (RewrapOutcome Outcome, string FileText, bool RecoveryOpens) Rewrap(IKeyWrapper hello, IKeyWrapper recovery) =>
        UserSecretsVault.Rewrap(AutoModeFile.Id, File.ReadAllText(FilePath), hello, recovery);

    public static bool Opens(IKeyWrapper hello) => UserSecretsVault.Opens(AutoModeFile.Id, File.ReadAllText(FilePath), hello);
}
