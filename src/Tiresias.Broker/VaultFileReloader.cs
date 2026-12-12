using System.Text.Json;
using Tiresias.Vault;

namespace Tiresias.Broker;

/// <summary>What <see cref="VaultFileReloader.ReloadIfChanged"/> did. <see cref="Message"/> is one line for a log, never a value.</summary>
/// <param name="Refused">The previous vault is kept; the broker's audit log has why.</param>
/// <param name="Unleased">Secrets of the open lease left without a DEK, for the Keyring to seal.</param>
public sealed record VaultFileReload(bool Refused, string Message, IReadOnlyList<string> Unleased);

/// <summary>
/// Keeps a broker's vault in step with its <c>vault.json</c>, checked before each request (solo mode,
/// where the vault changes while the broker runs). Every refusal is audited, so it reaches the
/// app's Activity even from the Windows service. A refused or unreadable file is tried again when
/// it changes or when a lease begins or ends, since a refusal may depend on the lease (its DEKs, its
/// high-water mark) or on access the user fixes without touching the file.
/// </summary>
public sealed class VaultFileReloader(BrokerState state, string vaultPath)
{
    readonly Lock gate = new();
    DateTime loaded = File.GetLastWriteTimeUtc(vaultPath);
    (DateTime Stamp, string? LeaseId)? refused;

    /// <returns><c>null</c> when the file hasn't changed since it was last loaded or refused.</returns>
    public VaultFileReload? ReloadIfChanged()
    {
        lock (gate)
        {
            var stamp = File.GetLastWriteTimeUtc(vaultPath);
            if (stamp == loaded)
                return null;
            var leaseId = state.LeaseId;
            if (refused == (stamp, leaseId))
                return null;
            VaultDocument vault;
            try
            {
                vault = VaultFile.Load(vaultPath);
            }
            catch (IOException e) when (e is not (FileNotFoundException or DirectoryNotFoundException))
            {
                // Mid-write or held open: try again at the next request.
                return null;
            }
            catch (Exception e) when (e is JsonException or InvalidDataException or ArgumentException or UnauthorizedAccessException
                or NotSupportedException or FileNotFoundException or DirectoryNotFoundException)
            {
                refused = (stamp, leaseId);
                state.VaultUnreadable(e.Message);
                return new(true, $"The vault changed but can't be read ({e.Message}). The broker keeps using the services and secrets it had; fix {vaultPath} or undo the change.", []);
            }
            var reload = state.ReplaceVault(vault);
            if (reload.Refused)
            {
                refused = (stamp, leaseId);
                return new(true, reload.RolledBack is { Count: > 0 } rolledBack
                    ? $"The vault holds older versions of {string.Join(", ", rolledBack)} than this broker already served, as when an older copy is restored. The broker keeps the vault it had; undo the change in {vaultPath}."
                    : $"The vault changed the services of {string.Join(", ", reload.Unapproved)} without your approval. The broker keeps the services it had; undo the change in {vaultPath}.", []);
            }
            loaded = stamp;
            refused = null;
            return new(false, $"Vault reloaded: {vault.Services.Count} service(s), {vault.Secrets.Count} secret(s).", reload.Unleased);
        }
    }
}
