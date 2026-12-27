using System.Security.Cryptography;
using System.Text.Json;
using NSec.Cryptography;

namespace Tiresias.Agent;

/// <summary>The broker this Keyring talks to, pinned at enrolment. Every lease offer must verify against <see cref="IdentityKey"/>.</summary>
public sealed record BrokerPin(Uri Url, string IdentityKey);

/// <summary>Local settings. <see cref="RecoveryPublicKey"/> is a legacy migration hint.</summary>
public sealed record KeyringSettings(string DeviceId, string VaultPath, string? RecoveryPublicKey);

/// <summary>
/// Everything the Keyring keeps on disk, under <c>%LOCALAPPDATA%\Tiresias</c>. None of it is a
/// secret value: the device key is DPAPI-protected to the user's account, the rest is public or a pin.
/// Per-tenant state (pin, vault path, lease, trust-chain head) follows the tenant picked by
/// <see cref="Use"/>; a Keyring enrolled the old way, with <c>broker.json</c>, is one tenant named
/// <c>default</c>.
/// </summary>
public static class KeyringStore
{
    static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    static readonly byte[] DeviceKeyEntropy = "tiresias/v1/device-key"u8.ToArray();

    public static string Directory => Path.Combine(UserMachine.Folder(Environment.SpecialFolder.LocalApplicationData), "Tiresias");

    public const string DefaultTenant = "default";

    static string? selected;

    static string BrokerPath => Path.Combine(Directory, "broker.json");
    static string TenantsPath => Path.Combine(Directory, "tenants.json");
    static string SettingsPath => Path.Combine(Directory, "keyring.json");
    static string LeasePath => TenantFile("lease");
    static string ChainHeadPath => TenantFile("chain-head");

    /// <summary>The selected tenant's <c>{stem}.json</c> beside the vault: <c>{stem}-{tenant}.json</c> for any but the default tenant.</summary>
    internal static string TenantFile(string stem) => Path.Combine(Directory, selected is null or DefaultTenant ? $"{stem}.json" : $"{stem}-{selected}.json");
    static string DeviceKeyPath => Path.Combine(Directory, "device.key");

    public static string DefaultVaultPath => Path.Combine(Directory, "vault.json");

    public static bool HasDeviceKey => File.Exists(DeviceKeyPath);

    /// <summary>Every tenant, from <c>tenants.json</c>, or the legacy single broker as <c>default</c>.</summary>
    public static IReadOnlyList<TenantConfig> Tenants =>
        Read<TenantConfig[]>(TenantsPath)
        ?? (Read<BrokerPin>(BrokerPath) is { } legacy ? [new(DefaultTenant, legacy.Url, legacy.IdentityKey, StoredSettings.VaultPath)] : []);

    /// <summary>Makes <paramref name="tenant"/> the one every per-tenant property refers to for the rest of the process.</summary>
    public static void Use(string tenant) => selected = tenant;

    public static TenantConfig? Tenant => Tenants.FirstOrDefault(t => t.Name == (selected ?? DefaultTenant)) ?? (selected is null && Tenants.Count == 1 ? Tenants[0] : null);

    public static BrokerPin? Broker => Tenant is { } t ? new(t.Url, t.IdentityKey) : null;

    /// <summary>Adds or replaces a tenant, moving a legacy <c>broker.json</c> into <c>tenants.json</c> on the way.</summary>
    public static void Enroll(TenantConfig tenant)
    {
        Write(TenantsPath, Tenants.Where(t => t.Name != tenant.Name).Append(tenant).ToArray());
        File.Delete(BrokerPath);
    }

    /// <summary>Device-wide settings, with the selected tenant's vault path.</summary>
    public static KeyringSettings Settings
    {
        get => Tenant is { } t ? StoredSettings with { VaultPath = t.VaultPath } : StoredSettings;
        set => Write(SettingsPath, value);
    }

    static KeyringSettings StoredSettings =>
        Read<KeyringSettings>(SettingsPath) ?? new(Environment.MachineName.ToLowerInvariant(), DefaultVaultPath, null);

    internal static string DeviceVaultPath => StoredSettings.VaultPath;

    /// <summary>The trust-chain head this Keyring last accepted from the selected tenant's broker; a broker answering with an older one is rolling back.</summary>
    public static Trust.ChainHead? ChainHead
    {
        get => Read<Trust.ChainHead>(ChainHeadPath);
        set => Write(ChainHeadPath, value);
    }

    public static OpenLease? Lease
    {
        get => Read<OpenLease>(LeasePath);
        set => Write(LeasePath, value);
    }

    public static BrokerPin RequireBroker() =>
        Broker ?? throw new InvalidOperationException("Not enrolled. Run: tir enroll --broker <url> --broker-key <base64>");

    /// <summary>The device's public key as base64 raw Ed25519, for a broker's <c>Devices</c> list. Creates the key on first use.</summary>
    public static string DevicePublicKey()
    {
        using var key = LoadOrCreateDeviceKey();
        return Convert.ToBase64String(key.PublicKey.Export(KeyBlobFormat.RawPublicKey));
    }

    /// <summary>Throws when <paramref name="base64"/> isn't a raw Ed25519 public key.</summary>
    public static void ValidateBrokerKey(string base64) =>
        PublicKey.Import(SignatureAlgorithm.Ed25519, Convert.FromBase64String(base64), KeyBlobFormat.RawPublicKey);

    /// <summary>The device's Ed25519 signing key, created on first use and stored DPAPI-protected (CurrentUser).</summary>
    public static Key LoadOrCreateDeviceKey()
    {
        var algorithm = SignatureAlgorithm.Ed25519;
        if (File.Exists(DeviceKeyPath))
        {
            var raw = ProtectedData.Unprotect(File.ReadAllBytes(DeviceKeyPath), DeviceKeyEntropy, DataProtectionScope.CurrentUser);
            try
            {
                return Key.Import(algorithm, raw, KeyBlobFormat.RawPrivateKey);
            }
            finally
            {
                Array.Clear(raw);
            }
        }

        var key = Key.Create(algorithm, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        var created = key.Export(KeyBlobFormat.RawPrivateKey);
        try
        {
            System.IO.Directory.CreateDirectory(Directory);
            File.WriteAllBytes(DeviceKeyPath, ProtectedData.Protect(created, DeviceKeyEntropy, DataProtectionScope.CurrentUser));
        }
        finally
        {
            Array.Clear(created);
        }
        return key;
    }

    static T? Read<T>(string path) where T : class =>
        RetryIo(() =>
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                return JsonSerializer.Deserialize<T>(stream, Json);
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                return null;
            }
        });

    static void Write<T>(string path, T? value) where T : class
    {
        if (value is null)
        {
            RetryIo(() => { File.Delete(path); return true; });
            return;
        }
        System.IO.Directory.CreateDirectory(Directory);
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(value, Json));
        try
        {
            RetryIo(() => { File.Move(temp, path, overwrite: true); return true; });
        }
        finally
        {
            if (File.Exists(temp))
                try { File.Delete(temp); } catch (IOException) { }
        }
    }

    static T RetryIo<T>(Func<T> action)
    {
        ReadOnlySpan<int> delaysMs = [25, 75, 150, 300, 600];
        for (var i = 0; ; i++)
        {
            try
            {
                return action();
            }
            catch (IOException) when (i < delaysMs.Length)
            {
                Thread.Sleep(delaysMs[i]);
            }
        }
    }
}
