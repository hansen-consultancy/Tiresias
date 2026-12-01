using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Tiresias.AdminTier;
using Tiresias.Decoys;
using Tiresias.Protocol;

namespace Tiresias.Protocol
{
    public sealed record AdminRequest(int Version, string Op, JsonObject? Args = null);

    public enum AdminStatus
    {
        Ok,
        Refused,
        Error,
    }

    public sealed record AdminReply(AdminStatus Status, JsonObject? Result = null, string? Message = null)
    {
        public T? ResultAs<T>() where T : class =>
            Status == AdminStatus.Ok && Result is not null
                ? JsonSerializer.Deserialize(Result, AdminWire.TypeInfo<T>())
                : null;
    }

    public static class AdminOps
    {
        public const string Status = "status";
        public const string EventsWait = "events.wait";
        public const string EventsHistory = "events.history";
        public const string EventsReview = "events.review";
        public const string BlocksCheck = "blocks.check";
        public const string BlocksList = "blocks.list";
        public const string BlocksUnblock = "blocks.unblock";
        public const string DecoysAdopt = "decoys.adopt";
        public const string DecoysStatus = "decoys.status";
        public const string Freeze = "freeze";
        public const string Thaw = "thaw";
        public const string DecoysRelease = "decoys.release";
        public const string DecoysReleaseCommit = "decoys.release.commit";
        public const string LastRun = "lastrun";
        public const string Teardown = "teardown";
    }

    public static class AdminWire
    {
        public const string PipeName = "tiresias.admin";
        public const int ProtocolVersion = 2;
        public const string ServiceName = "TiresiasAdmin";
        public const int MaxMessageBytes = 1 << 20;
        public const int MaxWaitSeconds = 30;

        internal static JsonTypeInfo<T> TypeInfo<T>() =>
            (JsonTypeInfo<T>)(AdminHelperJson.Default.GetTypeInfo(typeof(T))
                ?? throw new NotSupportedException($"No AOT JSON metadata for {typeof(T).Name}."));

        public static async Task WriteAsync(Stream stream, AdminRequest message, CancellationToken ct)
        {
            var body = JsonSerializer.SerializeToUtf8Bytes(message, AdminHelperJson.Default.AdminRequest);
            var header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
            await stream.WriteAsync(header, ct).ConfigureAwait(false);
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }

        public static async Task<AdminReply> ReadReplyAsync(Stream stream, CancellationToken ct)
        {
            var header = new byte[4];
            await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
            var length = BinaryPrimitives.ReadInt32LittleEndian(header);
            if (length <= 0 || length > MaxMessageBytes)
                throw new InvalidDataException($"Admin message of {length} bytes is out of range.");
            using var body = new MemoryStream(Math.Min(length, 4096));
            var chunk = new byte[Math.Min(length, 8192)];
            var remaining = length;
            while (remaining > 0)
            {
                var read = await stream.ReadAsync(chunk.AsMemory(0, Math.Min(remaining, chunk.Length)), ct).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException();
                body.Write(chunk, 0, read);
                remaining -= read;
            }
            return JsonSerializer.Deserialize(body.GetBuffer().AsSpan(0, (int)body.Length), AdminHelperJson.Default.AdminReply)
                ?? throw new InvalidDataException("Empty admin message.");
        }
    }

    [JsonSourceGenerationOptions(JsonSerializerDefaults.Web, UseStringEnumConverter = true)]
    [JsonSerializable(typeof(AdminRequest))]
    [JsonSerializable(typeof(AdminReply))]
    [JsonSerializable(typeof(AdminDecoysStatus))]
    [JsonSerializable(typeof(AdminDecoysRelease))]
    [JsonSerializable(typeof(AdminEvents))]
    [JsonSerializable(typeof(AdminEvent))]
    [JsonSerializable(typeof(DecoyHit))]
    [JsonSerializable(typeof(DecoySet))]
    [JsonSerializable(typeof(DecoyValues))]
    [JsonSerializable(typeof(PlacedDecoy))]
    [JsonSerializable(typeof(JsonObject))]
    [JsonSerializable(typeof(JsonNode))]
    internal sealed partial class AdminHelperJson : JsonSerializerContext;
}

namespace Tiresias.Agent
{
    internal static class AdminClient
    {
        static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(2);
        static readonly TimeSpan ReplyTimeout = TimeSpan.FromSeconds(5);

        public static bool? ServiceInstalled()
        {
            try
            {
                return AdminService.Query().Exists;
            }
            catch (Exception e) when (e is Win32Exception or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return null;
            }
        }

        public static async Task<AdminReply?> SendAsync(string op, JsonObject? args = null, TimeSpan? reply = null, CancellationToken ct = default)
        {
            AdminService.State service;
            try
            {
                service = AdminService.Query();
            }
            catch (Win32Exception)
            {
                return null;
            }
            if (!service.Running)
                return null;
            await using var pipe = new NamedPipeClientStream(".", AdminWire.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(ConnectTimeout + (reply ?? ReplyTimeout));
            try
            {
                await pipe.ConnectAsync(ConnectTimeout, timeout.Token);
                if (!ServicePipeIdentity.Matches(pipe, service.ProcessId))
                    return null;
                if (AdminService.Query().ProcessId != service.ProcessId)
                    throw new IOException("The admin service restarted while connecting.");
                await AdminWire.WriteAsync(pipe, new(AdminWire.ProtocolVersion, op, args), timeout.Token);
                return await AdminWire.ReadReplyAsync(pipe, timeout.Token);
            }
            catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException
                or Win32Exception or InvalidDataException or JsonException)
            {
                return null;
            }
        }
    }

    internal static unsafe partial class RecoveryHelperImage
    {
        static readonly Lazy<(string Thumbprint, string Subject)?> CurrentIdentity = new(() => TryVerifiedIdentity(Environment.ProcessPath));

        public static (string Thumbprint, string Subject)? CurrentProcessSigner => CurrentIdentity.Value;

        /// <summary>A local build with no Authenticode signature at all, as <c>Tiresias.Agent</c>'s copy decides it.</summary>
        public static bool UnsignedBuild => CurrentProcessSigner is null && !CarriesSignature.Value;

        static readonly Lazy<bool> CarriesSignature = new(() =>
        {
            if (Environment.ProcessPath is not { Length: > 0 } path)
                return true;
            try
            {
                using var stream = File.OpenRead(path);
                using var image = new System.Reflection.PortableExecutable.PEReader(stream);
                return image.PEHeaders.PEHeader is not { CertificateTableDirectory.Size: 0 };
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or BadImageFormatException)
            {
                return true;
            }
        });

        internal static (string Thumbprint, string Subject)? TryVerifiedIdentity(string? path)
        {
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                return null;
            try
            {
                using var source = SourceHandle.Open(path, directory: false);
                return source.Attributes.HasFlag(FileAttributes.ReparsePoint) || source.Attributes.HasFlag(FileAttributes.Directory)
                    ? null
                    : TryVerifiedIdentity(path, source.Handle.DangerousGetHandle());
            }
            catch (Exception e) when (e is Win32Exception or IOException or UnauthorizedAccessException or CryptographicException)
            {
                return null;
            }
        }

        internal static (string Thumbprint, string Subject)? TryVerifiedIdentity(string path, nint fileHandle)
        {
            var settings = new SignatureSettings { Size = (uint)sizeof(SignatureSettings), Flags = 1 };
            fixed (char* file = path)
            {
                var info = new WinTrustFileInfo { StructSize = (uint)sizeof(WinTrustFileInfo), FilePath = (nint)file, File = fileHandle };
                var data = new WinTrustData
                {
                    StructSize = (uint)sizeof(WinTrustData),
                    UiChoice = 2,
                    RevocationChecks = 0,
                    UnionChoice = 1,
                    File = (nint)(&info),
                    StateAction = 1,
                    ProvFlags = 0x1000,
                    SignatureSettings = (nint)(&settings),
                };
                var action = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
                var status = WinVerifyTrust(0, ref action, ref data);
                (string Thumbprint, string Subject)? identity = null;
                try
                {
                    if (status == 0)
                        identity = MachineTrustedIdentity(data.StateData);
                }
                finally
                {
                    data.StateAction = 2;
                    _ = WinVerifyTrust(0, ref action, ref data);
                }
                return identity;
            }
        }

        static (string Thumbprint, string Subject)? MachineTrustedIdentity(nint state)
        {
            var provider = WTHelperProvDataFromStateData(state);
            var signer = provider == 0 ? null : WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if (signer == null || signer->CertificateCount is < 2 or > 32)
                return null;
            var first = WTHelperGetProvCertFromChain(signer, 0);
            var last = WTHelperGetProvCertFromChain(signer, signer->CertificateCount - 1);
            if (first == null || last == null || first->Context == 0 || last->Context == 0)
                return null;
            using var leaf = new X509Certificate2(first->Context);
            using var root = new X509Certificate2(last->Context);
            if (leaf.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData))
                return null;
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            return store.Certificates.FindByThumbprint(HashAlgorithmName.SHA256, root.GetCertHash(HashAlgorithmName.SHA256)).Count != 0
                ? (leaf.GetCertHashString(HashAlgorithmName.SHA256), leaf.Subject) : null;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WinTrustFileInfo { public uint StructSize; public nint FilePath, File, KnownSubject; }

        [StructLayout(LayoutKind.Sequential)]
        // WINTRUST_SIGNATURE_SETTINGS. Without dwVerifiedSigIndex the struct is too short, and WinVerifyTrust
        // succeeds with no signer to read: a signed helper then refused its own signature (0.7.0).
        struct SignatureSettings { public uint Size, Index, Flags, SecondarySignatures, VerifiedIndex; public nint CryptoPolicy; }

        [StructLayout(LayoutKind.Sequential)]
        struct WinTrustData
        {
            public uint StructSize;
            public nint PolicyCallbackData, SipClientData;
            public uint UiChoice, RevocationChecks, UnionChoice;
            public nint File;
            public uint StateAction;
            public nint StateData, UrlReference;
            public uint ProvFlags, UiContext;
            public nint SignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct ProviderSigner { public uint Size, VerifyTimeLow, VerifyTimeHigh, CertificateCount; }

        [StructLayout(LayoutKind.Sequential)]
        struct ProviderCertificate { public uint Size; public nint Context; }

        [LibraryImport("wintrust.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int WinVerifyTrust(nint hwnd, ref Guid action, ref WinTrustData data);

        [LibraryImport("wintrust.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint WTHelperProvDataFromStateData(nint state);

        [LibraryImport("wintrust.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial ProviderSigner* WTHelperGetProvSignerFromChain(nint provider, uint index, int counterSigner, uint counterIndex);

        [LibraryImport("wintrust.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial ProviderCertificate* WTHelperGetProvCertFromChain(ProviderSigner* signer, uint index);
    }
}
