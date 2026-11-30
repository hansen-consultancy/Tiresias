using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Tiresias.AdminTier;
using Tiresias.Decoys;
using Tiresias.Windows;

namespace Tiresias.Admin;

/// <summary>The process on the other end of the pipe, as far as it could be read.</summary>
/// <param name="Caller"><c>null</c> when the caller can't be named: then it is refused.</param>
sealed record PipeClientInfo(AdminCaller? Caller, int? Pid, string? Image, string? Problem);

/// <summary>
/// Names the admin pipe's caller from the pipe and the client process's own token, never from
/// anything the client sends. The process must have existed before the connection was accepted:
/// a client that connects and exits can't hand its process id to another process that took it.
/// </summary>
[SupportedOSPlatform("windows")]
static partial class PipeCallerIdentity
{
    const string ServiceGroupSid = "S-1-5-6";
    static readonly HashSet<string> ServiceAccounts = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

    public static PipeClientInfo Identify(NamedPipeServerStream pipe, DateTime connectedUtc)
    {
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
            return new(null, null, null, "the pipe's client process can't be told");
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid)
            return new(null, (int)pid, null, $"process {pid} can't be opened ({Marshal.GetLastPInvokeError()})");
        // Holding the handle pins the process id; a process created after the connection isn't the client.
        if (!GetProcessTimes(process, out var created, out _, out _, out _) || DateTime.FromFileTimeUtc(created) > connectedUtc)
            return new(null, (int)pid, null, "the client process ended before it could be named");
        var image = Image(process);
        if (!OpenProcessToken(process, TokenQuery | TokenDuplicate, out var token))
            return new(null, (int)pid, image, $"process {pid}'s token can't be opened ({Marshal.GetLastPInvokeError()})");
        using (token)
        {
            try
            {
                return new(Caller(token), (int)pid, image, null);
            }
            catch (Exception e) when (e is Win32Exception or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return new(null, (int)pid, image, $"process {pid}'s token can't be read ({e.GetType().Name})");
            }
        }
    }

    static AdminCaller Caller(SafeAccessTokenHandle token)
    {
        using var identity = new WindowsIdentity(token.DangerousGetHandle());
        var user = identity.User?.Value ?? throw new Win32Exception("The token has no user.");
        var isService = ServiceAccounts.Contains(user) || identity.Groups?.Any(g => g.Value == ServiceGroupSid) == true;
        var session = (int)TokenInt(token, TokenSessionId);
        var isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        var elevated = isAdmin && TokenInt(token, TokenElevation) != 0;
        return new(user, session, WindowsSessionAccount.Find(session)?.Sid, elevated, isService);
    }

    static uint TokenInt(SafeAccessTokenHandle token, int infoClass) =>
        GetTokenInformation(token, infoClass, out var value, sizeof(uint), out _) ? value : throw new Win32Exception(Marshal.GetLastPInvokeError());

    static string? Image(SafeProcessHandle process, uint flags = 0)
    {
        var buffer = new char[1024];
        var size = buffer.Length;
        return QueryFullProcessImageNameW(process, flags, buffer, ref size) ? new string(buffer, 0, size) : null;
    }

    /// <summary>Fingerprints only a live, locally attributed image on a disk volume. The path
    /// block remains effective when the process exits or the file cannot be measured.</summary>
    public static unsafe string? ImageDigest(DecoyHit hit)
    {
        if (hit.Use == DecoyUse.Read || hit.ProcessId is not > 0 || hit.Program is null || !AdminArgs.FullPath(hit.Program))
            return null;
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, (uint)hit.ProcessId.Value);
        if (process.IsInvalid || !GetProcessTimes(process, out var created, out _, out _, out _)
            || DateTime.FromFileTimeUtc(created) > hit.At.UtcDateTime || !string.Equals(Image(process), hit.Program, StringComparison.OrdinalIgnoreCase)
            || Image(process, ProcessNameNative) is not { } native)
            return null;
        const string prefix = @"\Device\HarddiskVolume";
        if (!native.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return null;
        var end = native.IndexOf('\\', prefix.Length, StringComparison.Ordinal);
        if (end <= prefix.Length || native.AsSpan(prefix.Length, end - prefix.Length).ContainsAnyExceptInRange('0', '9'))
            return null;
        // Resolve the kernel-reported volume path in one open. A reparse at any component refuses
        // the measurement, including one inserted after process attribution.
        fixed (char* name = native)
        {
            var length = checked((ushort)(native.Length * sizeof(char)));
            var unicode = new UnicodeString { Length = length, MaximumLength = length, Buffer = name };
            var attributes = new ObjectAttributes
            {
                Length = sizeof(ObjectAttributes), Name = &unicode, Attributes = ObjCaseInsensitive | ObjDontReparse,
            };
            var status = NtOpenFile(out var file, FileReadData | Synchronize, &attributes, out _, FileShareRead,
                FileNonDirectory | FileSynchronousNonAlert);
            using (file)
            {
                if (status < 0 || file.IsInvalid)
                    return null;
                try
                {
                    using var stream = new FileStream(file, FileAccess.Read);
                    return Convert.ToHexString(SHA256.HashData(stream));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    return null;
                }
            }
        }
    }

    static readonly Lazy<string?> ServiceSignerSubject = new(() => MachineTrustedSubject(Environment.ProcessPath));

    /// <summary>Whether the service's image has a signature table; one that can't be read counts as signed.</summary>
    static readonly Lazy<bool> ServiceCarriesSignature = new(() =>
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

    /// <summary>
    /// Whether <paramref name="image"/> is safe to exempt as Tiresias's own binary. Binaries under
    /// <c>%ProgramFiles%\Tiresias</c> are admin-protected; binaries in user-writable folders must
    /// carry a machine-trusted Authenticode signature matching this service's publisher when signed.
    /// </summary>
    public static bool IsTrustedOwnBinary(string image)
    {
        var programFiles = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Tiresias") + '\\';
        if (image.StartsWith(programFiles, StringComparison.OrdinalIgnoreCase))
            return true;
        if (ServiceSignerSubject.Value is not { } expected)
            return !ServiceCarriesSignature.Value; // an unsigned local build; a signed one that fails to verify trusts nothing
        return string.Equals(MachineTrustedSubject(image), expected, StringComparison.Ordinal);
    }

    static unsafe string? MachineTrustedSubject(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
            return null;
        try
        {
            using var file = CreateFileW(path, FileReadData | Synchronize, FileShareRead, IntPtr.Zero, OpenExisting,
                FileFlagOpenReparsePoint, IntPtr.Zero);
            if (file.IsInvalid)
                return null;
            var fileInfo = new WinTrustFileInfo { StructSize = (uint)sizeof(WinTrustFileInfo), File = file.DangerousGetHandle() };
            fixed (char* name = path)
            {
                fileInfo.FilePath = (nint)name;
                var data = new WinTrustData
                {
                    StructSize = (uint)sizeof(WinTrustData),
                    UiChoice = 2,
                    RevocationChecks = 0,
                    UnionChoice = 1,
                    File = (nint)(&fileInfo),
                    StateAction = 1,
                    ProvFlags = 0x1000, // WTD_CACHE_ONLY_URL_RETRIEVAL
                };
                var action = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
                var status = WinVerifyTrust(0, ref action, ref data);
                string? subject = null;
                try
                {
                    if (status == 0)
                        subject = ExtractTrustedSubject(data.StateData);
                }
                finally
                {
                    data.StateAction = 2;
                    _ = WinVerifyTrust(0, ref action, ref data);
                }
                return subject;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return null;
        }
    }

    static unsafe string? ExtractTrustedSubject(nint state)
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
            ? leaf.Subject : null;
    }

    const uint OpenExisting = 3;
    const uint FileFlagOpenReparsePoint = 0x00200000;

    [StructLayout(LayoutKind.Sequential)]
    struct WinTrustFileInfo { public uint StructSize; public nint FilePath, File, KnownSubject; }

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

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WinVerifyTrust(nint hwnd, ref Guid action, ref WinTrustData data);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint WTHelperProvDataFromStateData(nint state);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial ProviderSigner* WTHelperGetProvSignerFromChain(nint provider, uint index, int counterSigner, uint counterIndex);

    [LibraryImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial ProviderCertificate* WTHelperGetProvCertFromChain(ProviderSigner* signer, uint index);

    const uint ProcessNameNative = 1;
    const uint ObjCaseInsensitive = 0x40, ObjDontReparse = 0x1000;
    const uint FileReadData = 1, Synchronize = 0x100000, FileShareRead = 1;
    const uint FileNonDirectory = 0x40, FileSynchronousNonAlert = 0x20;

    [StructLayout(LayoutKind.Sequential)]
    unsafe struct UnicodeString { public ushort Length, MaximumLength; public char* Buffer; }

    [StructLayout(LayoutKind.Sequential)]
    unsafe struct ObjectAttributes
    {
        public int Length;
        public nint RootDirectory;
        public UnicodeString* Name;
        public uint Attributes;
        public nint SecurityDescriptor, SecurityQos;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IoStatus { public nint Status; public nuint Information; }

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtOpenFile(out SafeFileHandle handle, uint access, ObjectAttributes* attributes,
        out IoStatus io, uint share, uint options);

    const uint ProcessQueryLimitedInformation = 0x1000;
    const uint TokenQuery = 0x0008;
    const uint TokenDuplicate = 0x0002;
    const int TokenSessionId = 12;
    const int TokenElevation = 20;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int size);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, out uint info, int length, out int returned);

}
