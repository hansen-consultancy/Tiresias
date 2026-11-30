using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Tiresias.Agent;

/// <summary>The process on the other end of a pipe, from the pipe handle itself.</summary>
/// <param name="Image">The kernel-reported image path, or <c>null</c> when Windows can't tell or the process ended before it could be named.</param>
public sealed record PipeClient(int? ProcessId, string? Image);

/// <summary>Who is on the other end of a pipe: the client process's image path, from the pipe handle and kernel process query.</summary>
public static partial class PipeCaller
{
    const uint ProcessQueryLimitedInformation = 0x1000;

    /// <returns>The image path, or <c>null</c> when Windows can't tell.</returns>
    public static string? Identify(NamedPipeServerStream pipe) => Client(pipe).Image;

    public static PipeClient Client(NamedPipeServerStream pipe)
    {
        var connectedUtc = DateTime.UtcNow;
        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid))
            return new(null, null);
        return new((int)pid, Image(pid, connectedUtc));
    }

    static string? Image(uint pid, DateTime connectedUtc)
    {
        using var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process.IsInvalid)
            return null;
        if (!GetProcessTimes(process, out var created, out _, out _, out _) || DateTime.FromFileTimeUtc(created) > connectedUtc)
            return null;
        var buffer = new char[1024];
        var size = buffer.Length;
        return QueryFullProcessImageNameW(process, 0, buffer, ref size) ? new string(buffer, 0, size) : null;
    }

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
}
