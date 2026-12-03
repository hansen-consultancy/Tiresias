using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Tiresias.Agent;

/// <summary>
/// The one place a SQL login's password leaves the process: the Windows clipboard, marked to stay
/// out of clipboard history, cloud sync and clipboard monitors, and cleared after a hold time only
/// if nothing replaced it since. Plain Win32, so <c>tir</c> (no WPF, no message loop) and the app
/// share it.
/// </summary>
static partial class SsmsClipboard
{
    /// <summary>Puts <paramref name="text"/> on the clipboard and starts the clear.</summary>
    /// <returns>Completes once the clipboard was compare-and-cleared: after <paramref name="hold"/>, or at once on cancel.</returns>
    /// <exception cref="Win32Exception">The clipboard stayed busy or refused the data.</exception>
    public static Task Copy(string text, TimeSpan hold, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
            return Task.CompletedTask;
        var sequence = Put(text);
        Volatile.Write(ref pending, sequence);
        return ClearLaterAsync(sequence, hold, ct);
    }

    /// <summary>
    /// Clears what <see cref="Copy"/> last put there, if the clipboard still holds it, on the calling
    /// thread before returning: for a lock, suspend, quit or console close that cannot wait for the
    /// hold's continuation to be scheduled.
    /// </summary>
    public static void ClearNow()
    {
        if (Interlocked.Exchange(ref pending, None) is var sequence and not None)
            ClearIfUnchanged((uint)sequence);
    }

    const long None = -1;
    static long pending = None;

    /// <summary>Clear only what this put there: a changed sequence number means the user copied something since.</summary>
    internal static bool ShouldClear(uint sequenceAtPut, uint sequenceNow) => sequenceAtPut == sequenceNow;

    static async Task ClearLaterAsync(uint sequence, TimeSpan hold, CancellationToken ct)
    {
        try
        {
            // Off the caller's context: a lock or suspend cancels from another thread, and the clear
            // must run there and then, not wait for the app's dispatcher.
            await Task.Delay(hold, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        Interlocked.CompareExchange(ref pending, None, sequence);
        ClearIfUnchanged(sequence);
    }

    internal static uint Put(string text)
    {
        // Registered before opening: a failure here must not leave a half-written clipboard behind.
        var formats = new[] { "ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard" }
            .Select(RegisterClipboardFormatW).ToArray();
        if (formats.Contains(0u))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        OpenWithRetry(TimeSpan.FromMilliseconds(500));
        try
        {
            if (!EmptyClipboard())
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            // The exclusions go first and the text last, so the text is never there without them.
            var zero = BitConverter.GetBytes(0);
            foreach (var format in formats)
                SetData(format, zero);
            SetText(text);
        }
        catch
        {
            EmptyClipboard();
            throw;
        }
        finally
        {
            CloseClipboard();
        }
        // Read after closing: the number may still move as the clipboard closes. Anything another
        // program puts there between the close and this read would only be cleared early, not leak.
        return GetClipboardSequenceNumber();
    }

    internal static void ClearIfUnchanged(uint sequence)
    {
        // Longer than Put's wait: giving up here leaves the password behind. Stops early once
        // something else replaced it.
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (ShouldClear(sequence, GetClipboardSequenceNumber()))
        {
            if (OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    if (!ShouldClear(sequence, GetClipboardSequenceNumber()) || EmptyClipboard())
                        return;
                }
                finally
                {
                    CloseClipboard();
                }
            }
            if (DateTime.UtcNow >= deadline)
                return;
            Thread.Sleep(50);
        }
    }

    /// <summary>Another program may hold the clipboard for a moment, as clipboard managers do after every change.</summary>
    static void OpenWithRetry(TimeSpan wait)
    {
        var deadline = DateTime.UtcNow + wait;
        while (!OpenClipboard(IntPtr.Zero))
        {
            if (DateTime.UtcNow >= deadline)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            Thread.Sleep(50);
        }
    }

    static void SetText(string text)
    {
        var chars = new char[text.Length + 1];
        text.CopyTo(0, chars, 0, text.Length);
        var bytes = new byte[chars.Length * sizeof(char)];
        try
        {
            Buffer.BlockCopy(chars, 0, bytes, 0, bytes.Length);
            SetData(CfUnicodeText, bytes);
        }
        finally
        {
            Array.Clear(chars);
            Array.Clear(bytes);
        }
    }

    /// <summary>Hands the clipboard a movable HGLOBAL holding <paramref name="data"/>; on success the clipboard owns it.</summary>
    static void SetData(uint format, byte[] data)
    {
        if (format == 0)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        var memory = GlobalAlloc(GmemMoveable, (nuint)data.Length);
        if (memory == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            var target = GlobalLock(memory);
            if (target == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                Marshal.Copy(data, 0, target, data.Length);
            }
            finally
            {
                GlobalUnlock(memory);
            }
            if (SetClipboardData(format, memory) == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            memory = IntPtr.Zero;
        }
        finally
        {
            if (memory != IntPtr.Zero)
                GlobalFree(memory);
        }
    }

    const uint CfUnicodeText = 13;
    const uint GmemMoveable = 0x0002;

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(IntPtr owner);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial IntPtr SetClipboardData(uint format, IntPtr memory);

    [LibraryImport("user32.dll")]
    private static partial uint GetClipboardSequenceNumber();

    [LibraryImport("user32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalAlloc(uint flags, nuint bytes);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalLock(IntPtr memory);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(IntPtr memory);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalFree(IntPtr memory);
}
