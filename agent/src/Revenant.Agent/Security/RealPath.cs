using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Revenant.Agent.Security;

/// <summary>
/// Where a file or folder really is, once every junction and symbolic link on the way has been followed.
/// Asked of something that is open, so the answer cannot change between looking and writing.
/// </summary>
internal static class RealPath
{
    private const uint ReadAttributes = 0x80;
    private const uint ListFolder = 0x1;
    private const uint OpenExisting = 3;
    private const uint BackupSemantics = 0x0200_0000; // what it takes to open a folder

    public static string Of(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        if (length > buffer.Length)
        {
            buffer = new char[length];
            length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
        }

        if (length == 0 || length > buffer.Length)
        {
            throw new IOException("Windows does not say where this file is", new Win32Exception());
        }

        var path = new string(buffer, 0, (int)length);
        return path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + path[8..]
            : path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..]
            : path;
    }

    /// <summary>Open a folder in a way that keeps it, and every folder it is in, from being renamed or
    /// deleted until it is closed. Files in it can be used by everybody as before.</summary>
    public static SafeFileHandle HoldFolder(string folder) => Open(folder, ListFolder | ReadAttributes, FileShare.ReadWrite);

    /// <summary>Where <paramref name="path"/> leads. Throws when there is nothing.</summary>
    public static string Of(string path)
    {
        using var handle = Open(path, ReadAttributes, FileShare.ReadWrite | FileShare.Delete);
        return Of(handle);
    }

    /// <summary>The same path with its long names, for one that was reported as C:\DOCUME~1.</summary>
    public static string WithLongNames(string path)
    {
        if (!path.Contains('~'))
        {
            return path;
        }

        var buffer = new char[32 * 1024];
        var length = GetLongPathNameW(path, buffer, (uint)buffer.Length);
        return length > 0 && length < buffer.Length ? new string(buffer, 0, (int)length) : path;
    }

    private static SafeFileHandle Open(string path, uint access, FileShare share)
    {
        var handle = CreateFileW(path, access, share, IntPtr.Zero, OpenExisting, BackupSemantics, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = new Win32Exception();
            handle.Dispose();
            throw new IOException($"{error.Message.TrimEnd('.')}: {path}", error);
        }

        return handle;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share, IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, [Out] char[] path, uint size, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetLongPathNameW(string path, [Out] char[] longPath, uint size);
}
