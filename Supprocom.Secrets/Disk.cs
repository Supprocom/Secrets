using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Supprocom.Secrets;

/// <summary>
/// Moves files so that a power failure can't undo it. On Linux, a file's name is part of its folder, and the folder has
/// to be written to the disk as well. Otherwise a file with encrypted values could survive without its key.
/// </summary>
internal static class Disk
{
    /// <summary>Lets a test see what is in place at the moment a folder's names are on the disk, or fail there.</summary>
    internal static Action<string>? FlushedHook { get; set; }

    /// <summary>Moves a file within its folder, and returns when the disk has its new name.</summary>
    public static void Move(string source, string target, bool overwrite)
    {
        if (OperatingSystem.IsWindows())
        {
            const uint replaceExisting = 0x1;
            const uint writeThrough = 0x8;
            if (!MoveFileEx(LongPath(source), LongPath(target), writeThrough | (overwrite ? replaceExisting : 0)))
            {
                var cause = new Win32Exception(Marshal.GetLastPInvokeError());
                const int accessDenied = 5;
                string message = $"'{target}' couldn't be put in place: {cause.Message}";
                throw cause.NativeErrorCode == accessDenied ? new UnauthorizedAccessException(message, cause) : new IOException(message, cause);
            }

            FlushedHook?.Invoke(Path.GetDirectoryName(target)!);
            return;
        }

        File.Move(source, target, overwrite);
        FlushFolder(Path.GetDirectoryName(target)!);
    }

    /// <summary>Returns when the disk has the names in a folder, and the folder itself in the ones above it.</summary>
    public static void FlushFolderAndParents(string folder)
    {
        FlushFolder(folder);
        while (!OperatingSystem.IsWindows() && Path.GetDirectoryName(folder) is { } parent && TryFlush(parent) == 0)
            folder = parent; // It ends at the root, or at a folder this account can't read and so didn't create.
    }

    private static void FlushFolder(string folder)
    {
        const int ioError = 5;
        const int readOnlyFileSystem = 30;
        if (!OperatingSystem.IsWindows())
        {
            int error = TryFlush(folder);
            if (error == ioError)
                throw new IOException($"The disk reported an error for '{folder}'.");
            if (error is not (0 or readOnlyFileSystem))
                Sync(); // Without the right to read the folder, or on a file system that can't write one alone.
        }

        FlushedHook?.Invoke(folder);
    }

    /// <summary>Zero, or the error number.</summary>
    private static int TryFlush(string folder)
    {
        int file = Repeat(() => Open(folder, 0));
        if (file < 0)
            return Marshal.GetLastPInvokeError();
        try
        {
            return Repeat(() => FSync(file)) == 0 ? 0 : Marshal.GetLastPInvokeError();
        }
        finally
        {
            int error = Marshal.GetLastPInvokeError();
            _ = Close(file);
            Marshal.SetLastPInvokeError(error);
        }
    }

    private static int Repeat(Func<int> call)
    {
        const int interrupted = 4;
        int result;
        do
            result = call();
        while (result < 0 && Marshal.GetLastPInvokeError() == interrupted);
        return result;
    }

    // .NET does the same for its own calls: Windows takes a path of 260 characters or more only in this form.
    private static string LongPath(string path)
    {
        path = Path.GetFullPath(path);
        return path.Length < 260 || path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path
            : path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..]
            : @"\\?\" + path;
    }

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Open(string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FSync(int file);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int file);

    [DllImport("libc", EntryPoint = "sync")]
    private static extern void Sync();

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source, string target, uint flags);
}
