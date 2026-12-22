using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

/// <summary>
/// Moves files so that a power failure can't undo it. On Linux, a file's name is part of its folder, and the folder has
/// to be written to the disk as well. Otherwise a file with encrypted values could survive without its key.
/// </summary>
internal static class Disk
{
    /// <summary>Lets a test see what is in place when a folder's names are on the disk: fsync, or MoveFileEx, succeeded.</summary>
    internal static Action<string>? FlushedHook { get; set; }

    /// <summary>Lets a test give the error number that the fsync of a folder reports; zero for the real fsync.</summary>
    internal static Func<string, int>? ErrorHook { get; set; }

    /// <summary>Lets a test see that everything was written to the disk at once.</summary>
    internal static Action? SyncedHook { get; set; }

    /// <summary>Lets a test act right before a new file is put in place, when the name was free a moment ago.</summary>
    internal static Action<string>? BeforeNewNameHook { get; set; }

    /// <summary>Lets a test act right after a new file was created, before its rights are set.</summary>
    internal static Action<string>? CreatedHook { get; set; }

    /// <summary>Lets a test act between the check that a file is no link and the change of its rights.</summary>
    internal static Action<string>? BeforeRightsHook { get; set; }

    private const int IoError = 5; // The one number that means the disk reported an error.
    private const int ReadOnlyFileSystem = 30;

    /// <summary>The folder of a file, given by its full path.</summary>
    public static string FolderOf(string path) =>
        Path.GetDirectoryName(path) ?? throw new UnreachableException("The full path of a file always has a folder.");

    /// <summary>
    /// Linux only. Opens what has this name and never goes through a link there, also not to create the file, which
    /// <paramref name="createAs"/> asks for. It doesn't wait for the other end of a FIFO. Null, with the error number, when
    /// it can't.
    /// </summary>
    public static SafeFileHandle? OpenNotLink(string path, UnixFileMode? createAs, out int error)
    {
        const int create = 0x40, nonBlocking = 0x800, closeOnExec = 0x80000; // Reading is 0.
        // The one flag here whose number differs between processors.
        int noLink = RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Armv6 or Architecture.Arm64 or Architecture.Ppc64le
            ? 0x8000
            : 0x20000;
        int flags = noLink | nonBlocking | closeOnExec | (createAs is null ? 0 : create);
        int file = Repeat(() => Open(path, flags, (int)(createAs ?? UnixFileMode.None)));
        error = file < 0 ? Marshal.GetLastPInvokeError() : 0;
        return file < 0 ? null : new SafeFileHandle(file, ownsHandle: true);
    }

    /// <summary>Linux only. The file with this name, to change its rights; a link there is an error.</summary>
    public static SafeFileHandle OpenNotLink(string path)
    {
        if (OpenNotLink(path, createAs: null, out int error) is { } file)
            return file;
        throw CannotOpen(path, error);
    }

    /// <summary>What <see cref="OpenNotLink(string, UnixFileMode?, out int)"/> failed with, as an exception.</summary>
    public static Exception CannotOpen(string path, int error)
    {
        const int notPermitted = 1, accessDenied = 13;
        var cause = new Win32Exception(error);
        string message = $"'{path}' couldn't be opened: {cause.Message}";
        return error is notPermitted or accessDenied ? new UnauthorizedAccessException(message, cause) : new IOException(message, cause);
    }

    /// <summary>
    /// Moves a file within its folder. On Windows it returns when the disk has the new name; elsewhere the caller flushes
    /// the folder.
    /// </summary>
    public static void Move(string source, string target, bool overwrite)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.Move(source, target, overwrite);
            return;
        }

        const uint replaceExisting = 0x1;
        const uint writeThrough = 0x8;
        if (!MoveFileEx(LongPath(source), LongPath(target), writeThrough | (overwrite ? replaceExisting : 0)))
        {
            var cause = new Win32Exception(Marshal.GetLastPInvokeError());
            const int accessDenied = 5;
            string message = $"'{target}' couldn't be put in place: {cause.Message}";
            throw cause.NativeErrorCode == accessDenied ? new UnauthorizedAccessException(message, cause) : new IOException(message, cause);
        }

        FlushedHook?.Invoke(FolderOf(target));
    }

    /// <summary>
    /// Moves a new file to a name only if nothing has that name, and says whether it did. On Linux, File.Move only looks
    /// first and then renames, so of two processes both could be first, and one would replace the other's file. A hard
    /// link can't replace anything.
    /// </summary>
    public static bool MoveIfFree(string source, string target)
    {
        BeforeNewNameHook?.Invoke(target);
        if (OperatingSystem.IsLinux())
        {
            if (Link(source, target) == 0)
            {
                File.Delete(source); // Before the folder is flushed, so that the disk gets one name for the file.
                return true;
            }

            int error = Marshal.GetLastPInvokeError();
            const int notPermitted = 1, accessDenied = 13, exists = 17, notImplemented = 38, notSupported = 95;
            if (error == exists)
                return false;
            if (error is not (notPermitted or notImplemented or notSupported))
            {
                var cause = new Win32Exception(error);
                string message = $"'{target}' couldn't be put in place: {cause.Message}";
                throw error == accessDenied ? new UnauthorizedAccessException(message, cause) : new IOException(message, cause);
            }

            // This file system has no hard links, as FAT and some network mounts don't. The move below only looks first
            // and then renames, so here two processes can still both be first.
        }

        try
        {
            Move(source, target, overwrite: false);
            return true;
        }
        // UGG override: UGG3106
        // Guard: answers that the name is taken.
        // From: a move that fails because another process put a file there first.
        // Not fixed there: the other process is free to create it.
        // Proof: PromiseTests.ANewFileGoesOnlyWhereTheNameIsFree
        // Trace: the caller uses the file that is there.
        catch (IOException) when (File.Exists(source) && File.Exists(target))
        {
            return false;
        }
    }

    /// <summary>
    /// For a folder that holds a name this process has just created. Returns when the disk has its names: where the folder
    /// can't be flushed alone, everything is written to the disk.
    /// </summary>
    public static void FlushNew(string folder)
    {
        if (OperatingSystem.IsWindows())
            return;
        int error = TryFlush(folder, out _);
        ThrowIfTheDiskFailed(folder, error);
        if (error is not (0 or ReadOnlyFileSystem))
        {
            Sync();
            SyncedHook?.Invoke();
        }
    }

    /// <summary>For a folder that holds a file which was there before. Only an error of the disk is one.</summary>
    public static void FlushExisting(string folder)
    {
        if (!OperatingSystem.IsWindows())
            ThrowIfTheDiskFailed(folder, TryFlush(folder, out _));
    }

    /// <summary>
    /// Flushes the folders above a path, up to one that can't be opened. .NET, or a process that stopped, may have created
    /// them. Every error is ignored, so that a folder which was there before never stops a start.
    /// </summary>
    public static void FlushAbove(string path)
    {
        // UGG override: UGG3105
        // Guard: leaves Windows out, where folders are not flushed.
        // From: the operating system that the program runs on.
        // Not fixed there: it is a property of the platform.
        // Proof: WindowsKeyTests.TheFoldersAboveAPathAreNotFlushedOnWindows
        // Trace: none; on Windows the move of a new file writes its name through.
        if (OperatingSystem.IsWindows())
            return;
        while (Path.GetDirectoryName(path) is { } parent)
        {
            _ = TryFlush(parent, out bool opened);
            if (!opened)
                break;
            path = parent;
        }
    }

    private static void ThrowIfTheDiskFailed(string folder, int error)
    {
        if (error == IoError)
            throw new IOException($"The disk reported an error for '{folder}'.");
    }

    /// <summary>Zero, or the error number.</summary>
    private static int TryFlush(string folder, out bool opened)
    {
        // O_CLOEXEC, so that a program the app starts meanwhile doesn't inherit the handle.
        int closeOnExec = OperatingSystem.IsMacOS() ? 0x1000000 : 0x80000;
        int file = Repeat(() => Open(folder, closeOnExec));
        opened = file >= 0;
        if (!opened)
            return Marshal.GetLastPInvokeError();
        try
        {
            int error = ErrorHook?.Invoke(folder) ?? 0;
            if (error == 0 && Repeat(() => FSync(file)) != 0)
                error = Marshal.GetLastPInvokeError();
            if (error == 0)
                FlushedHook?.Invoke(folder);
            return error;
        }
        finally
        {
            _ = Close(file);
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
        // UGG override: UGG7001
        // Why: Windows takes a longer path only in this form.
        return path.Length < 260 || path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path
            : path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..]
            : @"\\?\" + path;
    }

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Open(string path, int flags);

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Open(string path, int flags, int mode);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FSync(int file);

    [DllImport("libc", EntryPoint = "link", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Link(string existing, string added);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int file);

    [DllImport("libc", EntryPoint = "sync")]
    private static extern void Sync();

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source, string target, uint flags);
}
