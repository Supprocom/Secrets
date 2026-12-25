using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

#pragma warning disable CA1416
/// <summary>
/// An open folder. A name is resolved once: on Linux, what is created, renamed, linked and deleted here stays in this
/// folder, whatever its path leads to by then. Windows and macOS go by the path. Everything that the package does with
/// its files is in this source file, and so is the difference between the platforms.
/// </summary>
internal sealed class SecretFolder : IDisposable
{
    private readonly SafeFileHandle? _handle; // Linux only; null when the folder couldn't be opened.
    private readonly int _openError;

    /// <summary>For messages; the resolved one once a link was followed.</summary>
    public string Path { get; private set; }

    public bool Exists { get; }

    private SecretFolder(string path, SafeFileHandle? handle, int openError, bool exists)
    {
        Path = path;
        _handle = handle;
        _openError = openError;
        Exists = exists;
    }

    /// <summary>The user ID that owns a link itself, given its path and what the system says. The tests replace it.</summary>
    internal static Func<string, uint?, uint?> LinkOwnerOf { get; set; } = (_, owner) => owner;

    /// <summary>Lets a test run as with a C library that has no statx.</summary>
    internal static bool StatxIsMissing { get; set; }

    /// <summary>Lets a test act as on a file system without hard links.</summary>
    internal static bool HardLinksAreMissing { get; set; }

    /// <summary>Lets a test act as on a system where every rename replaces what has the name.</summary>
    internal static bool RenameAlwaysReplaces { get; set; }

    public static SecretFolder Open(string path)
    {
        if (!OperatingSystem.IsLinux())
            return new SecretFolder(path, null, 0, Directory.Exists(path));
        int flags = PathOnly | DirectoryOnly | CloseOnExec;
        int file = Repeat(() => SysOpen(path, flags));
        return file < 0
            ? new SecretFolder(path, null, Marshal.GetLastPInvokeError(), false)
            : new SecretFolder(path, new SafeFileHandle(file, ownsHandle: true), 0, true);
    }

    /// <summary>
    /// The folder and the name of what a path leads to. <paramref name="onLink"/> gets each link on the way: its path, its
    /// owner and the folder that it is in. On Linux the walk goes from open folder to open folder, so that a link can't be
    /// exchanged between the check and the use.
    /// </summary>
    public static (SecretFolder Folder, string Name) Locate(string path, Action<string, uint?, SecretFolder> onLink)
    {
        string name = System.IO.Path.GetFileName(path);
        SecretFolder folder = Open(Disk.FolderOf(path));
        if (!OperatingSystem.IsLinux())
        {
            if (new FileInfo(path) is not { LinkTarget: not null } link)
                return (folder, name);
            onLink(path, null, folder);
            string target = link.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? path;
            folder.Dispose();
            return (Open(Disk.FolderOf(target)), System.IO.Path.GetFileName(target));
        }

        if (!folder.Exists || folder.LinkTarget(name) is null)
            return (folder, name);
        try
        {
            folder.Path = InstallationKeys.RealPath(folder.Path);
            var rest = new Stack<string>([name]);
            for (int links = 0; rest.TryPop(out string? part);)
            {
                if (part == ".")
                    continue;
                if (part != ".." && folder.LinkTarget(part) is { } target)
                {
                    // Linux gives up after 40 links too.
                    if (++links > 40)
                        throw new IOException("Too many links.");
                    string link = System.IO.Path.Combine(folder.Path, part);
                    onLink(link, LinkOwnerOf(link, folder.Status(part)?.Owner), folder);
                    if (System.IO.Path.IsPathRooted(target))
                        folder = folder.Then(Open("/"));
                    string[] parts = target.Split('/', StringSplitOptions.RemoveEmptyEntries);
                    for (int index = parts.Length - 1; index >= 0; index--)
                        rest.Push(parts[index]);
                    continue;
                }

                if (part != ".." && rest.Count == 0)
                    return (folder, part);
                string next = part == ".."
                    ? System.IO.Path.GetDirectoryName(folder.Path) ?? folder.Path
                    : System.IO.Path.Combine(folder.Path, part);
                int file = folder.OpenAt(part, PathOnly | DirectoryOnly | NoLink | CloseOnExec);
                if (file < 0)
                {
                    // Nothing can be there. What is left is only added to the path, for the messages.
                    int error = Marshal.GetLastPInvokeError();
                    string full = System.IO.Path.GetFullPath(System.IO.Path.Combine([next, .. rest]));
                    folder.Dispose();
                    return (new SecretFolder(Disk.FolderOf(full), null, error, false), System.IO.Path.GetFileName(full));
                }

                folder = folder.Then(new SecretFolder(next, new SafeFileHandle(file, ownsHandle: true), 0, true));
            }

            return (folder, ".");
        }
        catch
        {
            folder.Dispose();
            throw;
        }
    }

    private SecretFolder Then(SecretFolder next)
    {
        Dispose();
        return next;
    }

    public void Dispose() => _handle?.Dispose();

    private string Full(string name) => System.IO.Path.Combine(Path, name);

    /// <summary>
    /// What has this name, with a link not followed; null when nothing can be seen there, as File.Exists says. Any other
    /// failure is an error, so that a file which is there is never taken for a missing one. Linux only.
    /// </summary>
    private FileFacts? Status(string name)
    {
        int file = OpenAt(name, PathOnly | NoLink | CloseOnExec);
        if (file < 0)
        {
            int error = _handle is null ? _openError : Marshal.GetLastPInvokeError();
            return NothingThere(error) ? null : throw Failure(Full(name), error);
        }

        using var handle = new SafeFileHandle(file, ownsHandle: true);
        return StatusOf(handle);
    }

    private static bool NothingThere(int error) => error is NoSuchFile or NotAFolder or AccessDenied;

    /// <summary>Whether something other than a folder has this name, a link included.</summary>
    public bool Has(string name) => OperatingSystem.IsLinux()
        ? Status(name) is { } status && status.Type != FolderType
        : File.Exists(Full(name)) || new FileInfo(Full(name)).LinkTarget is not null;

    /// <summary>
    /// The length of what has this name; zero when there is nothing. Without statx it takes opening the file, and one that
    /// can't be opened counts as zero, so that a search by length checks it and doesn't skip it.
    /// </summary>
    public long LengthOf(string name)
    {
        if (!OperatingSystem.IsLinux())
        {
            var info = new FileInfo(Full(name));
            return info.Exists ? info.Length : 0;
        }

        if (Status(name) is not { } status)
            return 0;
        if (status.Size is { } size)
            return size;
        try
        {
            using SecretFile? file = OpenFile(name);
            return file?.Length ?? 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    /// <summary>The rights of a file with this name; null when there is none, and on Windows.</summary>
    public UnixFileMode? ModeOf(string name)
    {
        if (OperatingSystem.IsLinux())
        {
            return Status(name) is { } status && status.Type is not (FolderType or LinkType) ? status.Mode : null;
        }

        return !OperatingSystem.IsWindows() && File.Exists(Full(name)) ? File.GetUnixFileMode(Full(name)) : null;
    }

    /// <summary>Where this name leads, when it is a link; otherwise null.</summary>
    public string? LinkTarget(string name)
    {
        if (!OperatingSystem.IsLinux())
            return new FileInfo(Full(name)).LinkTarget;
        if (_handle is null)
            return null;
        // UGG override: UGG7001
        // Why: Linux takes no path longer than this.
        byte[] buffer = new byte[4096];
        nint length = ReadLinkAt(_handle, name, buffer, buffer.Length);
        return length < 0 ? null : Encoding.UTF8.GetString(buffer, 0, (int)length);
    }

    public uint? Owner => _handle is not null && StatusOf(_handle) is { } status ? status.Owner : null;

    public bool EveryoneCanWrite => OperatingSystem.IsLinux()
        ? _handle is not null && StatusOf(_handle) is { } status && status.Mode.HasFlag(UnixFileMode.OtherWrite)
        : !OperatingSystem.IsWindows() && File.GetUnixFileMode(Path).HasFlag(UnixFileMode.OtherWrite);

    /// <summary>
    /// In a folder that every account can write to, anybody can put a file or a link. The account that owns one is a
    /// stranger there unless it's the app's, root or the folder's owner; only a stranger is returned.
    /// </summary>
    public uint? Stranger(uint? ownerOfAFile) =>
        EveryoneCanWrite && ownerOfAFile is { } id && id != 0 && id != InstalledProviders.EffectiveUser() &&
        Owner is { } holder && id != holder ? id : null;

    /// <summary>The names of the files in this folder.</summary>
    public string[] Names(string pattern)
    {
        // Linux lists the folder that is held, not what its path leads to by now.
        string held = _handle is null ? "" : $"/proc/self/fd/{_handle.DangerousGetHandle()}";
        return [.. Directory.GetFiles(held.Length != 0 && Directory.Exists(held) ? held : Path, pattern).Select(file => System.IO.Path.GetFileName(file))];
    }

    /// <summary>
    /// The file with this name, to be read; null when nothing can be seen there. On Linux a link, a folder, a FIFO or a
    /// socket is an error, and nothing waits for the other end of a FIFO.
    /// </summary>
    public SecretFile? OpenFile(string name)
    {
        string path = Full(name);
        if (!OperatingSystem.IsLinux())
        {
            if (!File.Exists(path))
                return null;
            var options = new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.Read,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan
            };
            return new SecretFile(this, name, path, new FileStream(path, options), status: null);
        }

        if (_handle is null)
            return NothingThere(_openError) ? null : throw Failure(path, _openError);
        int file = OpenAt(name, NoLink | NonBlocking | CloseOnExec); // Reading is 0.
        if (file < 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error is NoSuchFile or NotAFolder || (error is AccessDenied or NotPermitted && Status(name) is null))
                return null;
            throw error == ManyLinks ? new IOException($"'{path}' is a link, not a file.") : Failure(path, error);
        }

        var handle = new SafeFileHandle(file, ownsHandle: true);
        try
        {
            FileFacts? status = StatusOf(handle);
            string notAFile = $"'{path}' is a folder, a pipe or a socket, not a file.";
            if (status?.Type is FolderType or PipeType or SocketType)
                throw new IOException(notAFile);
            // UGG override: UGG7001
            // Why: Linux defines these flags of flock.
            if (Flock(handle, SharedWithoutWaiting) != 0 && Marshal.GetLastPInvokeError() == WouldBlock) // .NET locks a file that it reads in this way too.
                throw new IOException($"Another process is writing '{path}'.");
            var stream = new FileStream(handle, FileAccess.Read);
            // Without statx a pipe shows only in this: it can't seek.
            if (!stream.CanSeek && status?.Type != CharacterDeviceType)
                throw new IOException(notAFile);
            return new SecretFile(this, name, path, stream, status);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens or creates the lock file and takes it for this process alone. <paramref name="busy"/> says that another has
    /// it; <paramref name="failure"/> says why this account couldn't open it.
    /// </summary>
    public IDisposable? OpenLock(string name, UnixFileMode mode, out Exception? failure, out bool busy)
    {
        const int windowsSharingViolation = unchecked((int)0x80070020);
        const int macWouldBlock = 35;
        failure = null;
        busy = false;
        string path = Full(name);
        if (!OperatingSystem.IsLinux())
        {
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.Read, Share = FileShare.None, BufferSize = 1 };
                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = mode;
                return new FileStream(path, options);
            }
            catch (IOException exception) when (
                exception.HResult == windowsSharingViolation ||
                (OperatingSystem.IsMacOS() && exception.HResult == macWouldBlock))
            {
                busy = true;
                return null;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                failure = exception;
                return null;
            }
        }

        // .NET creates a lock file through a link, wherever it leads. Its own lock is this flock, so the two wait for each other.
        int file = CreateAt(name, NoLink | NonBlocking | CloseOnExec, (int)mode);
        if (file < 0)
        {
            failure = Failure(path, _handle is null ? _openError : Marshal.GetLastPInvokeError());
            return null;
        }

        var handle = new SafeFileHandle(file, ownsHandle: true);
        // UGG override: UGG7001
        // Why: Linux defines these flags of flock.
        if (Flock(handle, ExclusiveWithoutWaiting) != 0 && Marshal.GetLastPInvokeError() == WouldBlock)
        {
            handle.Dispose();
            busy = true;
            return null;
        }

        return handle;
    }

    /// <summary>A new empty file that only this account can open, under a name that no file has.</summary>
    public SecretFile CreateTemporary(string prefix)
    {
        string name = $"{prefix}{Guid.NewGuid():N}.tmp";
        string path = Full(name);
        FileStream stream;
        if (OperatingSystem.IsLinux())
        {
            // UGG override: UGG7001
            // Why: a new file is for its owner alone.
            int file = CreateAt(name, WriteOnly | OnlyNew | NoLink | CloseOnExec, (int)OwnerOnly);
            if (file < 0)
                throw Failure(path, _handle is null ? _openError : Marshal.GetLastPInvokeError(), inFolder: true);
            stream = new FileStream(new SafeFileHandle(file, ownsHandle: true), FileAccess.Write);
        }
        else
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = OwnerOnly;
            stream = new FileStream(path, options);
        }

        var temporary = new SecretFile(this, name, path, stream, status: null) { IsTemporary = true };
        try
        {
            Disk.CreatedHook?.Invoke(path);
        }
        catch
        {
            temporary.Dispose();
            throw;
        }

        return temporary;
    }

    /// <summary>Whether this account can create a file here.</summary>
    public bool CanCreateFile()
    {
        string name = $".supprocom-{Guid.NewGuid():N}.tmp";
        if (OperatingSystem.IsLinux())
        {
            // UGG override: UGG7001
            // Why: a new file is for its owner alone.
            int file = CreateAt(name, WriteOnly | OnlyNew | NoLink | CloseOnExec, (int)OwnerOnly);
            if (file < 0)
                return false;
            _ = SysClose(file);
            Delete(name);
            return true;
        }

        // UGG override: UGG3106
        // Why: the failure is the answer that this account cannot create a file here.
        try
        {
            // UGG override: UGG7001
            // Why: nothing is written to the probe file, so it needs no buffer.
            using (new FileStream(Full(name), FileMode.CreateNew, FileAccess.Write, FileShare.None, 0, FileOptions.DeleteOnClose))
                return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// Puts a new file of this folder under a name, in place of what has it. On Windows it returns when the disk has the
    /// new name; elsewhere the caller flushes the folder.
    /// </summary>
    public void Replace(SecretFile temporary, string name)
    {
        temporary.Close();
        if (OperatingSystem.IsLinux())
        {
            SafeFileHandle held = Held(Full(name));
            Check(Full(name), RenameAt(held, temporary.Name, held, name));
        }
        else
            Move(temporary.Path, Full(name), overwrite: true);
        temporary.IsTemporary = false;
    }

    /// <summary>
    /// Puts a new file of this folder under a name only if nothing has that name, and says whether it did. On Linux, an
    /// ordinary rename replaces what has the name, so of two processes both could be first, and one would lose its file. A
    /// hard link can't replace anything, nor can renameat2 where there are no hard links.
    /// </summary>
    public bool AddIfFree(SecretFile temporary, string name)
    {
        temporary.Close();
        string target = Full(name);
        Disk.BeforeNewNameHook?.Invoke(target);
        if (OperatingSystem.IsLinux())
        {
            SafeFileHandle held = Held(target);
            int error = TryLink(held, temporary.Name, name);
            if (error == 0)
                Delete(temporary.Name); // Before the folder is flushed, so that the disk gets one name for the file.
            else if (error is NotPermitted or NotImplemented or NotSupported)
            {
                // This file system has no hard links, as FAT and some network mounts don't.
                error = TryRenameWithoutReplacing(held, temporary.Name, name, target);
                if (error is Invalid or NotImplemented or NotSupported)
                {
                    // It can't do this either. The next rename replaces, so two processes can still both be first here.
                    if (Status(name) is not null)
                        return false;
                    Disk.BeforeRenameHook?.Invoke(target);
                    Check(target, RenameAt(held, temporary.Name, held, name));
                    error = 0;
                }
            }

            if (error == AlreadyExists)
                return false;
            if (error != 0)
                throw Failure(target, error, inFolder: true);
            temporary.IsTemporary = false;
            return true;
        }

        // UGG override: UGG3106
        // Why: the failure is the answer that the name is taken, and the caller then uses the file that is there.
        try
        {
            Move(temporary.Path, target, overwrite: false);
            temporary.IsTemporary = false;
            return true;
        }
        catch (IOException) when (File.Exists(temporary.Path) && File.Exists(target))
        {
            return false;
        }
    }

    // Both give the error number, or zero when it worked.
    private static int TryLink(SafeFileHandle folder, string name, string newName)
    {
        if (HardLinksAreMissing)
            return NotSupported;
        // UGG override: UGG7001
        // Why: zero is linkat without flags.
        return LinkAt(folder, name, folder, newName, 0) == 0 ? 0 : Marshal.GetLastPInvokeError();
    }

    private static int TryRenameWithoutReplacing(SafeFileHandle folder, string name, string newName, string target)
    {
        const uint withoutReplacing = 1;
        if (RenameAlwaysReplaces)
            return NotSupported;
        Disk.BeforeRenameHook?.Invoke(target);
        try
        {
            // UGG override: UGG7001
            // Why: Linux defines this flag of renameat2.
            return RenameAt2(folder, name, folder, newName, withoutReplacing) == 0 ? 0 : Marshal.GetLastPInvokeError();
        }
        catch (EntryPointNotFoundException)
        {
            return NotImplemented; // The C library of this system doesn't have the call.
        }
    }

    /// <summary>Removes a name. That nothing has it is no error.</summary>
    public void Delete(string name)
    {
        if (!OperatingSystem.IsLinux())
        {
            File.Delete(Full(name));
            return;
        }

        // UGG override: UGG7001
        // Why: zero is unlinkat for a file.
        if (UnlinkAt(Held(Full(name)), name, 0) != 0 && Marshal.GetLastPInvokeError() is var error && error != NoSuchFile)
            throw Failure(Full(name), error, inFolder: true);
    }

    /// <summary>
    /// For a folder that holds a name this process has just created. Returns when the disk has its names: where the folder
    /// can't be flushed alone, everything is written to the disk.
    /// </summary>
    public void FlushNew()
    {
        if (OperatingSystem.IsWindows())
            return;
        int error = TryFlush(out _);
        ThrowIfTheDiskFailed(error);
        const int readOnlyFileSystem = 30;
        if (error is not (0 or readOnlyFileSystem))
        {
            Sync();
            Disk.SyncedHook?.Invoke();
        }
    }

    /// <summary>For a folder that holds a file which was there before. Only an error of the disk is one.</summary>
    public void FlushExisting()
    {
        if (!OperatingSystem.IsWindows())
            ThrowIfTheDiskFailed(TryFlush(out _));
    }

    /// <summary>
    /// Flushes the folders above a path, up to one that can't be opened. .NET, or a process that stopped, may have created
    /// them. Every error is ignored, so that a folder which was there before never stops a start.
    /// </summary>
    public static void FlushAbove(string path)
    {
        // UGG override: UGG3105
        // Why: Windows does not flush folders.
        if (OperatingSystem.IsWindows())
            return;
        while (System.IO.Path.GetDirectoryName(path) is { } parent)
        {
            using SecretFolder folder = Open(parent);
            _ = folder.TryFlush(out bool opened);
            if (!opened)
                break;
            path = parent;
        }
    }

    private void ThrowIfTheDiskFailed(int error)
    {
        const int ioError = 5; // The one number that means the disk reported an error.
        if (error == ioError)
            throw new IOException($"The disk reported an error for '{Path}'.");
    }

    /// <summary>Zero, or the error number. A folder that was opened for its path only can't be flushed, so it is opened again.</summary>
    private int TryFlush(out bool opened)
    {
        int file;
        if (OperatingSystem.IsLinux())
        {
            file = OpenAt(".", DirectoryOnly | CloseOnExec);
        }
        else
        {
            const int macCloseOnExec = 0x1000000;
            // UGG override: UGG7001
            // Why: macOS defines this flag.
            file = Repeat(() => SysOpen(Path, macCloseOnExec));
        }

        opened = file >= 0;
        if (!opened)
            return _handle is null && OperatingSystem.IsLinux() ? _openError : Marshal.GetLastPInvokeError();
        try
        {
            int error = Disk.ErrorHook?.Invoke(Path) ?? 0;
            if (error == 0 && Repeat(() => FSync(file)) != 0)
                error = Marshal.GetLastPInvokeError();
            if (error == 0)
                Disk.FlushedHook?.Invoke(Path);
            return error;
        }
        finally
        {
            _ = SysClose(file);
        }
    }

    public static bool HasFile(string path) => File.Exists(path);

    /// <summary>Whether a path leads to a folder.</summary>
    public static bool IsFolderPath(string path) => Directory.Exists(path);

    public static FileAttributes AttributesOf(string path) => File.GetAttributes(path);

    /// <summary>The files in a folder.</summary>
    public static string[] Files(string folder, string pattern) => Directory.GetFiles(folder, pattern);

    /// <summary>Creates a folder with these rights, and the folders above it that are missing.</summary>
    public static void CreateDirectory(string path, UnixFileMode mode)
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(path);
        else
            Directory.CreateDirectory(path, mode);
    }

    /// <summary>
    /// Whether every account can read what has this path, which has no link in it. Others reach a file only when every
    /// folder on the way lets them through.
    /// </summary>
    public static bool EveryoneCanRead(string path)
    {
        if (OperatingSystem.IsWindows() || !File.GetUnixFileMode(path).HasFlag(UnixFileMode.OtherRead))
            return false;
        for (string? folder = System.IO.Path.GetDirectoryName(path); folder is not null; folder = System.IO.Path.GetDirectoryName(folder))
        {
            if (!File.GetUnixFileMode(folder).HasFlag(UnixFileMode.OtherExecute))
                return false;
        }

        return true;
    }

    /// <summary>
    /// Windows only. The groups that every account is in and whose members the access rules of a file let read it, each
    /// with its name in English and whether it may write too.
    /// </summary>
    public static IReadOnlyList<(string Name, string Sid, bool CanWrite)> GroupsThatCanRead(string path)
    {
        FileSystemAccessRule[] rules =
        [
            .. new FileInfo(path).GetAccessControl()
                .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
        ];
        (string Name, string Sid)[] everybody =
            [("Everyone", "S-1-1-0"), ("Authenticated Users", "S-1-5-11"), ("Users", "S-1-5-32-545")];
        return
        [
            .. everybody
                .Where(group => May(group.Sid, FileSystemRights.ReadData))
                .Select(group => (group.Name, group.Sid, May(group.Sid, FileSystemRights.WriteData)))
        ];

        // Windows goes through the rules in their order, and the first one about this right decides.
        bool May(string sid, FileSystemRights right) => rules.FirstOrDefault(rule =>
            rule.IdentityReference.Value == sid && rule.FileSystemRights.HasFlag(right) &&
            !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) is { AccessControlType: AccessControlType.Allow };
    }

    /// <summary>The user ID that owns what a path leads to, or null when that can't be found out.</summary>
    public static uint? OwnerOfPath(string path)
    {
        const int currentDirectory = -100;
        if (!OperatingSystem.IsLinux() || StatxIsMissing)
            return null;
        try
        {
            // UGG override: UGG7001
            // Why: Linux defines this number for the current folder.
            return Statx(currentDirectory, path, 0, Wanted, out FileStatus status) == 0 ? status.Owner : null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }

    /// <summary>The group ID of an open file, or null when that can't be found out.</summary>
    internal static uint? GroupOf(SafeFileHandle file) => StatusOf(file)?.Group;

    /// <summary>Changes owner and group of an open file, and says whether it did.</summary>
    internal static bool ChangeOwner(SafeFileHandle file, uint owner, uint group) => FChown(file, owner, group) == 0;

    /// <summary>Sets the rights of an open file.</summary>
    internal static void SetMode(SafeFileHandle file, UnixFileMode mode) => File.SetUnixFileMode(file, mode);

    /// <summary>Windows only. Sets the access rules of a file.</summary>
    internal static void SetRules(string path, FileSecurity security) => new FileInfo(path).SetAccessControl(security);

    /// <summary>
    /// What an open file is; null off Linux. Where statx isn't there or fails, as in an old C library or sandbox, type and
    /// rights come from .NET, and owner, group, names and length stay unknown.
    /// </summary>
    internal static FileFacts? StatusOf(SafeFileHandle file)
    {
        if (!OperatingSystem.IsLinux())
            return null;
        if (TryStatx(file, out FileStatus status))
        {
            return new FileFacts(
                status.Mode & TypeBits, (UnixFileMode)(status.Mode & ModeBits), status.Owner, status.Group, status.LinkCount, (long)status.Size);
        }

        FileAttributes attributes = File.GetAttributes(file);
        int type = attributes.HasFlag(FileAttributes.ReparsePoint) ? LinkType
            : attributes.HasFlag(FileAttributes.Directory) ? FolderType
            : RegularType;
        return new FileFacts(type, File.GetUnixFileMode(file), null, null, null, null);
    }

    private static bool TryStatx(SafeFileHandle file, out FileStatus status)
    {
        const int theHandleItself = 0x1000; // Not a name under it.
        status = default;
        if (StatxIsMissing)
            return false;
        // UGG override: UGG3106
        // Why: without statx the file is looked at with what .NET offers.
        try
        {
            // UGG override: UGG7001
            // Why: Linux defines these flags of statx.
            return Statx(file, "", theHandleItself, Wanted, out status) == 0;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
    }

    internal readonly record struct FileFacts(int Type, UnixFileMode Mode, uint? Owner, uint? Group, uint? LinkCount, long? Size);

    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    // The names and numbers below are those of Linux, in linux/stat.h and linux/fcntl.h.
    private const int WriteOnly = 0x1, Create = 0x40, OnlyNew = 0x80, NonBlocking = 0x800, CloseOnExec = 0x80000, PathOnly = 0x200000;
    private const int NotPermitted = 1, NoSuchFile = 2, WouldBlock = 11, AccessDenied = 13, NotAFolder = 20, ManyLinks = 40;
    // UGG override: UGG7001
    // Why: Linux defines these error numbers.
    private const int AlreadyExists = 17, Invalid = 22, NotImplemented = 38, NotSupported = 95;
    private const int SharedWithoutWaiting = 1 | 4, ExclusiveWithoutWaiting = 2 | 4;
    private const uint Wanted = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x200; // Type, rights, links, owner, group, size.
    private const int TypeBits = 0xF000, ModeBits = 0xFFF;
    // UGG override: UGG7001
    // Why: Linux defines these numbers for the types of files.
    private const int PipeType = 0x1000, FolderType = 0x4000, LinkType = 0xA000, SocketType = 0xC000;
    // UGG override: UGG7001
    // Why: Linux defines these numbers for the types of files.
    private const int CharacterDeviceType = 0x2000, RegularType = 0x8000;

    // The two flags here whose numbers differ between processors.
    private static bool OtherNumbers =>
        RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Armv6 or Architecture.Arm64 or Architecture.Ppc64le;

    private static int NoLink => OtherNumbers ? 0x8000 : 0x20000;

    private static int DirectoryOnly => OtherNumbers ? 0x4000 : 0x10000;

    private SafeFileHandle Held(string path) => _handle ?? throw Failure(path, _openError, inFolder: true);

    /// <summary>A handle, or -1 with the error number; a folder that isn't held has none to give.</summary>
    private int OpenAt(string name, int flags) =>
        _handle is null ? -1 : Repeat(() => SysOpenAt(_handle, name, flags));

    private int CreateAt(string name, int flags, int mode) =>
        _handle is null ? -1 : Repeat(() => SysOpenAt(_handle, name, flags | Create, mode));

    private static void Check(string path, int result)
    {
        if (result != 0)
            throw Failure(path, Marshal.GetLastPInvokeError(), inFolder: true);
    }

    /// <summary>The error number as the exception that .NET would give. In a folder, a missing name means a missing folder.</summary>
    private static Exception Failure(string path, int error, bool inFolder = false)
    {
        var cause = new Win32Exception(error);
        string message = $"'{path}' couldn't be opened: {cause.Message}";
        return error switch
        {
            NotPermitted or AccessDenied => new UnauthorizedAccessException(message, cause),
            NotAFolder => new DirectoryNotFoundException(message, cause),
            NoSuchFile => inFolder ? (IOException)new DirectoryNotFoundException(message, cause) : new FileNotFoundException(message, path, cause),
            _ => new IOException(message, cause)
        };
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

    /// <summary>Windows and macOS: moves a file within its folder.</summary>
    private static void Move(string source, string target, bool overwrite)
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

        Disk.FlushedHook?.Invoke(Disk.FolderOf(target));
    }

    // .NET does the same for its own calls: Windows takes a path of 260 characters or more only in this form.
    private static string LongPath(string path)
    {
        path = System.IO.Path.GetFullPath(path);
        // UGG override: UGG7001
        // Why: Windows takes a longer path only in this form.
        return path.Length < 260 || path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path
            : path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..]
            : @"\\?\" + path;
    }

    // The start of struct statx. The size is that of the whole struct, which the system fills.
    [StructLayout(LayoutKind.Sequential, Size = 256)]
    private struct FileStatus
    {
        public uint Mask;
        public uint BlockSize;
        public ulong Attributes;
        public uint LinkCount;
        public uint Owner;
        public uint Group;
        public ushort Mode;
        public ushort Spare;
        public ulong Inode;
        public ulong Size;
    }

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int SysOpen(string path, int flags);

    [DllImport("libc", EntryPoint = "openat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int SysOpenAt(SafeFileHandle folder, string name, int flags, int mode);

    // openat reads a mode only when it creates a file, so opening one that exists passes none.
    [DllImport("libc", EntryPoint = "openat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int SysOpenAt(SafeFileHandle folder, string name, int flags);

    [DllImport("libc", EntryPoint = "readlinkat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern nint ReadLinkAt(SafeFileHandle folder, string name, byte[] target, nint size);

    [DllImport("libc", EntryPoint = "renameat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int RenameAt(SafeFileHandle folder, string name, SafeFileHandle newFolder, string newName);

    [DllImport("libc", EntryPoint = "renameat2", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int RenameAt2(SafeFileHandle folder, string name, SafeFileHandle newFolder, string newName, uint flags);

    [DllImport("libc", EntryPoint = "linkat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int LinkAt(SafeFileHandle folder, string name, SafeFileHandle newFolder, string newName, int flags);

    [DllImport("libc", EntryPoint = "unlinkat", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int UnlinkAt(SafeFileHandle folder, string name, int flags);

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int Statx(SafeFileHandle folder, string name, int lookup, uint mask, out FileStatus status);

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int Statx(int folder, string path, int lookup, uint mask, out FileStatus status);

    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static extern int Flock(SafeFileHandle file, int operation);

    [DllImport("libc", EntryPoint = "fchown")]
    private static extern int FChown(SafeFileHandle file, uint owner, uint group);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FSync(int file);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int SysClose(int file);

    [DllImport("libc", EntryPoint = "sync")]
    private static extern void Sync();

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string source, string target, uint flags);
}

/// <summary>An open file in a <see cref="SecretFolder"/>. Everything about it comes from the open file.</summary>
internal sealed class SecretFile : IDisposable
{
    private readonly SecretFolder _folder;
    private readonly FileStream _stream;
    private readonly SecretFolder.FileFacts? _status; // Linux, for a file that was opened to be read.

    internal SecretFile(SecretFolder folder, string name, string path, FileStream stream, SecretFolder.FileFacts? status)
    {
        _folder = folder;
        Name = name;
        Path = path;
        _stream = stream;
        _status = status;
    }

    public string Path { get; }

    public string Name { get; }

    /// <summary>Whether this is a new file that was never put in place, so that it goes when it is disposed.</summary>
    internal bool IsTemporary { get; set; }

    public long Length => _status?.Size ?? _stream.Length;

    public UnixFileMode Mode => _status is { } status ? status.Mode
        : OperatingSystem.IsWindows() ? UnixFileMode.None
        : File.GetUnixFileMode(_stream.SafeFileHandle);

    public uint? Owner => _status?.Owner;

    public uint? Group => _status?.Group;

    public uint? LinkCount => _status?.LinkCount;

    public async Task<byte[]> ReadAllAsync(CancellationToken cancellationToken)
    {
        using var content = new MemoryStream();
        await _stream.CopyToAsync(content, cancellationToken).ConfigureAwait(false);
        byte[] result = content.ToArray();
        CryptographicOperations.ZeroMemory(content.GetBuffer()); // The file may be a key.
        return result;
    }

    public byte[] ReadAll()
    {
        using var content = new MemoryStream();
        _stream.CopyTo(content);
        return content.ToArray();
    }

    public FilePermissionSnapshot Rights => OperatingSystem.IsWindows()
        ? FilePermissionSnapshot.FromRules(_stream.GetAccessControl())
        : new FilePermissionSnapshot(Mode, Owner, Group);

    public void Apply(FilePermissionSnapshot rights) => rights.Apply(_stream);

    /// <summary>Changes the rights of this file, not of whatever has its name by now. Not on Windows.</summary>
    public void SetMode(UnixFileMode mode) => SecretFolder.SetMode(_stream.SafeFileHandle, mode);

    /// <summary>For a key: the file is its owner's alone.</summary>
    public void CloseToOthers()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                SecurityIdentifier user = identity.User
                    ?? throw new InvalidOperationException("The current Windows identity has no security identifier.");
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.SetAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, AccessControlType.Allow));
                SecretFolder.SetRules(Path, security);
                return;
            }

            SetMode(UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException)
        {
            throw new SupprocomSecretsException(
                "InstallationKeyPermissions", $"Unable to restrict installation key permissions for '{Path}'.", exception);
        }
    }

    /// <summary>Writes the whole content of a new file, to the disk, and closes it.</summary>
    public async Task WriteAllAsync(byte[] content, CancellationToken cancellationToken)
    {
        await _stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        _stream.Flush(flushToDisk: true);
        Close();
    }

    internal void Close() => _stream.Dispose();

    // The temporary file may hold secrets, so leaving it behind is an error of its own.
    public void Dispose()
    {
        Close();
        if (!IsTemporary)
            return;
        IsTemporary = false;
        // UGG override: UGG3106
        // Why: a removed folder holds no temporary file, and the write reports its own error.
        try
        {
            _folder.Delete(Name);
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            string holds = Name.StartsWith(".supprocom-key-", StringComparison.Ordinal) ? "it holds a key" : "it may hold secrets";
            throw new SupprocomSecretsException(
                "TemporaryFileLeftBehind", $"Delete '{Path}' by hand: {holds}, and it couldn't be removed.", exception);
        }
    }
}
#pragma warning restore CA1416
