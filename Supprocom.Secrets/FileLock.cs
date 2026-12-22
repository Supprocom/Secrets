using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

/// <summary>Lets one writer at a time change the files of a folder, across threads and across processes.</summary>
internal sealed class FileLock : IDisposable
{
    internal const string Name = ".supprocom.lock";
    private const int WindowsSharingViolation = unchecked((int)0x80070020);
    private const int LinuxWouldBlock = 11;
    private const int MacWouldBlock = 35;

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Gates =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly SemaphoreSlim _gate;
    private IDisposable? _file;

    private FileLock(SemaphoreSlim gate) => _gate = gate;

    /// <summary>The lock file.</summary>
    public string LockPath { get; private set; } = "";

    /// <summary>
    /// Why the lock file couldn't be opened, when there may be other writers: it exists and the folder can be written.
    /// Otherwise <see langword="null"/>.
    /// </summary>
    public Exception? NotLocked { get; private set; }

    public static async Task<FileLock> EnterAsync(
        string directory,
        UnixFileMode mode,
        TimeSpan timeout,
        TimeSpan retryDelay,
        CancellationToken cancellationToken)
    {
        SemaphoreSlim gate = Gates.GetOrAdd(directory, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        var result = new FileLock(gate);
        try
        {
            string path = Path.Combine(directory, Name);
            result.LockPath = path;
            long started = Environment.TickCount64;
            Exception? failure;
            while (!TryOpen(path, mode, out result._file, out failure))
            {
                if (timeout != Timeout.InfiniteTimeSpan && Environment.TickCount64 - started >= timeout.TotalMilliseconds)
                {
                    throw new SupprocomSecretsException(
                        "FileLockTimeout",
                        $"Another process has held '{path}' for longer than {timeout.TotalSeconds:0.###} seconds.");
                }

                await Task.Delay(retryDelay, cancellationToken).ConfigureAwait(false);
            }

            result.NotLocked = failure;
            return result;
        }
        catch
        {
            result.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _file?.Dispose();
        _gate.Release();
    }

    // A folder that doesn't exist or can't be written has no writers to wait for, so it needs no lock. A lock file that
    // this account can't open doesn't stop it either; the failure is kept, so that a save can say so.
    private static bool TryOpen(string path, UnixFileMode mode, out IDisposable? file, out Exception? failure)
    {
        file = null;
        failure = null;
        if (OperatingSystem.IsLinux())
            return TryOpenOnLinux(path, mode, out file, out failure);
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.Read, Share = FileShare.None, BufferSize = 1 };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = mode;
            file = new FileStream(path, options);
            return true;
        }
        // UGG override: UGG3106
        // Guard: answers that another writer holds the lock.
        // From: the operating system's refusal to open the lock file while another process holds it.
        // Not fixed there: the other writer holds it on purpose.
        // Proof: PromiseTests.ASaveWaitsForAnotherWriterUpToTheConfiguredTime
        // Trace: the caller waits and tries again, and throws FileLockTimeout after the configured time.
        catch (IOException exception) when (
            exception.HResult == WindowsSharingViolation ||
            (OperatingSystem.IsMacOS() && exception.HResult == MacWouldBlock))
        {
            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            failure = IfThereMayBeOtherWriters(path, exception);
            return true;
        }
    }

    // .NET creates a lock file through a link, wherever it leads. Its own lock is this flock, so the two wait for each other.
    private static bool TryOpenOnLinux(string path, UnixFileMode mode, out IDisposable? file, out Exception? failure)
    {
        file = null;
        failure = null;
        SafeFileHandle? opened = Disk.OpenNotLink(path, mode, out int error);
        if (opened is null)
        {
            // A link, or nothing that this account can open or create.
            failure = IfThereMayBeOtherWriters(path, Disk.CannotOpen(path, error));
            return true;
        }

        const int exclusiveWithoutWaiting = 2 | 4;
        if (Flock(opened, exclusiveWithoutWaiting) != 0 && Marshal.GetLastPInvokeError() == LinuxWouldBlock)
        {
            opened.Dispose();
            return false;
        }

        file = opened;
        return true;
    }

    // Only when something has the lock's name and the folder can be written; a folder that isn't there has no writers.
    private static Exception? IfThereMayBeOtherWriters(string path, Exception reason) =>
        (File.Exists(path) || new FileInfo(path).LinkTarget is not null) && SecretFileRuntime.CanWriteFolder(Disk.FolderOf(path))
            ? reason
            : null;

    [DllImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static extern int Flock(SafeFileHandle file, int operation);
}
