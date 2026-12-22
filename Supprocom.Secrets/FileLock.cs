using System.Collections.Concurrent;

namespace Supprocom.Secrets;

/// <summary>Lets one writer at a time change the files of a folder, across threads and across processes.</summary>
internal sealed class FileLock : IDisposable
{
    internal const string Name = ".supprocom.lock";

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Gates =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly SemaphoreSlim _gate;
    private IDisposable? _file;

    private FileLock(SemaphoreSlim gate, SecretFolder folder, string file)
    {
        _gate = gate;
        Folder = folder;
        FileName = file;
    }

    /// <summary>The folder that is locked.</summary>
    public SecretFolder Folder { get; }

    /// <summary>The name in <see cref="Folder"/> of the file that the lock was asked for.</summary>
    public string FileName { get; }

    /// <summary>The lock file.</summary>
    public string LockPath => Path.Combine(Folder.Path, Name);

    /// <summary>
    /// Why the lock file couldn't be opened, when there may be other writers: it exists and the folder can be written.
    /// Otherwise <see langword="null"/>.
    /// </summary>
    public Exception? NotLocked { get; private set; }

    /// <summary>Takes the lock of a folder. The lock owns the folder from here on, also when it can't be taken.</summary>
    public static async Task<FileLock> EnterAsync(
        SecretFolder folder,
        string file,
        UnixFileMode mode,
        TimeSpan timeout,
        TimeSpan retryDelay,
        CancellationToken cancellationToken)
    {
        SemaphoreSlim gate = Gates.GetOrAdd(folder.Path, _ => new SemaphoreSlim(1, 1));
        try
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            folder.Dispose();
            throw;
        }

        var result = new FileLock(gate, folder, file);
        try
        {
            long started = Environment.TickCount64;
            Exception? failure;
            while (true)
            {
                result._file = folder.OpenLock(Name, mode, out failure, out bool busy);
                if (!busy)
                    break;
                if (timeout != Timeout.InfiniteTimeSpan && Environment.TickCount64 - started >= timeout.TotalMilliseconds)
                {
                    throw new SupprocomSecretsException(
                        "FileLockTimeout",
                        $"Another process has held '{result.LockPath}' for longer than {timeout.TotalSeconds:0.###} seconds.");
                }

                await Task.Delay(retryDelay, cancellationToken).ConfigureAwait(false);
            }

            // A folder that doesn't exist or can't be written has no writers to wait for, so it needs no lock. A lock file
            // that this account can't open doesn't stop it either; the failure is kept, so that a save can say so.
            if (failure is not null && folder.Has(Name) && SecretFileRuntime.CanWriteFolder(folder.Path))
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
        Folder.Dispose();
        _gate.Release();
    }
}
