using System.Diagnostics;

namespace Supprocom.Secrets;

/// <summary>
/// What a test can see and do around the work on the disk, which is in <see cref="SecretFolder"/>. On Linux, a file's name
/// is part of its folder, and the folder has to be written to the disk as well. Otherwise a file with encrypted values
/// could survive without its key.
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

    /// <summary>Lets a test act right before a new file is renamed, because the file system has no hard links.</summary>
    internal static Action<string>? BeforeRenameHook { get; set; }

    /// <summary>Lets a test act right after a new file was created, before its rights are set.</summary>
    internal static Action<string>? CreatedHook { get; set; }

    /// <summary>Lets a test act between the check that a file is no link and the change of its rights.</summary>
    internal static Action<string>? BeforeRightsHook { get; set; }

    /// <summary>The folder of a file, given by its full path.</summary>
    public static string FolderOf(string path) =>
        Path.GetDirectoryName(path) ?? throw new UnreachableException("The full path of a file always has a folder.");
}
