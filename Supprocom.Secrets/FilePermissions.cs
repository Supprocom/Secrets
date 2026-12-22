using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

#pragma warning disable CA1416
/// <summary>Creates files that only this account can read, and keeps plain files from staying open to others unnoticed.</summary>
internal static class SecretFile
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private const UnixFileMode GroupAndOthers =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <summary>Called with the path right after a file was created, before its rights can be changed. For tests.</summary>
    internal static Action<string>? CreatedHook { get; set; }

    /// <summary>Reads a file's rights. Replaced by tests, as no account can make its own files refuse this.</summary>
    internal static Func<string, UnixFileMode> GetMode { get; set; } =
        path => OperatingSystem.IsWindows() ? default : File.GetUnixFileMode(path);

    /// <summary>Changes a file's rights. Replaced by tests, as this fails only on another account's file.</summary>
    internal static Action<string, UnixFileMode> SetMode { get; set; } = (path, mode) =>
    {
        // Callers have seen that the path is no link, but it may be one by now. Linux changes only a file opened without one.
        if (OperatingSystem.IsLinux())
        {
            using SafeFileHandle file = OpenNotLink(path);
            File.SetUnixFileMode(file, mode);
        }
        else if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode);
        }
    };

    private static SafeFileHandle OpenNotLink(string path)
    {
        const int nonBlocking = 0x800, closeOnExec = 0x80000, interrupted = 4; // Reading is 0.
        // The one flag here whose number differs between processors.
        int noLink = RuntimeInformation.ProcessArchitecture is Architecture.Arm or Architecture.Armv6 or Architecture.Arm64 or Architecture.Ppc64le
            ? 0x8000
            : 0x20000;
        int file, error;
        do
        {
            file = Open(path, noLink | nonBlocking | closeOnExec);
            error = file < 0 ? Marshal.GetLastPInvokeError() : 0;
        }
        while (error == interrupted);

        if (file >= 0)
            return new SafeFileHandle(file, ownsHandle: true);
        const int notPermitted = 1, accessDenied = 13;
        var cause = new Win32Exception(error);
        string message = $"'{path}' couldn't be opened: {cause.Message}";
        throw error is notPermitted or accessDenied ? new UnauthorizedAccessException(message, cause) : new IOException(message, cause);
    }

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Open(string path, int flags);

    /// <summary>
    /// Creates a new file. On Unix it has mode 600 from its first moment; on Windows it takes the rights of its folder.
    /// </summary>
    public static FileStream Create(string path, int bufferSize)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = bufferSize,
            Options = FileOptions.Asynchronous | FileOptions.WriteThrough
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerOnly;

        var stream = new FileStream(path, options);
        CreatedHook?.Invoke(path);
        return stream;
    }

    /// <summary>
    /// Takes all rights of group and others away from a plain file. Warns when that fails and others can read it.
    /// </summary>
    public static void Close(string path, UnixFileMode? mode = null)
    {
        if (OperatingSystem.IsWindows())
            return;

        try
        {
            // What a link leads to may be any file of this account, so its rights are never changed.
            if (new FileInfo(path).LinkTarget is not null)
            {
                WarnIfEveryoneCanRead(path);
                return;
            }

            UnixFileMode current = GetMode(path);
            UnixFileMode wanted = mode ?? current & ~GroupAndOthers;
            if (wanted != current)
                SetMode(path, wanted);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            WarnIfEveryoneCanRead(path);
        }
    }

    /// <summary>Takes the rights of group and others from a new copy, which had those of the file it was moved from.</summary>
    public static void CloseNewCopy(string path) => Close(path, OwnerOnly);

    // Each line once in a process, so that an app which reloads often doesn't fill its log.
    private static readonly ConcurrentDictionary<string, bool> Reported = new(StringComparer.Ordinal);

    /// <summary>Writes a line to standard error, once. It never fails.</summary>
    public static void Report(string line)
    {
        try
        {
            if (Reported.TryAdd(line, true))
                Console.Error.WriteLine(line);
        }
        catch (Exception)
        {
            // A closed or broken standard error must not stop the start.
        }
    }

    public static void ReportNotEncrypted(string path, string reason) => Report(
        $"Supprocom.Secrets: '{path}' holds settings in plain text and couldn't be encrypted ({reason}). " +
        "Delete it or move it away.");

    /// <summary>Names a plain file that every account on the machine can read. It never fails.</summary>
    public static void WarnIfEveryoneCanRead(string path, bool isKey = false)
    {
        if (OperatingSystem.IsWindows())
            return;

        try
        {
            if (!EveryoneCanRead(path) || !isKey && IsEmptyOrEncrypted(path))
                return;

            string quoted = "'" + path.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
            string what = isKey ? $"the key '{path}'" : $"'{path}', and it holds settings in plain text";
            Report($"Supprocom.Secrets: Every account on this machine can read {what}. To close it: chmod o-rwx {quoted}");
        }
        catch (Exception)
        {
            // A right that can't be read must not stop the start.
        }
    }

    /// <summary>Where a link leads, if plain text is there that replacing the link would leave behind.</summary>
    public static string? PlainTargetOfLink(string path)
    {
        if (OperatingSystem.IsWindows())
            return null;

        try
        {
            if (new FileInfo(path).LinkTarget is null)
                return null;

            string target = RealPath(path);
            return IsEmptyOrEncrypted(target) ? null : target;
        }
        catch (Exception)
        {
            // Looking must not stop the start.
            return null;
        }
    }

    private static bool IsEmptyOrEncrypted(string path)
    {
        try
        {
            byte[] content = File.ReadAllBytes(path);
            return content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content);
        }
        catch (UnauthorizedAccessException)
        {
            return false; // Others can read what this account can't, so it can't be told to be encrypted.
        }
    }

    // The file, and every folder on its real path, has to let others in. The group's rights don't count.
    private static bool EveryoneCanRead(string path)
    {
        string real = RealPath(path);
        if (!GetMode(real).HasFlag(UnixFileMode.OtherRead))
            return false;

        for (string? folder = Path.GetDirectoryName(real); folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (!GetMode(folder).HasFlag(UnixFileMode.OtherExecute))
                return false;
        }

        return true;
    }

    /// <summary>The path with every link on the way resolved.</summary>
    internal static string RealPath(string path)
    {
        var parts = new LinkedList<string>(Path.GetFullPath(path).Split('/', StringSplitOptions.RemoveEmptyEntries));
        string real = "/";
        int links = 0;
        while (parts.First is { } first)
        {
            parts.RemoveFirst();
            if (first.Value == ".")
                continue;
            if (first.Value == "..")
            {
                real = Path.GetDirectoryName(real) ?? "/";
                continue;
            }

            string next = Path.Combine(real, first.Value);
            if (new FileInfo(next).LinkTarget is not { } target)
            {
                real = next;
                continue;
            }

            if (++links > 40)
                throw new IOException("Too many links.");
            if (target.StartsWith('/'))
                real = "/";
            foreach (string part in target.Split('/', StringSplitOptions.RemoveEmptyEntries).Reverse())
                parts.AddFirst(part);
        }

        return real;
    }
}

internal sealed class FilePermissionSnapshot
{
    private readonly FileSystemAccessRule[]? _windowsRules;
    private readonly bool _windowsRulesProtected;
    private readonly UnixFileMode? _unixMode;

    private FilePermissionSnapshot(FileSystemAccessRule[] rules, bool rulesProtected)
    {
        _windowsRules = rules;
        _windowsRulesProtected = rulesProtected;
    }

    private FilePermissionSnapshot(UnixFileMode unixMode)
    {
        _unixMode = unixMode;
    }

    /// <summary>
    /// A file's bytes and its rights, taken from one open handle. The new file gets the rights of what was read, not
    /// those of whatever has the name by the time it is written.
    /// </summary>
    public static async Task<(byte[] Content, FilePermissionSnapshot Rights)> ReadAsync(string path, CancellationToken cancellationToken)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan
        };
        await using var file = new FileStream(path, options);
        FilePermissionSnapshot rights = OperatingSystem.IsWindows()
            ? FromRules(file.GetAccessControl())
            : new FilePermissionSnapshot(File.GetUnixFileMode(file.SafeFileHandle));
        using var content = new MemoryStream();
        await file.CopyToAsync(content, cancellationToken).ConfigureAwait(false);
        return (content.ToArray(), rights);
    }

    private static FilePermissionSnapshot FromRules(FileSecurity security)
    {
        var rules = security
            .GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToArray();
        return new FilePermissionSnapshot(rules, security.AreAccessRulesProtected);
    }

    public static FilePermissionSnapshot? Capture(string path)
    {
        if (!File.Exists(path))
            return null;

        if (OperatingSystem.IsWindows())
            return FromRules(new FileInfo(path).GetAccessControl(AccessControlSections.Access));

        return new FilePermissionSnapshot(File.GetUnixFileMode(path));
    }

    /// <summary>
    /// Gives a new file these rights, on Linux through its open handle: whoever can write to the folder can put a link in
    /// place of its name. On Windows the open file can't be renamed.
    /// </summary>
    public void Apply(FileStream file)
    {
        if (_windowsRules is not null)
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(_windowsRulesProtected, preserveInheritance: !_windowsRulesProtected);
            foreach (FileSystemAccessRule rule in _windowsRules)
                security.AddAccessRule(rule);
            new FileInfo(file.Name).SetAccessControl(security);
            return;
        }

        if (_unixMode.HasValue)
            File.SetUnixFileMode(file.SafeFileHandle, _unixMode.Value);
    }
}
#pragma warning restore CA1416
