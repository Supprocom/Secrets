using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

#pragma warning disable CA1416
internal sealed class FilePermissionSnapshot
{
    private readonly FileSystemAccessRule[]? _windowsRules;
    private readonly bool _windowsRulesProtected;
    private UnixFileMode? _unixMode;
    private readonly uint? _owner;
    private readonly uint? _group;

    /// <summary>Whether <see cref="Apply"/> couldn't give the new file to the group of the old one.</summary>
    public bool LostGroup { get; private set; }

    internal static Func<SafeFileHandle, uint, uint, bool> ChangeOwner { get; set; } = (file, owner, group) => Chown(file, owner, group) == 0;

    private FilePermissionSnapshot(FileSystemAccessRule[] rules, bool rulesProtected)
    {
        _windowsRules = rules;
        _windowsRulesProtected = rulesProtected;
    }

    private FilePermissionSnapshot(UnixFileMode unixMode, uint? owner, uint? group)
    {
        _unixMode = unixMode;
        _owner = owner;
        _group = group;
    }

    public static FilePermissionSnapshot? Capture(string path)
    {
        if (!File.Exists(path))
            return null;

        if (OperatingSystem.IsWindows())
        {
            FileSecurity security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
            var rules = security
                .GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .ToArray();
            return new FilePermissionSnapshot(rules, security.AreAccessRulesProtected);
        }

        return new FilePermissionSnapshot(File.GetUnixFileMode(path), InstallationKeys.OwnerOf(path), InstallationKeys.GroupOf(path));
    }

    /// <summary>The new file is the owner's alone, whatever the rights of the old one were.</summary>
    public void CloseToOthers()
    {
        if (_unixMode is not null)
            _unixMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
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

        if (_unixMode is not { } mode)
            return;
        const uint unchanged = uint.MaxValue;
        const UnixFileMode groupRights = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute;
        uint owner = Environment.IsPrivilegedProcess && _owner is { } old ? old : unchanged; // Only root can give a file away.
        if (_group is { } group && (owner != unchanged || InstallationKeys.GroupOf(file.SafeFileHandle) != group) &&
            !ChangeOwner(file.SafeFileHandle, owner, group))
        {
            // The rights were meant for the old group, not for the one that this account happens to have.
            LostGroup = (mode & groupRights) != 0;
            mode &= ~groupRights;
        }

        File.SetUnixFileMode(file.SafeFileHandle, mode);
    }

    [DllImport("libc", EntryPoint = "fchown")]
    private static extern int Chown(SafeFileHandle file, uint owner, uint group);
}
#pragma warning restore CA1416
