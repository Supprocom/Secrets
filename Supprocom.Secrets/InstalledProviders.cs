using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Supprocom.Secrets;

/// <summary>
/// Loads an adapter that was copied into an installed app. An adapter is code that runs with the app's rights, so the
/// folder is used only when the app's developer turned it on, only when nobody else can write to it, and only for the
/// scheme that the settings select.
/// </summary>
internal static class InstalledProviders
{
    /// <returns>The adapter, or <see langword="null"/> when the option is off or there is no folder for the scheme.</returns>
    public static ISecretStoreProvider? Load(string? directory, string scheme)
    {
        if (directory is null)
            return null;

        string app = Path.TrimEndingDirectorySeparator(Path.GetFullPath(AppContext.BaseDirectory));
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory, app));
        if (!root.StartsWith(app + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw Refused(root, "it isn't inside the app's folder");

        string folder = Path.Combine(root, scheme.ToLowerInvariant());
        if (!Directory.Exists(folder))
            return null;

        try
        {
            for (string parent = folder; parent != app && Path.GetDirectoryName(parent) is { } next; parent = next)
                Check(new DirectoryInfo(parent));
            foreach (FileSystemInfo item in new DirectoryInfo(folder).EnumerateFileSystemInfos("*", new EnumerationOptions
                     {
                         RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = false
                     }))
            {
                Check(item);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw Refused(folder, $"it can't be checked ({exception.GetType().Name})");
        }

        return ProviderResolver.LoadFromManifest(
            Path.Combine(folder, ProviderResolver.InstalledManifestName),
            scheme,
            assembly => new AdapterContext(Path.Combine(folder, $"{Path.GetFileName(assembly)}.dll")).LoadAdapter());
    }

    private static void Check(FileSystemInfo item)
    {
        if (item.LinkTarget is not null)
            throw Refused(item.FullName, "it is a link");
        if (OperatingSystem.IsWindows())
            CheckWindows(item);
        else
            CheckUnix(item);
    }

    [UnsupportedOSPlatform("windows")]
    private static void CheckUnix(FileSystemInfo item)
    {
        if ((item.UnixFileMode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw Refused(item.FullName, "other accounts can write to it");
        if (SecretFolder.OwnerOfPath(item.FullName) is not { } owner)
            throw Refused(item.FullName, "its owner can't be found out on this system");
        if (owner != 0 && owner != EffectiveUser())
            throw Refused(item.FullName, "it belongs to another account");
    }

    [SupportedOSPlatform("windows")]
    private static void CheckWindows(FileSystemInfo item)
    {
        const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
                                       FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        const int genericWriteOrAll = 0x50000000;
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
        FileSystemSecurity security = item is DirectoryInfo directory
            ? directory.GetAccessControl(sections)
            : ((FileInfo)item).GetAccessControl(sections);

        bool IsTrusted(IdentityReference? account) => account is SecurityIdentifier id &&
            (id == identity.User || id.IsWellKnown(WellKnownSidType.LocalSystemSid) || id.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
             id.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); // TrustedInstaller, which owns Windows' own files.

        if (!IsTrusted(security.GetOwner(typeof(SecurityIdentifier))))
            throw Refused(item.FullName, "it belongs to another account");
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && !IsTrusted(rule.IdentityReference) &&
                !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                ((rule.FileSystemRights & write) != 0 || ((int)rule.FileSystemRights & genericWriteOrAll) != 0))
            {
                throw Refused(item.FullName, "other accounts can write to it");
            }
        }
    }

    private static SupprocomSecretsException Refused(string path, string reason) => new(
        "InstalledProviderRefused", $"The adapter in '{path}' wasn't loaded, because {reason}.");

    [DllImport("libc", EntryPoint = "geteuid")]
    internal static extern uint EffectiveUser();

    /// <summary>Keeps the adapter's own packages apart from the app's, except for this library, which both share.</summary>
    private sealed class AdapterContext(string path) : AssemblyLoadContext("Supprocom.Secrets adapter")
    {
        private readonly AssemblyDependencyResolver _resolver = new(path);

        public Assembly LoadAdapter() => LoadFromAssemblyPath(path);

        protected override Assembly? Load(AssemblyName name)
        {
            if (name.Name == typeof(ISecretStoreProvider).Assembly.GetName().Name)
                return null;
            return _resolver.ResolveAssemblyToPath(name) is { } file ? LoadFromAssemblyPath(file) : null;
        }

        protected override nint LoadUnmanagedDll(string name) =>
            _resolver.ResolveUnmanagedDllToPath(name) is { } file ? LoadUnmanagedDllFromPath(file) : 0;
    }
}
