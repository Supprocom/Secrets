using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Supprocom.Secrets;

/// <summary>
/// The keys of one environment folder. Values are written with the configured key: the app's own key store, the process
/// variable or the app's key path. Without one, they are written with a key in this user's own data folder, in a file
/// named after the key's ID. 0.1.x kept its key beside the file; that key is only read, and then retired.
/// </summary>
internal sealed class InstallationKeys(
    SupprocomSecretFileOptions options,
    string environmentDirectory,
    Action<SupprocomSecretsNotice> warn)
{
    internal const string Variable = "SUPPROCOM_SECRETS_KEY";
    internal const string PlainFileLine = "options.File.Protection = SecretFileProtection.None;";

    private string OldPath => Path.Combine(environmentDirectory, ".installation.key");

    private bool HasOldKey =>
        File.Exists(OldPath) &&
        (options.InstallationKeyPath is null || Path.GetFullPath(options.InstallationKeyPath) != Path.GetFullPath(OldPath));

    // Root must not take a key from the account that uses it.
    private bool OldKeyIsOurs => OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess || BelongsToRoot(OldPath);

    // An app that already runs keeps running with its old key when there's no better place for one. A container asks for one.
    private bool OldKeyHasNowhereToGo => !IsContainer() && !HasConfiguredKey && FolderForNewKeys() is null;

    private bool CanRetireOldKey => OldKeyIsOurs && !OldKeyHasNowhereToGo;

    private bool HasConfiguredKey =>
        options.InstallationKeyStore is not null || options.InstallationKeyPath is not null || KeyFromVariable() is not null;

    /// <summary>The key with this ID.</summary>
    public async Task<byte[]> ReadAsync(string keyId, CancellationToken cancellationToken)
    {
        SupprocomSecretsException? failure = null;
        string? configuredFailure = null;
        bool configured = true; // The first candidate is the place that the app configured.
        foreach (Func<Task<byte[]?>> candidate in Candidates($"{keyId}.key", cancellationToken))
        {
            try
            {
                if (await candidate().ConfigureAwait(false) is { } key && EnvValueCipher.KeyId(key) == keyId)
                    return key;
            }
            catch (SupprocomSecretsException exception) when (exception.Code == "InstallationKeyUnavailable")
            {
                if (configured)
                    configuredFailure = exception.Message;
            }
            catch (SupprocomSecretsException exception)
            {
                failure ??= exception;
            }

            configured = false;
        }

        throw failure ?? new SupprocomSecretsException("InstallationKeyUnavailable", MissingKey(keyId, configuredFailure));
    }

    /// <summary>Opens a file that 0.1.x encrypted as a whole. It doesn't name its key, so each known key is tried.</summary>
    public async Task<string> OpenOldFileAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        SupprocomSecretsException? failure = null;
        foreach (Func<Task<byte[]?>> candidate in Candidates("*.key", cancellationToken))
        {
            try
            {
                if (await candidate().ConfigureAwait(false) is not { } key)
                    continue;
                try
                {
                    return SecretFileProtectionCodec.Decrypt(content, key, path);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
            catch (SupprocomSecretsException exception)
            {
                failure ??= exception;
            }
        }

        throw failure ?? new SupprocomSecretsException(
            "InstallationKeyUnavailable",
            $"'{path}' is encrypted, and its key isn't available to this account.");
    }

    // Says only what was looked at, and asks only for what this app would read.
    private string MissingKey(string keyId, string? storeFailure)
    {
        List<string> sentences = [$"The values in '{environmentDirectory}' were encrypted with key {keyId}, and this program doesn't have that key."];
        string remedy;
        string[] folders = [.. KeyFolders()];
        if (options.InstallationKeyStore is not null)
        {
            sentences.Add(storeFailure ?? "The app's own key store returned another key.");
            remedy = $"The app's own key store has to return key {keyId}.";
        }
        else if (KeyFromVariable() is not null)
        {
            sentences.Add($"The {Variable} variable holds another key.");
            remedy = $"Set {Variable} to key {keyId}.";
        }
        else if (options.InstallationKeyPath is { } path)
        {
            sentences.Add(LookedAt(Path.GetFullPath(path)));
            remedy = $"Put the file with key {keyId} at '{Path.GetFullPath(path)}', or set InstallationKeyPath to where it is.";
        }
        else if (folders.Length == 0)
        {
            remedy = $"Set {Variable} to key {keyId}, or InstallationKeyPath to a file with it.";
        }
        else
        {
            remedy = $"If another account or service started the app first, copy {keyId}.key from its data folder to '{FolderForNewKeys() ?? folders[0]}', readable only for this account. " +
                     $"If the key came from {Variable} or InstallationKeyPath, set that again.";
        }

        if (HasOldKey)
            sentences.Add(LookedAt(OldPath));
        foreach (string folder in folders)
        {
            string path = Path.Combine(folder, $"{keyId}.key");
            sentences.Add(Directory.Exists(folder) && KeyFiles(folder, "*.key") is null ? CannotOpen(path) : LookedAt(path));
        }

        sentences.Add(remedy);
        return string.Join(" ", sentences);
    }

    // File.Exists also says no when this account may not look, so it can't tell the two apart.
    private static string LookedAt(string path)
    {
        try
        {
            return File.GetAttributes(path).HasFlag(FileAttributes.Directory) ? $"'{path}' isn't there." : $"'{path}' holds another key.";
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return $"'{path}' isn't there.";
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            return CannotOpen(path);
        }
    }

    private static string CannotOpen(string path) => $"'{path}' can't be opened by this account; check the rights on the file and its folders.";

    /// <summary>The files in a key folder, or <see langword="null"/> when this account can't list it.</summary>
    private static string[]? KeyFiles(string folder, string pattern)
    {
        try
        {
            return Directory.GetFiles(folder, pattern);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    /// <summary>Where a key is, in words for a message.</summary>
    public string Describe(byte[] key) =>
        options.InstallationKeyStore is not null ? "in the app's own key store"
        : KeyFromVariable() is not null ? $"in the {Variable} variable"
        : options.InstallationKeyPath is { } path ? $"'{path}'"
        : HasOldKey && !CanRetireOldKey ? $"'{OldPath}'"
        : $"'{OwnKey(EnvValueCipher.KeyId(key))}'";

    /// <summary>Whether the key that 0.1.x kept beside the file is still there and can go.</summary>
    public bool MustRetireOldKey => HasOldKey && CanRetireOldKey;

    /// <summary>Says, on every start, that a copy of the folder can be read because its key is in it.</summary>
    public void WarnAboutKeyInFolder()
    {
        if (HasOldKey && OldKeyIsOurs && OldKeyHasNowhereToGo)
        {
            (string code, string reason) = WhyNoKeyCanBeCreated();
            warn(new SupprocomSecretsNotice(code, $"The key '{OldPath}' stays in the app's folder, so a copy of the folder can be read. {reason}"));
        }
        else if (HasOldKey && !CanRetireOldKey)
        {
            warn(new SupprocomSecretsNotice("OldKeyOfAnotherAccount", $"'{OldPath}' belongs to another account, so it wasn't moved. Until that account starts the app, a copy of this folder can be read."));
        }
        else if (HasOldKey)
        {
            warn(new SupprocomSecretsNotice("OldKeyNotMoved", $"The key '{OldPath}' can't be moved, because this account can't write to its folder. A copy of the folder can be read while it's there."));
        }
        else if (options.InstallationKeyStore is null && KeyFromVariable() is null &&
                 options.InstallationKeyPath is { } path && IsInAppFolder(path))
        {
            warn(new SupprocomSecretsNotice("KeyInProtectedFolder", $"InstallationKeyPath '{path}' is in the folder it protects, so a copy of the folder can be read."));
        }
        else if (!HasConfiguredKey && KeyFolders().Where(IsInAppFolder).Where(Directory.Exists).SelectMany(folder => KeyFiles(folder, "*.key") ?? []).ToArray() is { Length: > 0 } inside)
        {
            warn(new SupprocomSecretsNotice("KeyInProtectedFolder", $"{string.Join(", ", inside.Select(path => $"'{path}'"))} is in the app's folder, so a copy of the folder can be read. Move the key to a folder outside it, and set InstallationKeyPath to the file."));
        }
    }

    /// <summary>The key for new values; <paramref name="currentId"/> is the one the file uses now.</summary>
    public async Task<byte[]> ReadForWritingAsync(string? currentId, CancellationToken cancellationToken)
    {
        if (await ReadConfiguredAsync(create: true, cancellationToken).ConfigureAwait(false) is { } configured)
            return configured;
        if (currentId is not null && OwnKey(currentId) is { } known)
            return await ReadOwnAsync(known, cancellationToken).ConfigureAwait(false);

        if (HasOldKey && !CanRetireOldKey)
            return await FileStore(OldPath).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);

        string own = OwnDirectory();
        byte[] key = await FileInstallationKeyStore.CreateInDirectoryAsync(own, cancellationToken).ConfigureAwait(false);
        warn(new SupprocomSecretsNotice(
            "KeyCreated",
            $"Created the key '{Path.Combine(own, $"{EnvValueCipher.KeyId(key)}.key")}'. Without it, the values in '{environmentDirectory}' can't be read. " +
            $"IF THIS IS A CONTAINER, the key is lost with it: set {Variable}, or InstallationKeyPath to a mounted file."));
        return key;
    }

    /// <summary>
    /// Deletes the key that 0.1.x kept beside the file. The files that need it are encrypted again first, and the key is
    /// kept in the user's own data folder. Deleting is the last step, so an interrupted start loses nothing and the next
    /// one finishes.
    /// </summary>
    public async Task RetireOldKeyAsync(
        byte[] key,
        Func<string, byte[], Task> replace,
        CancellationToken cancellationToken)
    {
        if (!MustRetireOldKey)
            return;

        byte[] old = await FileStore(OldPath).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string? own = FolderForNewKeys();
            if (own is not null)
                await FileInstallationKeyStore.KeepInDirectoryAsync(own, old, cancellationToken).ConfigureAwait(false);
            foreach (string path in Directory.GetFiles(environmentDirectory))
            {
                if (path == OldPath || Path.GetFileName(path) == FileLock.Name)
                    continue;
                byte[] content;
                try
                {
                    content = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (own is not null && exception is IOException or UnauthorizedAccessException)
                {
                    continue; // Not one of our files. If it is, the kept key still opens it.
                }

                if (EncryptAgain(path, content, old, key) is { } changed)
                    await replace(path, changed).ConfigureAwait(false);
            }

            File.Delete(OldPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                "OldKeyNotRemoved",
                $"Move '{OldPath}' out of this folder by hand: it couldn't be removed ({exception.GetType().Name}), and a copy of the folder can be read while it's there.",
                exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(old);
        }
    }

    /// <summary>The same content under the new key, or <see langword="null"/> when the old key doesn't protect it.</summary>
    private static byte[]? EncryptAgain(string path, byte[] content, byte[] old, byte[] key)
    {
        try
        {
            if (SecretFileProtectionCodec.IsEnvelope(content))
                return SecretFileProtectionCodec.Encrypt(SecretFileProtectionCodec.Decrypt(content, old, path), key);
            if (content.AsSpan().IndexOf("encrypted:v1:"u8) < 0)
                return null;

            string text = Encoding.UTF8.GetString(content);
            string oldId = EnvValueCipher.KeyId(old);
            string changed = SecretDocumentEditor.Transform(text, path, (name, value) =>
                EnvValueCipher.IsEncrypted(value) && EnvValueCipher.KeyIdOf(name, value) == oldId
                    ? EnvValueCipher.Encrypt(name, EnvValueCipher.Decrypt(name, value, old), key)
                    : null);
            return changed == text ? null : Encoding.UTF8.GetBytes(changed);
        }
        catch (SupprocomSecretsException)
        {
            return null;
        }
    }

    private IEnumerable<Func<Task<byte[]?>>> Candidates(string ownPattern, CancellationToken cancellationToken)
    {
        yield return () => ReadConfiguredAsync(create: false, cancellationToken);
        if (HasOldKey)
            yield return async () => await FileStore(OldPath).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
        foreach (string folder in KeyFolders().Where(Directory.Exists))
        {
            foreach (string path in KeyFiles(folder, ownPattern) ?? [])
                yield return async () => await ReadOwnAsync(path, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Reads a key from the user's own data folder, where each file is named after the ID of its key.</summary>
    private async Task<byte[]> ReadOwnAsync(string path, CancellationToken cancellationToken)
    {
        byte[] key = await FileStore(path).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
        return EnvValueCipher.KeyId(key) == Path.GetFileNameWithoutExtension(path) ? key : throw new SupprocomSecretsException(
            "InstallationKeyReplaced",
            $"'{path}' holds another key than its name says, so somebody replaced it. Put the right one back. Nothing was written with this one.");
    }

    private async Task<byte[]?> ReadConfiguredAsync(bool create, CancellationToken cancellationToken)
    {
        if (options.InstallationKeyStore is { } store)
        {
            return create
                ? await store.GetOrCreateKeyAsync(cancellationToken).ConfigureAwait(false)
                : await store.ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
        }

        if (KeyFromVariable() is { } key)
            return key;
        if (options.InstallationKeyPath is not { } path)
            return null;
        return create
            ? await FileStore(path).GetOrCreateKeyAsync(cancellationToken).ConfigureAwait(false)
            : await FileStore(path).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
    }

    private FileInstallationKeyStore FileStore(string path) => new(path, warn);

    /// <summary>This user's data folder. The tests replace it, because Windows offers no variable for it.</summary>
    internal static Func<string> DataFolder { get; set; } = () => Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData,
        Environment.SpecialFolderOption.Create);

    /// <summary>
    /// Where this account's keys are: in its data folder, or in the folder that systemd keeps for a service. A container's
    /// own folders are gone when it's replaced, and every saved value with them.
    /// </summary>
    private static IEnumerable<string> KeyFolders()
    {
        if (IsContainer())
            yield break;
        string data = "";
        try
        {
            data = DataFolder();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The account's home doesn't exist, or it can't write there.
        }

        if (data.Length != 0)
            yield return Path.Combine(data, "Supprocom.Secrets", "keys");
        if (Environment.GetEnvironmentVariable("STATE_DIRECTORY")?.Split(':')[0] is { Length: > 0 } state && Path.IsPathFullyQualified(state))
            yield return Path.Combine(state, "Supprocom.Secrets", "keys");
    }

    // A key inside the app's folder would leave with every copy of it, so none is created there.
    private string? FolderForNewKeys() => KeyFolders().FirstOrDefault(folder => !IsInAppFolder(folder) && CanCreate(folder));

    private static bool CanCreate(string folder)
    {
        while (!Directory.Exists(folder) && Path.GetDirectoryName(folder) is { } parent)
            folder = parent;
        return SecretFileRuntime.CanWriteFolder(folder);
    }

    private static string? OwnKey(string keyId) => KeyFolders().Select(folder => Path.Combine(folder, $"{keyId}.key")).FirstOrDefault(File.Exists);

    private bool IsInAppFolder(string path) => IsInside(path, environmentDirectory) || IsInside(path, AppContext.BaseDirectory);

    private static bool IsInside(string path, string folder)
    {
        string root = Path.TrimEndingDirectorySeparator(RealPath(folder));
        return (RealPath(path) + Path.DirectorySeparatorChar).StartsWith(
            Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar,
            OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The path without links in it, so that a folder is recognized under any of its names.</summary>
    private static string RealPath(string path)
    {
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (Path.GetDirectoryName(path) is not { } parent)
            return path;
        string real = Path.Combine(RealPath(parent), Path.GetFileName(path));
        FileSystemInfo item = Directory.Exists(real) ? new DirectoryInfo(real) : new FileInfo(real);
        return item.Exists && item.LinkTarget is not null ? RealPath(item.ResolveLinkTarget(returnFinalTarget: true)!.FullName) : real;
    }

    private static bool IsContainer() =>
        string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase) ||
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_HOST")) ||
        ContainerMarkers.Any(File.Exists);

    /// <summary>Files that Docker and Podman put into every container.</summary>
    internal static string[] ContainerMarkers { get; set; } = ["/.dockerenv", "/run/.containerenv"];

    private string OwnDirectory()
    {
        if (FolderForNewKeys() is { } own)
            return own;
        (string code, string reason) = WhyNoKeyCanBeCreated();
        throw new SupprocomSecretsException(code, reason);
    }

    private (string Code, string Reason) WhyNoKeyCanBeCreated()
    {
        string remedy = $"Set the {Variable} variable, or InstallationKeyPath to a file outside the app's folder that lasts, or keep a plain file with {PlainFileLine}";
        return KeyFolders().FirstOrDefault() is { } folder && KeyFolders().All(IsInAppFolder)
            ? ("KeyLocationInAppFolder", $"This account's data folder is inside the app's folder, so a copy of the app would take a key in '{folder}' with it. {remedy}")
            : ("KeyLocationUnavailable", $"There is no lasting place for a key: this is a container, or an account without a data folder that it can write to. {remedy}");
    }

    private static byte[]? KeyFromVariable()
    {
        string? text = Environment.GetEnvironmentVariable(Variable);
        if (string.IsNullOrWhiteSpace(text))
            return null;

        byte[] key = new byte[FileInstallationKeyStore.KeySize];
        if (Convert.TryFromBase64String(text.Trim(), key, out int length) && length == key.Length)
            return key;
        throw new SupprocomSecretsException(
            "InvalidInstallationKeyVariable",
            $"The {Variable} variable must hold {FileInstallationKeyStore.KeySize} bytes as Base64.");
    }

    private static bool BelongsToRoot(string path) => OwnerOf(path) == 0;

    /// <summary>The user ID that owns a file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? OwnerOf(string path) => FileFact(path, wanted: 0x8, offset: 20);

    /// <summary>How many names a file has, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? NameCountOf(string path) => FileFact(path, wanted: 0x4, offset: 16);

    /// <summary>The group ID of a file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? GroupOf(string path) => FileFact(path, wanted: 0x10, offset: 24);

    private static uint? FileFact(string path, uint wanted, int offset)
    {
        const int currentDirectory = -100;
        if (!OperatingSystem.IsLinux())
            return null;
        byte[] result = new byte[256];
        try
        {
            return Statx(currentDirectory, path, 0, wanted, result) == 0 ? BitConverter.ToUInt32(result, offset) : null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int Statx(int directory, string path, int flags, uint mask, byte[] result);
}
