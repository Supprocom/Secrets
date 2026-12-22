using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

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

    // Set while a file needs the old key and there is no other copy of it, so it stays.
    private bool _oldKeyStillNeeded;

    // The app may name the old key itself, also through a link or with other capitals. Then it isn't old.
    private bool HasOldKey =>
        SecretFolder.HasFile(OldPath) && !IsOldPath(options.InstallationKeyPath) && !IsOldPath(StoreKeyPath);

    /// <summary>The file of the app's key store, when that is this package's own file store.</summary>
    private string? StoreKeyPath => (options.InstallationKeyStore as FileInstallationKeyStore)?.KeyPath;

    private bool IsOldPath(string? path) => path is not null && string.Equals(
        RealPath(path), RealPath(OldPath), OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);

    // Root must not take a key from the account that uses it.
    private bool OldKeyIsOurs => OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess || BelongsToRoot(OldPath);

    // An app that already runs keeps running with its old key when there's no better place for one. A container asks for one.
    private bool OldKeyHasNowhereToGo => !IsContainer() && !HasConfiguredKey && FolderForNewKeys() is null;

    private bool CanRetireOldKey => OldKeyIsOurs && !OldKeyHasNowhereToGo;

    private bool HasConfiguredKey =>
        options.InstallationKeyStore is not null || options.InstallationKeyPath is not null || KeyFromVariable() is not null;

    /// <summary>The key with this ID. It says that there's none only when every place could be looked at.</summary>
    public async Task<byte[]> ReadAsync(string keyId, CancellationToken cancellationToken)
    {
        SupprocomSecretsException? unread = null; // A key that is there, or may be, and couldn't be read.
        SupprocomSecretsException? failure = null; // Any other reason.
        SupprocomSecretsException? configuredFailure = null;
        bool configured = true; // The first candidate is the place that the app configured.
        // Each own key's name is known, so its folder isn't listed: entering it is enough.
        IEnumerable<Func<Task<byte[]?>>> own = KeyFolders()
            .Select(folder => OwnKeyCandidate(Path.Combine(folder, $"{keyId}.key"), cancellationToken));
        foreach (Func<Task<byte[]?>> candidate in ChosenCandidates(cancellationToken).Concat(own))
        {
            try
            {
                if (await candidate().ConfigureAwait(false) is { } key && EnvValueCipher.KeyId(key) == keyId)
                    return key;
            }
            catch (SupprocomSecretsException exception) when (exception.Code == "InstallationKeyUnavailable")
            {
                if (configured)
                    configuredFailure = exception;
            }
            catch (SupprocomSecretsException exception) when (CouldNotBeRead(exception))
            {
                unread ??= exception;
            }
            catch (SupprocomSecretsException exception)
            {
                failure ??= exception;
            }

            configured = false;
        }

        if (unread is not null)
            throw unread;

        SupprocomSecretsException? store = options.InstallationKeyStore is null ? null : configuredFailure;
        (string message, Exception? unseen) = MissingKey(keyId, store?.Message);
        if (unseen is not null)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyReadFailed", unseen),
                message,
                store is null ? unseen : new AggregateException(unseen, store));
        }

        throw failure ?? (store is null
            ? new SupprocomSecretsException("InstallationKeyUnavailable", message)
            : new SupprocomSecretsException("InstallationKeyUnavailable", message, store));
    }

    /// <summary>Opens a file that 0.1.x encrypted as a whole. It doesn't name its key, so each known key is tried.</summary>
    public async Task<string> OpenOldFileAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        SupprocomSecretsException? unread = null; // A key, or a folder of keys, that couldn't be looked at.
        SupprocomSecretsException? failure = null; // Any other reason.
        List<Func<Task<byte[]?>>> candidates = [.. ChosenCandidates(cancellationToken)];
        foreach (string folder in KeyFolders())
        {
            try
            {
                candidates.AddRange(KeyFiles(folder).Select(file => OwnKeyCandidate(file, cancellationToken)));
            }
            catch (SupprocomSecretsException exception)
            {
                unread ??= exception;
            }
        }

        for (int place = 0; place < candidates.Count; place++)
        {
            try
            {
                Func<Task<byte[]?>> candidate = candidates[place];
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
            catch (SupprocomSecretsException exception) when (CouldNotBeRead(exception))
            {
                unread ??= exception;
            }
            catch (SupprocomSecretsException exception)
            {
                // The first candidate is the place that the app configured.
                if (place == 0 && exception.Code == "InstallationKeyUnavailable")
                    unread ??= UnseenKeyPath();
                failure ??= exception;
            }
        }

        // The key may be where nothing could be read, so that comes before every other reason.
        throw unread ?? failure ?? new SupprocomSecretsException(
            "InstallationKeyUnavailable",
            $"'{path}' is encrypted, and its key isn't available to this account.");
    }

    private static bool CouldNotBeRead(SupprocomSecretsException exception) =>
        exception.Code is "InstallationKeyReadDenied" or "InstallationKeyReadFailed";

    // "There's no key at InstallationKeyPath" may only mean that this account can't look there.
    private SupprocomSecretsException? UnseenKeyPath()
    {
        if (options.InstallationKeyStore is not null || KeyFromVariable() is not null || options.InstallationKeyPath is not { } path)
            return null;
        (string sentence, Exception? unseen) = LookedAt(Path.GetFullPath(path));
        return unseen is null ? null : new SupprocomSecretsException(
            SecretFileRuntime.CodeOf("InstallationKeyReadFailed", unseen), sentence, unseen);
    }

    // Says only what was looked at, and asks only for what this app would read.
    private (string Message, Exception? Unseen) MissingKey(string keyId, string? storeFailure)
    {
        Exception? unseen = null;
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
            Look(Path.GetFullPath(path));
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
            Look(OldPath);
        foreach (string folder in folders)
            Look(Path.Combine(folder, $"{keyId}.key"));
        sentences.Add(remedy);
        return (string.Join(" ", sentences), unseen);

        void Look(string path)
        {
            (string sentence, Exception? error) = LookedAt(path);
            sentences.Add(sentence);
            unseen ??= error;
        }
    }

    // File.Exists also says no when this account may not look, so it can't tell the two apart.
    // With the sentence comes the error when the place couldn't be looked at, so that the text and the code agree.
    private static (string Sentence, Exception? Unseen) LookedAt(string path)
    {
        try
        {
            return SecretFolder.AttributesOf(path).HasFlag(FileAttributes.Directory)
                ? ($"'{path}' is a folder, not a key file.", null) // Docker makes one where a mounted file is missing.
                : ($"'{path}' holds another key.", null);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return ($"'{path}' isn't there.", null);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            return ($"'{path}' can't be opened by this account; check the rights on the file and its folders.", exception);
        }
    }

    /// <summary>The keys in a folder, none when there's no folder. A folder that can't be listed isn't an empty one.</summary>
    private static string[] KeyFiles(string folder)
    {
        try
        {
            return SecretFolder.Files(folder, "*.key");
        }
        catch (DirectoryNotFoundException)
        {
            return [];
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or IOException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyReadFailed", exception),
                $"'{folder}' can't be listed by this account, so the key may be in it; check the rights on the folder.",
                exception);
        }
    }

    // A warning never stops a start.
    private static string[] KeyFilesToWarnAbout(string folder)
    {
        try
        {
            return KeyFiles(folder);
        }
        catch (SupprocomSecretsException)
        {
            return [];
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
        if (_oldKeyStillNeeded)
            return; // RetireOldKeyAsync has said why it's there.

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
        else if (StoreKeyPath is { } stored && IsInAppFolder(stored))
        {
            warn(new SupprocomSecretsNotice("KeyInProtectedFolder", $"The key of InstallationKeyStore, '{stored}', is in the folder it protects, so a copy of the folder can be read."));
        }
        else if (options.InstallationKeyStore is null && KeyFromVariable() is null &&
                 options.InstallationKeyPath is { } path && IsInAppFolder(path))
        {
            warn(new SupprocomSecretsNotice("KeyInProtectedFolder", $"InstallationKeyPath '{path}' is in the folder it protects, so a copy of the folder can be read."));
        }
        else if (!HasConfiguredKey && KeyFolders().Where(IsInAppFolder).SelectMany(KeyFilesToWarnAbout).ToArray() is { Length: > 0 } inside)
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
            return await FileStore(OldPath).ReadExistingKeyToWriteWithAsync(cancellationToken).ConfigureAwait(false);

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
        Func<string, byte[], FilePermissionSnapshot, Task> replace,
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
            // With no other copy of the key, the files that can't be converted keep it where it is.
            List<(string Path, string Code)>? stillNeeding = own is null ? [] : null;
            foreach (string path in Directory.GetFiles(environmentDirectory))
            {
                if (path == OldPath || Path.GetFileName(path) == FileLock.Name)
                    continue;
                byte[] content;
                FilePermissionSnapshot rights;
                try
                {
                    (content, rights) = await FilePermissionSnapshot.ReadAsync(path, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (own is not null && exception is IOException or UnauthorizedAccessException)
                {
                    warn(new SupprocomSecretsNotice(
                        "FileNotChecked",
                        $"'{path}' couldn't be read while the old key was replaced ({exception.GetType().Name}). If it holds encrypted settings, the kept key still opens it."));
                    continue;
                }

                if (EncryptAgain(path, content, old, key, stillNeeding) is { } changed)
                    await replace(path, changed, rights).ConfigureAwait(false);
            }

            _oldKeyStillNeeded = stillNeeding is { Count: > 0 };
            if (stillNeeding is { Count: > 0 })
            {
                string files = string.Join(", ", stillNeeding.Select(file => $"'{file.Path}'"));
                string codes = string.Join(", ", stillNeeding.Select(file => file.Code).Distinct());
                (string need, string them) = stillNeeding.Count == 1 ? ("needs", "that file") : ("need", "those files");
                warn(new SupprocomSecretsNotice(
                    "OldKeyStillNeeded",
                    $"'{OldPath}' stays, because {files} still {need} it and couldn't be converted ({codes}). Repair or delete {them}, and the key is removed at the next start. Until then, a copy of this folder can be read."));
                return;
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

    /// <summary>
    /// The same content under the new key, or <see langword="null"/> when there is nothing to convert or it can't be
    /// converted. A file that still needs the old key is added to <paramref name="stillNeeding"/>, which is
    /// <see langword="null"/> when another copy of that key is kept.
    /// </summary>
    private byte[]? EncryptAgain(string path, byte[] content, byte[] old, byte[] key, List<(string Path, string Code)>? stillNeeding)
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
        catch (SupprocomSecretsException exception)
        {
            // An envelope that the old key doesn't open, or a file that doesn't name it, gets no help from that key.
            if (SecretFileProtectionCodec.IsEnvelope(content) ||
                content.AsSpan().IndexOf(Encoding.ASCII.GetBytes($"{EnvValueCipher.Prefix}{EnvValueCipher.KeyId(old)}:")) < 0)
            {
                return null;
            }

            if (stillNeeding is null)
            {
                warn(new SupprocomSecretsNotice(
                    "FileNotChecked",
                    $"'{path}' couldn't be converted while the old key was replaced ({exception.Code}). The kept key still opens its values."));
            }
            else
            {
                stillNeeding.Add((path, exception.Code));
            }

            return null;
        }
    }

    // The places outside the own key folders: the configured one, and the key that 0.1.x kept beside the file.
    private IEnumerable<Func<Task<byte[]?>>> ChosenCandidates(CancellationToken cancellationToken)
    {
        yield return () => ReadConfiguredAsync(create: false, cancellationToken);
        if (HasOldKey)
            yield return async () => await FileStore(OldPath).ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
    }

    private Func<Task<byte[]?>> OwnKeyCandidate(string path, CancellationToken cancellationToken) =>
        async () => await ReadOwnAsync(path, cancellationToken).ConfigureAwait(false);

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
            if (create && store is FileInstallationKeyStore file)
                return await file.GetOrCreateKeyToWriteWithAsync(cancellationToken).ConfigureAwait(false);
            return create
                ? await store.GetOrCreateKeyAsync(cancellationToken).ConfigureAwait(false)
                : await store.ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false);
        }

        if (KeyFromVariable() is { } key)
            return key;
        if (options.InstallationKeyPath is not { } path)
            return null;
        return create
            ? await FileStore(path).GetOrCreateKeyToWriteWithAsync(cancellationToken).ConfigureAwait(false)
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
        // UGG override: UGG3106
        // Guard: leaves out the data folder of an account whose home can't be used.
        // From: the operating system's answer when the folder is asked for.
        // Not fixed there: the account has no home that it can write to.
        // Proof: PromiseTests.AHomeThatCannotBeCreatedLeavesNoPlaceForAKey
        // Trace: without another place for a key, the start fails with KeyLocationUnavailable.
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

    private static string? OwnKey(string keyId) => KeyFolders().Select(folder => Path.Combine(folder, $"{keyId}.key")).FirstOrDefault(SecretFolder.HasFile);

    private bool IsInAppFolder(string path) => IsInside(path, environmentDirectory) || IsInside(path, AppContext.BaseDirectory);

    private static bool IsInside(string path, string folder)
    {
        string root = Path.TrimEndingDirectorySeparator(RealPath(folder));
        return (RealPath(path) + Path.DirectorySeparatorChar).StartsWith(
            Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar,
            OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The path without links in it, so that a folder is recognized under any of its names.</summary>
    internal static string RealPath(string path)
    {
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (Path.GetDirectoryName(path) is not { } parent)
            return path;
        string real = Path.Combine(RealPath(parent), Path.GetFileName(path));
        FileSystemInfo item = Directory.Exists(real) ? new DirectoryInfo(real) : new FileInfo(real);
        return item.Exists && item.LinkTarget is not null && item.ResolveLinkTarget(returnFinalTarget: true) is { } target
            ? RealPath(target.FullName)
            : real;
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

    private static bool BelongsToRoot(string path) => SecretFolder.OwnerOfPath(path) == 0;

    /// <summary>The user ID that owns a file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? OwnerOf(string path) => StatusOf(path, StatusFields.Owner)?.Owner;

    /// <summary>
    /// In a folder that every account can write to, anybody can put a file or a link. The account that <paramref name="owner"/>
    /// names is a stranger there unless it's the app's, root or the folder's owner; only a stranger is returned.
    /// </summary>
    internal static uint? StrangerIn(string folder, Func<uint?> owner) =>
        !OperatingSystem.IsWindows() && File.GetUnixFileMode(folder).HasFlag(UnixFileMode.OtherWrite) &&
        owner() is { } id && id != 0 && id != InstalledProviders.EffectiveUser() &&
        OwnerOf(folder) is { } holder && id != holder ? id : null;

    /// <summary>The user ID that owns an open key file. The tests replace it.</summary>
    internal static Func<SecretFile, uint?> KeyOwnerOf { get; set; } = file => file.Owner;

    /// <summary>The user ID that owns a link itself, not what it leads to.</summary>
    internal static uint? LinkOwnerOf(string path) =>
        SecretFolder.LinkOwnerOf(path, StatusOf(path, StatusFields.Owner, StatusLookup.LinkItself)?.Owner);

    /// <summary>How many names a file has, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? NameCountOf(string path) => StatusOf(path, StatusFields.Links)?.LinkCount;

    /// <summary>The group ID of a file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? GroupOf(string path) => StatusOf(path, StatusFields.Group)?.Group;

    /// <summary>The user ID that owns an open file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? OwnerOf(SafeFileHandle file) => StatusOf(file, StatusFields.Owner)?.Owner;

    /// <summary>The group ID of an open file, or <see langword="null"/> when that can't be found out.</summary>
    internal static uint? GroupOf(SafeFileHandle file) => StatusOf(file, StatusFields.Group)?.Group;

    private static FileStatus? StatusOf(string path, StatusFields wanted, StatusLookup lookup = StatusLookup.FollowLinks)
    {
        const int currentDirectory = -100;
        // UGG override: UGG7001
        // Why: Linux defines this number for the current folder.
        return StatusFrom((out FileStatus status) => Statx(currentDirectory, path, lookup, wanted, out status));
    }

    private static FileStatus? StatusOf(SafeFileHandle file, StatusFields wanted) =>
        StatusFrom((out FileStatus status) => StatxOpen(file, "", StatusLookup.OpenFile, wanted, out status));

    private delegate int StatusCall(out FileStatus status);

    private static FileStatus? StatusFrom(StatusCall statx)
    {
        if (!OperatingSystem.IsLinux())
            return null;
        try
        {
            return statx(out FileStatus status) == 0 ? status : null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }

    // The names and numbers below are those of Linux, in linux/stat.h and linux/fcntl.h.
    [Flags]
    private enum StatusFields : uint
    {
        Links = 0x4,
        Owner = 0x8,
        Group = 0x10
    }

    [Flags]
    private enum StatusLookup
    {
        FollowLinks = 0,
        LinkItself = 0x100,
        OpenFile = 0x1000 // The handle itself, not a name under it.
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
    }

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int Statx(int directory, string path, StatusLookup lookup, StatusFields mask, out FileStatus status);

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int StatxOpen(SafeFileHandle file, string path, StatusLookup lookup, StatusFields mask, out FileStatus status);
}
