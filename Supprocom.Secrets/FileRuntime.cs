using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Unicode;
using Microsoft.Extensions.Configuration;

namespace Supprocom.Secrets;

public sealed class SupprocomSecretFileStore : ISecretStore
{
    private readonly SecretFileRuntime _runtime;
    private readonly SupprocomSecretsOptions _options;

    public SupprocomSecretFileStore(SupprocomSecretsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _runtime = new SecretFileRuntime(options);
    }

    /// <summary>
    /// Reads a copy that was kept when a file was imported, upgraded or reset, such as <c>.pre-supprocom-import-…</c>.
    /// The copies are encrypted, and this returns their original text.
    /// </summary>
    public Task<string> ReadKeptCopyAsync(string fileName, CancellationToken cancellationToken = default) =>
        _runtime.ReadKeptCopyAsync(fileName, cancellationToken);

    public async Task<IReadOnlyDictionary<string, string>> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        FileLoadResult result = await _runtime.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (result.SourceDirective is not null)
        {
            throw new SupprocomSecretsException(
                "ExternalProviderPointer",
                "The local file contains SUPPROCOM_SECRET_SOURCE, so it doesn't hold all settings. Read them from IConfiguration, or read this file with ReadDocumentAsync.");
        }

        return new ReadOnlyDictionary<string, string>(
            new Dictionary<string, string>(result.Values, StringComparer.OrdinalIgnoreCase));
    }

    public async Task SetAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);
        await _runtime.MutateAsync(key, value, cancellationToken).ConfigureAwait(false);
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        return _runtime.MutateAsync(key, value: null, cancellationToken);
    }

    public Task<string> ReadDocumentAsync(CancellationToken cancellationToken = default) =>
        _runtime.ReadDocumentAsync(cancellationToken);

    public Task ReplaceDocumentAsync(string document, CancellationToken cancellationToken = default) =>
        _runtime.ReplaceDocumentAsync(document, cancellationToken);

    public Task UpdateDocumentAsync(
        Func<IReadOnlyList<SupprocomSecretSetting>, IReadOnlyList<SupprocomSecretSetting>> update,
        CancellationToken cancellationToken = default) =>
        _runtime.UpdateDocumentAsync(update, cancellationToken);

    public Task<SecretFileProtectionState> GetStateAsync(
        CancellationToken cancellationToken = default) =>
        _runtime.GetStateAsync(cancellationToken);

    public Task UnprotectAsync(CancellationToken cancellationToken = default) =>
        _runtime.UnprotectAsync(cancellationToken);

    public Task ChangeKeyAsync(CancellationToken cancellationToken = default) =>
        _runtime.ChangeKeyAsync(cancellationToken);
}

/// <summary>Reads and changes the files of one environment folder.</summary>
internal sealed class SecretFileRuntime
{
    /// <summary>The template of <c>.env.development</c>, as the build targets of the package name it.</summary>
    private const string DevelopmentReplacementTemplateName = ".env.development.template";

    internal static Func<CancellationToken, Task>? ImportPreservationBeforeInstallHook { get; set; }

    internal static Func<CancellationToken, Task>? UnprotectBeforeInstallHook { get; set; }

    internal static Action<string>? BeforeChangeKeyStepHook { get; set; }

    /// <summary>The adapters that were registered with the call that loaded a settings folder.</summary>
    private static readonly ConcurrentDictionary<string, IReadOnlyList<ISecretStoreProvider>> Registered =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly SupprocomSecretsOptions _options;
    private readonly SupprocomSecretFileOptions _fileOptions;
    private readonly InstallationKeys _keys;

    public SecretFileRuntime(SupprocomSecretsOptions options)
    {
        _options = options;
        _fileOptions = options.File;
        _keys = new InstallationKeys(_fileOptions, DirectoryPath, options.Notify);
    }

    public string DirectoryPath => Path.GetFullPath(
        _fileOptions.Directory ?? Path.Combine(AppContext.BaseDirectory, "Environment"));

    private string RegisteredUnder => Path.TrimEndingDirectorySeparator(DirectoryPath);

    /// <summary>Keeps these adapters for later saves into this folder, whatever options they are made with.</summary>
    public void Remember(IReadOnlyList<ISecretStoreProvider> providers)
    {
        if (providers.Count != 0)
            Registered[RegisteredUnder] = [.. providers];
    }

    private string ActivePath => Path.Combine(DirectoryPath, _fileOptions.ActiveName);

    /// <summary>
    /// Whether a file's values are to be encrypted. In Development a plain file stays plain, so that a developer and
    /// their tools can read it, but an encrypted file isn't opened up by starting in Development.
    /// </summary>
    private bool Protects(bool alreadyEncrypted) => _fileOptions.Protection is { } chosen
        ? chosen == SecretFileProtection.InstallationBoundAesGcm
        : alreadyEncrypted || !IsDevelopment;

    private bool IsDevelopment => string.Equals(GetEnvironmentName(), "Development", StringComparison.OrdinalIgnoreCase);

    public async Task<FileLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        InstallationKeys.ValidateOtherKeyVariable();
        DevelopmentSelection? development = SelectDevelopment();

        var names = new List<(string Name, string Template)>();
        if (development is not { Composition: SecretFileComposition.Replace })
            names.Add((_fileOptions.ActiveName, _fileOptions.TemplateName));
        if (development is { } selected)
            names.Add((selected.Name, selected.TemplateName));

        string? source = null;
        bool anyFile = false;
        bool anySaved = false;
        bool anyProtected = false;
        bool anySkippedReadOnly = false;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string name, string template) in names)
        {
            (OpenedFile file, bool saved) = await LoadFileAsync(name, template, recover: true, cancellationToken).ConfigureAwait(false);
            anyFile |= file.Exists;
            anySaved |= saved;
            anyProtected |= file.IsProtected && file.Exists;
            if (file.Document.SourceDirective is { } directive)
            {
                if (source is not null)
                {
                    throw new SupprocomSecretsException(
                        "DuplicateSecretSource",
                        "SUPPROCOM_SECRET_SOURCE is declared more than once across the composed files.");
                }

                source = directive;
            }

            foreach ((string key, string value) in file.Document.Values)
                values[key] = value;
        }

        if (anyFile && _keys.HasConfiguredPrimaryKey && Protects(anyProtected))
        {
            (bool rotatedOnStart, bool skippedReadOnly) = await ReencryptForConfiguredKeyOnStartAsync(cancellationToken).ConfigureAwait(false);
            anySaved |= rotatedOnStart;
            anySkippedReadOnly |= skippedReadOnly;
        }

        if (InstallationKeys.HasOtherKeyVariable && anyFile && !anySaved && !anySkippedReadOnly && anyProtected)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "OtherKeyNotNeeded",
                "No file needs the key in SUPPROCOM_SECRETS_OTHER_KEY. If you're about to swap the two variables, leave it. Otherwise it can go once every instance has the key in SUPPROCOM_SECRETS_KEY."));
        }

        return new FileLoadResult(values, source, anyFile);
    }

    public async Task<string> ReadDocumentAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        (OpenedFile file, _) = await LoadFileAsync(_fileOptions.ActiveName, _fileOptions.TemplateName, recover: false, cancellationToken)
            .ConfigureAwait(false);
        return file.Document.RawText;
    }

    public Task ReplaceDocumentAsync(string document, CancellationToken cancellationToken) =>
        SavingAsync(inPlace => ReplaceAsync(document, inPlace, cancellationToken));

    private async Task ReplaceAsync(string document, Action inPlace, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        document = SecretDocumentEditor.Modernize(document, ActivePath, legacy: false);
        ParsedSecretDocument after = SecretDocumentParser.Parse(document, ActivePath);
        ValidateDocumentSemantics(after);
        CreateDirectory();
        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] current = [];
        FilePermissionSnapshot? rights = null;
        using (SecretFile? file = OpenToRead(held.Folder, held.Name, "EnvFileReadFailed"))
        {
            if (file is not null)
                (current, rights) = await ReadWithRightsAsync(file, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        }

        // The old values are only opened when a variable stands against one of the new ones.
        if (EnvironmentRefusal(after.Values, after.Values.Keys) is { } conflict)
        {
            OpenedFile old;
            try
            {
                old = await OpenAsync(current, ActivePath, cancellationToken).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException)
            {
                throw conflict; // The old values can't be read, as before a repair, so every setting counts as new.
            }

            if (EnvironmentRefusal(after.Values, Saved(old.Document.Values, after, named: null)) is { } refusal)
                throw refusal;
        }

        string? keyId = KeyIdOf(current);
        bool protect = Protects(keyId is not null || SecretFileProtectionCodec.IsEnvelope(current));
        await SaveAsync(held, ActivePath, document, OpenedFile.Missing(ActivePath, protect) with { KeyId = keyId, Rights = rights }, cancellationToken, inPlace).ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
    }

    public async Task<SecretFileProtectionState> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        using SecretFile? file = OpenToRead(held.Folder, held.Name, "ProtectionFileReadFailed");
        if (file is null)
            return SecretFileProtectionState.Missing;
        (byte[] content, _) = await ReadWithRightsAsync(file, "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false);
        return Classify(content, ActivePath);
    }

    public async Task UnprotectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        if (_fileOptions.Protection == SecretFileProtection.None)
        {
            throw new SupprocomSecretsException(
                "ProtectionConfigurationMismatch",
                "Unprotect requires installation-bound AES-GCM protection to be configured.");
        }

        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] content;
        FilePermissionSnapshot rights;
        using (SecretFile? file = OpenToRead(held.Folder, held.Name, "ProtectionFileReadFailed"))
        {
            if (file is null)
            {
                throw new SupprocomSecretsException(
                    "ProtectionFileMissing",
                    $"Cannot unprotect active file '{ActivePath}' because it does not exist.");
            }

            (content, rights) = await ReadWithRightsAsync(file, "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false);
        }

        if (Classify(content, ActivePath) == SecretFileProtectionState.Plaintext && KeyIdOf(content) is null)
        {
            throw new SupprocomSecretsException(
                "ProtectionFileAlreadyPlaintext",
                $"Active file '{ActivePath}' is already plaintext.");
        }

        string text = SecretFileProtectionCodec.IsEnvelope(content)
            ? await OpenOldTextAsync(content, ActivePath, cancellationToken).ConfigureAwait(false)
            : (await OpenAsync(content, ActivePath, cancellationToken).ConfigureAwait(false)).Document.RawText;
        await InstallAsync(
                held.Folder,
                held.Name,
                Encoding.UTF8.GetBytes(text),
                rights,
                keep: null,
                UnprotectBeforeInstallHook,
                "ProtectionUnprotectWriteFailed",
                cancellationToken)
            .ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
    }

    public async Task ChangeKeyAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        InstallationKeys.ValidateOtherKeyVariable();
        if (!SecretFolder.HasFile(ActivePath))
            throw new SupprocomSecretsException("EnvFileMissing", $"There is no '{ActivePath}'.");

        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] activeContent;
        FilePermissionSnapshot activeRights;
        using (SecretFile? activeFile = OpenToRead(held.Folder, held.Name, "EnvFileReadFailed"))
        {
            if (activeFile is null)
                throw new SupprocomSecretsException("EnvFileMissing", $"There is no '{ActivePath}'.");
            (activeContent, activeRights) = await ReadWithRightsAsync(activeFile, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        }

        bool isProtected = Protects(KeyIdOf(activeContent) is not null || SecretFileProtectionCodec.IsEnvelope(activeContent));
        if (!isProtected)
            return;

        if (_fileOptions.InstallationKeyStore is not null)
        {
            throw new SupprocomSecretsException(
                "KeyManagedByApp",
                "This app keeps its key in a key store of its own, so the app has to change it there.");
        }

        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(InstallationKeys.Variable)))
        {
            throw new SupprocomSecretsException(
                "KeyComesFromVariable",
                "The key comes from SUPPROCOM_SECRETS_KEY, which the app can't change. Set SUPPROCOM_SECRETS_OTHER_KEY to the new key and restart. Then swap the two variables and restart again.");
        }

        var keysById = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var documents = new List<RotationDocument>();
        var copies = new List<RotationCopy>();
        var unopenedCopies = new List<string>();
        byte[]? newKey = null;
        try
        {
            string? currentOldId = null;
            string? firstCommentId = null;

            string activeText = await OpenDocumentTextForRotationAsync(activeContent, ActivePath, cancellationToken).ConfigureAwait(false);
            (currentOldId, firstCommentId) = await CollectAndVerifyRotationKeysAsync(
                activeText, ActivePath, keysById, currentOldId, firstCommentId, cancellationToken).ConfigureAwait(false);
            documents.Add(new RotationDocument(_fileOptions.ActiveName, ActivePath, activeText, activeRights, IsActive: true));

            foreach (string devName in ExistingDevelopmentFileNames(held.Settings))
            {
                string devPath = Path.Combine(DirectoryPath, devName);
                (SecretFolder devFolder, string targetName) = Locate(devPath);
                using (devFolder)
                {
                    if (devFolder.Path == held.Folder.Path && targetName == held.Name)
                        continue;
                    byte[] devBytes;
                    FilePermissionSnapshot devRights;
                    using (SecretFile? devFile = OpenToRead(devFolder, targetName, "EnvFileReadFailed"))
                    {
                        if (devFile is null)
                            continue;
                        (devBytes, devRights) = await ReadWithRightsAsync(devFile, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
                    }

                    if (devBytes.Length == 0)
                        continue;
                    string devText = await OpenDocumentTextForRotationAsync(devBytes, devPath, cancellationToken).ConfigureAwait(false);
                    (currentOldId, firstCommentId) = await CollectAndVerifyRotationKeysAsync(
                        devText, devPath, keysById, currentOldId, firstCommentId, cancellationToken).ConfigureAwait(false);
                    documents.Add(new RotationDocument(devName, devPath, devText, devRights, IsActive: false));
                }
            }

            foreach (string copyName in KeptCopies(held.Settings))
            {
                if (held.Settings.LinkTarget(copyName) is not null)
                    continue;
                string copyPath = Path.Combine(DirectoryPath, copyName);
                byte[] copyBytes;
                FilePermissionSnapshot copyRights;
                using (SecretFile? copyFile = OpenToRead(held.Settings, copyName, "KeptCopyReadFailed"))
                {
                    if (copyFile is null)
                        continue;
                    (copyBytes, copyRights) = await ReadWithRightsAsync(copyFile, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
                }

                if (copyBytes.Length == 0)
                    continue;
                if (SecretFileProtectionCodec.IsEnvelope(copyBytes))
                {
                    string plainText;
                    try
                    {
                        plainText = await _keys.OpenOldFileAsync(copyBytes, copyPath, cancellationToken).ConfigureAwait(false);
                    }
                    catch (SupprocomSecretsException)
                    {
                        unopenedCopies.Add(copyPath);
                        continue;
                    }

                    copies.Add(new RotationCopy(copyName, copyPath, Encoding.UTF8.GetBytes(plainText), copyRights, WasPlain: false));
                }
                else if (Utf8.IsValid(copyBytes))
                {
                    copies.Add(new RotationCopy(copyName, copyPath, copyBytes, copyRights, WasPlain: true));
                }
                else
                {
                    unopenedCopies.Add(copyPath);
                }
            }

            string? effectiveOldId = currentOldId ?? firstCommentId;
            byte[]? effectiveOldKey = effectiveOldId is not null ? keysById.GetValueOrDefault(effectiveOldId) : null;
            (byte[] createdKey, string newPath, string? oldPath) = await _keys
                .CreateRotatedKeyAsync(effectiveOldId, effectiveOldKey, BeforeChangeKeyStepHook, cancellationToken)
                .ConfigureAwait(false);
            newKey = createdKey;

            foreach (RotationDocument doc in documents)
            {
                // Every value in use was opened above, so what can't be opened here is a comment.
                string updatedText = InstallationKeys.ReencryptDocumentText(
                    doc.Text, doc.Path, keysById, createdKey, encryptPlainValues: true, damagedStays: true);
                BeforeChangeKeyStepHook?.Invoke($"write-file:{doc.FileName}");
                byte[] updatedBytes = Encoding.UTF8.GetBytes(updatedText);
                if (doc.IsActive)
                {
                    await InstallAsync(held.Folder, held.Name, updatedBytes, doc.Rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                        .ConfigureAwait(false);
                }
                else
                {
                    (SecretFolder devFolder, string targetName) = Locate(doc.Path);
                    using (devFolder)
                    {
                        await InstallAsync(devFolder, targetName, updatedBytes, doc.Rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
            }

            foreach (RotationCopy copy in copies)
            {
                if (copy.WasPlain)
                    copy.Rights.CloseToOthers();
                BeforeChangeKeyStepHook?.Invoke($"write-file:{copy.FileName}");
                byte[] encrypted = SecretFileProtectionCodec.Encrypt(copy.PlainBytes, createdKey);
                await InstallAsync(held.Settings, copy.FileName, encrypted, copy.Rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                    .ConfigureAwait(false);
            }

            foreach (RotationDocument doc in documents)
                await VerifyRotatedDocumentAsync(held, doc, createdKey, cancellationToken).ConfigureAwait(false);
            foreach (RotationCopy copy in copies)
                await VerifyRotatedCopyAsync(held.Settings, copy, createdKey, cancellationToken).ConfigureAwait(false);

            WarnIfSavedWithoutLock(held, ActivePath);

            string message = oldPath is not null
                ? $"The key is now '{newPath}'. The old one, '{oldPath}', still opens old copies of the settings, so keep it as long as a backup needs it. If it has leaked, change the passwords too."
                : $"The key is now '{newPath}'. If an old key has leaked, change the passwords too.";
            if (unopenedCopies.Count != 0)
                message += " " + string.Join(" ", unopenedCopies.Select(copy => $"'{copy}' couldn't be opened and is unchanged."));
            _options.Notify(new SupprocomSecretsNotice("KeyChanged", message));
        }
        finally
        {
            if (newKey is not null)
                CryptographicOperations.ZeroMemory(newKey);
            foreach (byte[] key in keysById.Values)
                CryptographicOperations.ZeroMemory(key);
            foreach (RotationCopy copy in copies)
                CryptographicOperations.ZeroMemory(copy.PlainBytes);
        }
    }

    private async Task<string> OpenDocumentTextForRotationAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        if (SecretFileProtectionCodec.IsEnvelope(content))
            return await OpenOldTextAsync(content, path, cancellationToken).ConfigureAwait(false);

        string text = DecodeText(content, path, "InvalidDocumentEncoding");
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(text, path);
        ValidateDocumentSemantics(parsed);
        return text;
    }

    private async Task<(string? CurrentOldId, string? FirstCommentId)> CollectAndVerifyRotationKeysAsync(
        string text,
        string path,
        Dictionary<string, byte[]> keysById,
        string? currentOldId,
        string? firstCommentId,
        CancellationToken cancellationToken)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(text, path);
        foreach ((string name, string value) in parsed.Values)
        {
            if (!EnvValueCipher.IsEncrypted(value))
                continue;
            string id = EnvValueCipher.KeyIdOf(name, value);
            currentOldId ??= id;
            if (!keysById.TryGetValue(id, out byte[]? key))
            {
                key = await _keys.ReadAsync(id, cancellationToken).ConfigureAwait(false);
                keysById[id] = key;
            }

            _ = EnvValueCipher.Decrypt(name, value, key);
        }

        foreach ((string name, EnvValue value) in parsed.Comments)
        {
            if (!EnvValueCipher.IsEncrypted(value.Text))
                continue;
            if (EnvValueCipher.TryKeyIdOf(value.Text) is not { } id)
                continue;

            if (!keysById.ContainsKey(id))
            {
                // UGG override: UGG3106
                // Why: a switched-off value whose key isn't on this machine stays as it is.
                try
                {
                    keysById[id] = await _keys.ReadAsync(id, cancellationToken).ConfigureAwait(false);
                }
                catch (SupprocomSecretsException exception) when (IsKeyNotHere(exception))
                {
                    continue;
                }
            }

            firstCommentId ??= id;
        }

        return (currentOldId, firstCommentId);
    }

    private static async Task VerifyRotatedDocumentAsync(
        HeldFiles held, RotationDocument doc, byte[] newKey, CancellationToken cancellationToken)
    {
        byte[] verifyBytes;
        try
        {
            if (doc.IsActive)
            {
                using SecretFile? file = OpenToRead(held.Folder, held.Name, "EnvFileWriteFailed")
                    ?? throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{doc.Path}' couldn't be verified after changing the key.");
                verifyBytes = await file.ReadAllAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                (SecretFolder devFolder, string targetName) = Locate(doc.Path);
                using (devFolder)
                {
                    using SecretFile? file = OpenToRead(devFolder, targetName, "EnvFileWriteFailed")
                        ?? throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{doc.Path}' couldn't be verified after changing the key.");
                    verifyBytes = await file.ReadAllAsync(cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{doc.Path}' couldn't be verified after changing the key ({exception.GetType().Name}).", exception);
        }

        try
        {
            string verifyText = DecodeText(verifyBytes, doc.Path, "EnvFileWriteFailed");
            ParsedSecretDocument verified = SecretDocumentParser.Parse(verifyText, doc.Path);
            foreach ((string name, string value) in verified.Values)
            {
                if (value.Length == 0)
                    continue;
                if (!EnvValueCipher.IsEncrypted(value))
                    throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{doc.Path}' still holds a plain value for '{name}' after changing the key.");
                _ = EnvValueCipher.Decrypt(name, value, newKey);
            }
        }
        catch (SupprocomSecretsException exception) when (exception.Code != "EnvFileWriteFailed")
        {
            throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{doc.Path}' couldn't be verified with the new key ({exception.Code}).", exception);
        }
    }

    private static async Task VerifyRotatedCopyAsync(
        SecretFolder settings, RotationCopy copy, byte[] newKey, CancellationToken cancellationToken)
    {
        byte[] verifyBytes;
        try
        {
            using SecretFile? file = OpenToRead(settings, copy.FileName, "EnvFileWriteFailed")
                ?? throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{copy.Path}' couldn't be verified after changing the key.");
            verifyBytes = await file.ReadAllAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{copy.Path}' couldn't be verified after changing the key ({exception.GetType().Name}).", exception);
        }

        try
        {
            _ = SecretFileProtectionCodec.Decrypt(verifyBytes, newKey, copy.Path);
        }
        catch (SupprocomSecretsException exception)
        {
            throw new SupprocomSecretsException("EnvFileWriteFailed", $"'{copy.Path}' couldn't be verified with the new key ({exception.Code}).", exception);
        }
    }

    private List<string> ExistingDevelopmentFileNames(SecretFolder settings)
    {
        if (!settings.Exists)
            return [];
        if (_fileOptions.DevelopmentName is { } devName && !devName.Equals(_fileOptions.ActiveName, StringComparison.Ordinal))
            return settings.Has(devName) ? [devName] : [];
        return
        [
            .. new[] { ".dev.env", ".env.development" }
                .Where(name => !name.Equals(_fileOptions.ActiveName, StringComparison.Ordinal) && settings.Has(name))
        ];
    }

    private async Task<(bool Rotated, bool SkippedReadOnly)> ReencryptForConfiguredKeyOnStartAsync(CancellationToken cancellationToken)
    {
        if (!Directory.Exists(DirectoryPath))
            return (false, false);

        byte[]? primaryKey = await _keys.ReadConfiguredPrimaryKeyAsync(cancellationToken).ConfigureAwait(false);
        if (primaryKey is null)
            return (false, false);

        var keysById = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        bool rotated = false;
        bool skippedReadOnly = false;
        bool warnedReadOnly = false;
        try
        {
            string primaryId = EnvValueCipher.KeyId(primaryKey);
            using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);

            var targets = new List<(string Path, bool IsActive)>();
            if (held.Settings.Has(_fileOptions.ActiveName))
                targets.Add((ActivePath, true));
            foreach (string devName in ExistingDevelopmentFileNames(held.Settings))
                targets.Add((Path.Combine(DirectoryPath, devName), false));

            foreach ((string targetPath, bool isActive) in targets)
            {
                (bool fileRotated, bool fileSkipped) = await ReencryptFileOnStartAsync(
                    held, targetPath, isActive, primaryKey, primaryId, keysById, cancellationToken).ConfigureAwait(false);
                rotated |= fileRotated;
                if (fileSkipped)
                {
                    skippedReadOnly = true;
                    NotifyReadOnlyOnce(targetPath);
                }
            }

            foreach (string copyName in KeptCopies(held.Settings))
            {
                if (held.Settings.LinkTarget(copyName) is not null)
                    continue;
                string copyPath = Path.Combine(DirectoryPath, copyName);
                byte[] copyBytes;
                FilePermissionSnapshot copyRights;
                try
                {
                    using SecretFile? copyFile = OpenToRead(held.Settings, copyName, "KeptCopyReadFailed");
                    if (copyFile is null)
                        continue;
                    (copyBytes, copyRights) = await ReadWithRightsAsync(copyFile, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
                }
                catch (SupprocomSecretsException exception) when (exception.Code is "KeptCopyReadDenied" or "KeptCopyReadFailed")
                {
                    _options.Notify(new SupprocomSecretsNotice(exception.Code, exception.Message));
                    continue;
                }

                if (copyBytes.Length == 0 || !SecretFileProtectionCodec.IsEnvelope(copyBytes))
                    continue;
                string? plainText = await TryOpenWithOtherKeyAsync(copyBytes, primaryKey, copyPath, cancellationToken).ConfigureAwait(false);
                if (plainText is null)
                    continue;

                if (!held.Settings.CanCreateFile())
                {
                    skippedReadOnly = true;
                    NotifyReadOnlyOnce(copyPath);
                    continue;
                }

                byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
                try
                {
                    byte[] encrypted = SecretFileProtectionCodec.Encrypt(plainBytes, primaryKey);
                    await InstallAsync(held.Settings, copyName, encrypted, copyRights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                        .ConfigureAwait(false);
                    rotated = true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }
            }

            if (rotated)
                WarnIfSavedWithoutLock(held, ActivePath);
            return (rotated, skippedReadOnly);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(primaryKey);
            foreach (byte[] key in keysById.Values)
                CryptographicOperations.ZeroMemory(key);
        }

        void NotifyReadOnlyOnce(string path)
        {
            if (warnedReadOnly)
                return;
            warnedReadOnly = true;
            _options.Notify(new SupprocomSecretsNotice(
                "FolderNotWritable", $"'{path}' and the copies beside it weren't updated, because this account can't write to their folder."));
        }
    }

    private async Task<(bool Rotated, bool SkippedReadOnly)> ReencryptFileOnStartAsync(
        HeldFiles held,
        string targetPath,
        bool isActive,
        byte[] primaryKey,
        string primaryId,
        Dictionary<string, byte[]> keysById,
        CancellationToken cancellationToken)
    {
        SecretFolder folder;
        string name;
        bool disposeFolder = false;
        if (isActive)
        {
            folder = held.Folder;
            name = held.Name;
        }
        else
        {
            try
            {
                (folder, name) = Locate(targetPath);
            }
            catch (SupprocomSecretsException exception) when (exception.Code is "LinkOfAnotherAccount" or "EnvFileReadDenied" or "EnvFileReadFailed" or "EnvFileIsFolder")
            {
                return (false, false);
            }

            disposeFolder = true;
            if (folder.Path == held.Folder.Path && name == held.Name)
            {
                folder.Dispose();
                return (false, false);
            }
        }

        try
        {
            byte[] content;
            FilePermissionSnapshot rights;
            try
            {
                using SecretFile? file = OpenToRead(folder, name, "EnvFileReadFailed");
                if (file is null)
                    return (false, false);
                (content, rights) = await ReadWithRightsAsync(file, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException exception) when (!isActive && exception.Code is "EnvFileReadDenied" or "EnvFileReadFailed")
            {
                return (false, false);
            }

            if (content.Length == 0)
                return (false, false);

            if (SecretFileProtectionCodec.IsEnvelope(content))
            {
                string? plainText = await TryOpenWithOtherKeyAsync(content, primaryKey, targetPath, cancellationToken).ConfigureAwait(false);
                if (plainText is null)
                    return (false, false);
                if (!folder.CanCreateFile())
                    return (false, true);
                byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
                try
                {
                    byte[] encrypted = SecretFileProtectionCodec.Encrypt(plainBytes, primaryKey);
                    await InstallAsync(folder, name, encrypted, rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                        .ConfigureAwait(false);
                    return (true, false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }
            }

            if (content.AsSpan().IndexOf("encrypted:v1:"u8) < 0 || !Utf8.IsValid(content))
                return (false, false);

            string text = DecodeText(content, targetPath, "InvalidDocumentEncoding");
            ParsedSecretDocument parsed;
            try
            {
                parsed = SecretDocumentParser.Parse(text, targetPath);
            }
            catch (SupprocomSecretsException) when (!isActive)
            {
                return (false, false);
            }

            bool foundKeyToConvert = false;
            foreach ((string keyName, string value) in parsed.Values)
            {
                if (!EnvValueCipher.IsEncrypted(value))
                    continue;
                string id = EnvValueCipher.KeyIdOf(keyName, value);
                if (id == primaryId)
                    continue;
                if (await TryEnsureKeyLoadedAsync(id, keysById, cancellationToken).ConfigureAwait(false))
                    foundKeyToConvert = true;
            }

            foreach ((string keyName, EnvValue value) in parsed.Comments)
            {
                if (!EnvValueCipher.IsEncrypted(value.Text))
                    continue;
                if (EnvValueCipher.TryKeyIdOf(value.Text) is not { } id)
                    continue;

                if (id == primaryId)
                    continue;
                if (await TryEnsureKeyLoadedAsync(id, keysById, cancellationToken).ConfigureAwait(false))
                    foundKeyToConvert = true;
            }

            if (!foundKeyToConvert)
                return (false, false);

            // A damaged value in use still stops the start, when the file is read for its settings.
            string updatedText = InstallationKeys.ReencryptDocumentText(
                text, targetPath, keysById, primaryKey, encryptPlainValues: false, damagedStays: true);
            if (updatedText == text)
                return (false, false);
            if (!folder.CanCreateFile())
                return (false, true);

            await InstallAsync(folder, name, Encoding.UTF8.GetBytes(updatedText), rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
                .ConfigureAwait(false);
            return (true, false);
        }
        finally
        {
            if (disposeFolder)
                folder.Dispose();
        }
    }

    private async Task<bool> TryEnsureKeyLoadedAsync(string id, Dictionary<string, byte[]> keysById, CancellationToken cancellationToken)
    {
        if (keysById.ContainsKey(id))
            return true;
        // UGG override: UGG3106
        // Why: a key that is not on this machine cannot be converted here, so the caller leaves that value unchanged.
        try
        {
            keysById[id] = await _keys.ReadAsync(id, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (SupprocomSecretsException exception) when (IsKeyNotHere(exception))
        {
            return false;
        }
    }

    private async Task<string?> TryOpenWithOtherKeyAsync(byte[] content, byte[] primaryKey, string path, CancellationToken cancellationToken)
    {
        try
        {
            _ = SecretFileProtectionCodec.Decrypt(content, primaryKey, path);
            return null;
        }
        catch (SupprocomSecretsException)
        {
            try
            {
                return await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException)
            {
                return null;
            }
        }
    }

    /// <summary>The settings of a file from 0.1.x, or its exact text when it isn't a .env, such as JSON.</summary>
    private async Task<string> OpenOldTextAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        string text = await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false);
        try
        {
            return SecretDocumentEditor.Modernize(text, path, legacy: true);
        }
        catch (SupprocomSecretsException)
        {
            return text;
        }
    }

    /// <summary>
    /// Runs one save. Its errors say first that nothing was saved, unless the new file is already in place when they are
    /// thrown.
    /// </summary>
    internal static async Task SavingAsync(Func<Action, Task> save)
    {
        bool saved = false;
        try
        {
            await save(() => saved = true).ConfigureAwait(false);
        }
        catch (SupprocomSecretsException exception) when (!saved)
        {
            string message = $"Nothing was saved. {exception.Message}";
            throw exception.InnerException is { } inner
                ? new SupprocomSecretsException(exception.Code, message, inner)
                : new SupprocomSecretsException(exception.Code, message);
        }
    }

    public Task MutateAsync(string key, string? value, CancellationToken cancellationToken) => SavingAsync(inPlace =>
    {
        string name = NormalizeMutationKey(key);
        return ChangeAsync(
            document => SecretDocumentEditor.Set(document.RawText, ActivePath, name, value),
            name,
            inPlace,
            cancellationToken);
    });

    public Task UpdateDocumentAsync(
        Func<IReadOnlyList<SupprocomSecretSetting>, IReadOnlyList<SupprocomSecretSetting>> update,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(update);
        return SavingAsync(inPlace => ChangeAsync(
            document =>
            {
                SupprocomSecretSetting[] before =
                    [.. document.Values.Select(item => new SupprocomSecretSetting(item.Key, item.Value))];
                IReadOnlyList<SupprocomSecretSetting> after = update(Array.AsReadOnly(before))
                    ?? throw new SupprocomSecretsException(
                        "DocumentUpdateResultMissing",
                        "The atomic document update callback returned no settings.");
                Dictionary<string, string> wanted = SecretDocumentSerializer.Normalize(
                    after.Select(setting => new KeyValuePair<string, string>(setting.Key, setting.Value)));
                var changes = document.Values.Keys
                    .Where(name => !wanted.ContainsKey(name))
                    .Select(name => new KeyValuePair<string, string?>(name, null))
                    .Concat(wanted
                        .Where(item => !document.Values.TryGetValue(item.Key, out string? old) || old != item.Value)
                        .Select(item => new KeyValuePair<string, string?>(item.Key, item.Value)));
                return SecretDocumentEditor.Apply(document.RawText, ActivePath, changes);
            },
            named: null,
            inPlace,
            cancellationToken));
    }

    /// <summary>
    /// Saves or deletes a setting in the file, when the next start reads from the files. When it reads from a store,
    /// nothing is changed, and the store is returned.
    /// </summary>
    public Task<StoreRoute?> ChangeUnlessStoredAsync(string key, string? value, Action inPlace, CancellationToken cancellationToken)
    {
        string name = NormalizeMutationKey(key);
        return ChangeAsync(
            document => SecretDocumentEditor.Set(document.RawText, ActivePath, name, value),
            name,
            inPlace,
            cancellationToken,
            stopAtStore: true);
    }

    /// <summary>Opens the active file, changes its text and saves it once, so a failure leaves the file untouched.</summary>
    private async Task<StoreRoute?> ChangeAsync(
        Func<ParsedSecretDocument, string> change, string? named, Action inPlace, CancellationToken cancellationToken,
        bool stopAtStore = false)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        DevelopmentSelection? development = SelectDevelopment();
        // With a store that the environment names, an app may have no settings folder, and a save makes none.
        if (stopAtStore && !Directory.Exists(DirectoryPath) && ProviderRuntime.SelectSource(_options, null) is { } fromEnvironment)
            return new StoreRoute(fromEnvironment, DevelopmentFile: null);
        CreateDirectory();
        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(held.Folder, held.Name, held.Settings, ActivePath, _fileOptions.TemplateName, recover: false, cancellationToken)
            .ConfigureAwait(false);
        (string Path, ParsedSecretDocument Document)? beside = development is { } selected
            ? await ReadDevelopmentAsync(selected, held, cancellationToken).ConfigureAwait(false)
            : null;
        bool replaced = beside is not null && development?.Composition == SecretFileComposition.Replace;
        if (stopAtStore && NextSource(file.Document, beside?.Document, replaced) is { } store)
        {
            return new StoreRoute(
                store,
                beside is (var developmentPath, var developmentDocument) && named is not null && developmentDocument.Values.ContainsKey(named)
                    ? developmentPath
                    : null);
        }

        if (replaced && beside is (var unread, _))
        {
            throw new SupprocomSecretsException(
                "KeyComesFromDevelopmentFile", $"In Development, the app reads '{unread}' instead of '{ActivePath}'. Change it there.");
        }

        string changed = change(file.Document);
        cancellationToken.ThrowIfCancellationRequested();
        ParsedSecretDocument after = SecretDocumentParser.Parse(changed, ActivePath);
        List<string> saved = Saved(file.Document.Values, after, named);
        if (EnvironmentRefusal(after.Values, saved) is { } refusal)
            throw refusal;
        await RefuseProviderKeysAsync(
                file.Document.SourceDirective ?? beside?.Document.SourceDirective,
                saved,
                deleted: named is not null && !after.Values.ContainsKey(named) ? named : null,
                cancellationToken)
            .ConfigureAwait(false);
        if (beside is (var path, var overlay))
            RefuseDevelopmentKeys(path, overlay, after, saved);
        await SaveAsync(held, ActivePath, changed, file, cancellationToken, inPlace).ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
        return null;
    }

    /// <summary>The store that the next start takes from the files or the environment, as <see cref="LoadAsync"/> does.</summary>
    private Uri? NextSource(ParsedSecretDocument settings, ParsedSecretDocument? beside, bool replaced)
    {
        if (!replaced && settings.SourceDirective is not null && beside?.SourceDirective is not null)
        {
            throw new SupprocomSecretsException(
                "DuplicateSecretSource",
                "SUPPROCOM_SECRET_SOURCE is declared more than once across the composed files.");
        }

        return ProviderRuntime.SelectSource(_options, replaced ? beside?.SourceDirective : settings.SourceDirective ?? beside?.SourceDirective);
    }

    /// <summary>
    /// Removes a setting's line from the file, as a delete does; <see langword="false"/> when the file has no such line.
    /// </summary>
    public async Task<bool> RemoveDeletedLineAsync(string name, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(DirectoryPath))
            return false;
        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(held.Folder, held.Name, held.Settings, ActivePath, _fileOptions.TemplateName, recover: false, cancellationToken)
            .ConfigureAwait(false);
        if (!file.Document.Values.ContainsKey(name))
            return false;
        string changed = SecretDocumentEditor.Set(file.Document.RawText, ActivePath, name, null);
        await SaveAsync(held, ActivePath, changed, file, cancellationToken).ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
        return true;
    }

    /// <summary>
    /// Removes the line that a store's value overrides, and leaves every other byte of the file as it is: nothing is
    /// encrypted or converted. <see langword="false"/> when there is no file or no such line.
    /// </summary>
    public async Task<bool> RemoveOverriddenLineAsync(string name, CancellationToken cancellationToken)
    {
        if (!SecretFolder.HasFile(ActivePath))
            return false;
        using HeldFiles held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] content;
        FilePermissionSnapshot rights;
        using (SecretFile? file = OpenToRead(held.Folder, held.Name, "EnvFileReadFailed"))
        {
            if (file is null)
                return false;
            (content, rights) = await ReadWithRightsAsync(file, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        }

        if (SecretDocumentEditor.Remove(DecodeText(content, ActivePath, "InvalidDocumentEncoding"), ActivePath, name) is not { } changed)
            return false;
        await InstallAsync(held.Folder, held.Name, Encoding.UTF8.GetBytes(changed), rights, keep: null, beforeInstall: null, "EnvFileWriteFailed", cancellationToken)
            .ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
        return true;
    }

    /// <summary>The full path of the settings file, for a message.</summary>
    public string SettingsFile => ActivePath;

    /// <summary>
    /// The development file as the start reads it, without saving anything; <see langword="null"/> when it is the settings
    /// file itself. The settings folder is locked already.
    /// </summary>
    private async Task<(string Path, ParsedSecretDocument Document)?> ReadDevelopmentAsync(
        DevelopmentSelection selected, HeldFiles held, CancellationToken cancellationToken)
    {
        string path = Path.Combine(DirectoryPath, selected.Name);
        (SecretFolder folder, string name) = Locate(path);
        using (folder)
        {
            if (folder.Path == held.Folder.Path && name == held.Name)
                return null;
            OpenedFile file = await OpenOrTemplateAsync(folder, name, held.Settings, path, selected.TemplateName, recover: false, cancellationToken)
                .ConfigureAwait(false);
            return (path, file.Document);
        }
    }

    /// <summary>A setting that the development file sets too, to another value or after being deleted, comes from there.</summary>
    private static void RefuseDevelopmentKeys(string path, ParsedSecretDocument overlay, ParsedSecretDocument after, List<string> saved)
    {
        foreach (string key in saved)
        {
            if (overlay.Values.TryGetValue(key, out string? there) && !(after.Values.TryGetValue(key, out string? value) && value == there))
            {
                throw new SupprocomSecretsException(
                    "KeyComesFromDevelopmentFile", $"In Development, the app reads '{key}' from '{path}'. Change it there.");
            }
        }
    }

    private async Task<(OpenedFile File, bool Saved)> LoadFileAsync(string name, string templateName, bool recover, CancellationToken cancellationToken)
    {
        string path = Path.Combine(DirectoryPath, name);
        using HeldFiles held = await EnterAsync(cancellationToken, path).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(held.Folder, held.Name, held.Settings, path, templateName, recover, cancellationToken)
            .ConfigureAwait(false);
        bool saved = false;
        if (file.NeedsSaving || (file.IsProtected && file.Exists && (_keys.MustRetireOldKey || HasPlainKeptCopy(held.Settings))))
        {
            // Asked first, so that a folder that can't be written doesn't get a new key on every start.
            bool canWrite = held.Folder.CanCreateFile();
            if (!canWrite && !file.CanStayAsItIs && (file.WasPlain || file.HasClearedKey))
            {
                throw new SupprocomSecretsException(
                    "EnvFileNotEncrypted",
                    $"The values in '{path}' can't be encrypted, because this account can't write to its folder. Make it writable, or keep a plain file with {InstallationKeys.PlainFileLine}");
            }

            if (!canWrite && file.CanStayAsItIs)
            {
                _options.Notify(new SupprocomSecretsNotice(
                    "FolderNotWritable", $"'{path}' and the copies beside it weren't updated, because this account can't write to their folder."));
            }
            else
            {
                await SaveOnLoadAsync(held, path, file, cancellationToken).ConfigureAwait(false);
                saved = true;
                WarnIfSavedWithoutLock(held, path);
            }
        }

        if (file.IsProtected && file.Exists)
        {
            _keys.WarnAboutKeyInFolder();
            WarnAboutReadableFiles(held.Settings, file.Document);
        }

        if (file.Exists)
            WarnIfEveryoneCanRead(path, HoldsPlainValue);
        CheckKeptCopies(held.Settings, file.IsProtected);
        return (file, saved);
    }

    private void WarnIfSavedWithoutLock(HeldFiles held, string path)
    {
        if (held.Lock.NotLocked is { } reason)
        {
            // On Linux a link is never opened, whatever the rights of what it leads to.
            (string why, string remedy) = OperatingSystem.IsLinux() && held.Folder.LinkTarget(FileLock.Name) is not null
                ? ("that is a link, which isn't followed", "Delete the link.")
                : ($"this account can't open it ({reason.GetType().Name})", "Give this account the right to read that file.");
            _options.Notify(new SupprocomSecretsNotice(
                "SavedWithoutLock",
                $"'{path}' was saved without the lock '{held.Lock.LockPath}', because {why}. If another process saves at the same time, one of the two changes is lost. {remedy}"));
        }
    }

    private async Task SaveOnLoadAsync(HeldFiles held, string path, OpenedFile file, CancellationToken cancellationToken)
    {
        try
        {
            await SaveAsync(held, path, file.Document.RawText, file, cancellationToken).ConfigureAwait(false);
        }
        catch (SupprocomSecretsException exception) when (file.CanStayAsItIs && exception.Code == "OldKeyNotRemoved")
        {
            _options.Notify(new SupprocomSecretsNotice(exception.Code, exception.Message));
        }
    }

    /// <summary>
    /// Names, on every start, the files that give away what the encrypted one hides: an editor's backup, a copy made by
    /// hand, or a developer's own settings. They aren't this package's files, so they are left alone.
    /// </summary>
    private void WarnAboutReadableFiles(SecretFolder folder, ParsedSecretDocument settings)
    {
        if (!Protects(alreadyEncrypted: false))
            return;

        string[] templates = [_fileOptions.TemplateName, _fileOptions.DevelopmentTemplateName, DevelopmentReplacementTemplateName];
        // An encrypted value is longer than its plain text, so a copy under any other name isn't larger than the file.
        long largestCopy = LengthOfSettings();
        string[] readable =
        [
            .. Guard("EnvFileReadFailed", DirectoryPath, () => folder.Names("*"))
                .Where(name => name != _fileOptions.ActiveName && !templates.Contains(name) &&
                    (name.Contains(".env", StringComparison.OrdinalIgnoreCase) || name.Contains(_fileOptions.ActiveName, StringComparison.OrdinalIgnoreCase)
                        ? IsReadable(Path.Combine(DirectoryPath, name))
                        : folder.LengthOf(name) <= largestCopy && HoldsTheSameSettings(Path.Combine(DirectoryPath, name))))
                .Select(name => Path.Combine(DirectoryPath, name))
                .Order(StringComparer.Ordinal)
        ];
        if (readable.Length != 0)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "ReadableCopies", $"Delete these files or move them away: {string.Join(", ", readable.Select(path => $"'{path}'"))}. They may hold settings in plain text, and a copy of the folder gives them away."));
        }

        long LengthOfSettings()
        {
            (SecretFolder active, string name) = Locate(ActivePath);
            using (active)
                return active.LengthOf(name);
        }

        bool HoldsTheSameSettings(string path)
        {
            // UGG override: UGG3106
            // Why: this notice names only copies that can be read as a .env file, so a file that isn't one, or that this account can't open, isn't named.
            try
            {
                using var reader = new StreamReader(new MemoryStream(ReadThrough(path))); // Skips a byte order mark.
                return SecretDocumentParser.Parse(reader.ReadToEnd(), path).Values.Any(item =>
                    item.Value.Length != 0 && !EnvValueCipher.IsEncrypted(item.Value) && settings.Values.ContainsKey(item.Key));
            }
            catch (Exception exception) when (exception is SupprocomSecretsException or IOException or UnauthorizedAccessException)
            {
                return false; // Not a .env file, and nothing in its name says that it is one.
            }
        }

        static bool IsReadable(string path)
        {
            try
            {
                byte[] content = ReadThrough(path);
                if (SecretFileProtectionCodec.IsEnvelope(content))
                    return false;
                ParsedSecretDocument document = SecretDocumentParser.Parse(Encoding.UTF8.GetString(content), path);
                return document.OldBlock is not null || document.Values.Values.Concat(document.Comments.Select(item => item.Value.Text))
                    .Any(value => value.Length != 0 && !EnvValueCipher.IsEncrypted(value));
            }
            catch (Exception exception) when (exception is SupprocomSecretsException or IOException or UnauthorizedAccessException)
            {
                return true; // What can't be checked is named too.
            }
        }
    }

    /// <summary>
    /// Says, on every load, that every account on the machine can read a file with settings in plain text. The file's
    /// rights are the owner's choice, so they stay. It says so too when that can't be checked. It never stops a start.
    /// </summary>
    private void WarnIfEveryoneCanRead(string path, Func<string, bool> isPlain)
    {
        SupprocomSecretsNotice? notice;
        try
        {
            notice = ReadableByEveryone(path, isPlain);
        }
        catch (Exception exception) when (
            // Windows answers with the last two when it can't tell the access rules of a file.
            exception is IOException or UnauthorizedAccessException or SupprocomSecretsException or InvalidOperationException or NotSupportedException)
        {
            string error = exception is SupprocomSecretsException { Code: var code } ? code : exception.GetType().Name;
            notice = new SupprocomSecretsNotice(
                "EnvFileReadersUnknown",
                $"It couldn't be checked whether other accounts can read '{path}' ({error}). If it holds settings in plain text, make sure that only the app's account can read it.");
        }

        if (notice is null)
            return;
        // UGG override: UGG3106
        // Why: a notice that cannot be delivered must not stop the start.
        try
        {
            _options.Notify(notice);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // Standard error is closed. The notice is still in the options.
        }
    }

    /// <summary>The warning for a plain file that every account can read, or null when there is nothing to warn about.</summary>
    private static SupprocomSecretsNotice? ReadableByEveryone(string path, Func<string, bool> isPlain)
    {
        string real = InstallationKeys.RealPath(path);
        string who;
        string close;
        if (OperatingSystem.IsWindows())
        {
            IReadOnlyList<(string Name, string Sid, bool CanWrite)> groups = SecretFolder.GroupsThatCanRead(real);
            if (groups.Count == 0 || !isPlain(real))
                return null;
            who = $"Every account in {string.Join(" or ", groups.Select(group => $"'{group.Name}'"))}";
            // The account that runs the app may have its access only through one of these groups, so it gets the same
            // access of its own: M to change the file, or R to read it.
            using WindowsIdentity account = WindowsIdentity.GetCurrent();
            string access = groups.Any(group => group.CanWrite) ? "M" : "R";
            close = $"icacls \"{path}\" /inheritance:d /grant *{account.User}:{access} /remove:g {string.Join(" ", groups.Select(group => "*" + group.Sid))}";
        }
        else
        {
            if (!SecretFolder.EveryoneCanRead(real) || !isPlain(real))
                return null;
            who = "Every account on this machine";
            close = "chmod o-rwx '" + path.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        }

        return new SupprocomSecretsNotice(
            "EnvFileReadableByAll", $"{who} can read '{path}', and it holds settings in plain text. To close it: {close}");
    }

    /// <summary>Whether a .env on the disk has a value, active or commented out, that isn't encrypted.</summary>
    private static bool HoldsPlainValue(string path)
    {
        byte[] content = ReadThrough(path);
        if (SecretFileProtectionCodec.IsEnvelope(content))
            return false;
        ParsedSecretDocument document = SecretDocumentParser.Parse(Encoding.UTF8.GetString(content), path);
        return document.OldBlock is not null || document.Values.Values.Concat(document.Comments.Select(item => item.Value.Text))
            .Any(value => value.Length != 0 && !EnvValueCipher.IsEncrypted(value));
    }

    private static bool IsPlainContent(byte[] content) => content.Length != 0 && !SecretFileProtectionCodec.IsEnvelope(content);

    // A kept copy is plain when it isn't the whole-file format. One that this account can't read can't be told apart.
    private static bool IsPlainCopy(string path)
    {
        try
        {
            return IsPlainContent(ReadThrough(path));
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }

    // Why a plain kept copy isn't encrypted; null when it can be, or isn't plain.
    private static string? WhyLeftPlain(SecretFolder folder, string name, string path)
    {
        try
        {
            byte[] content = ReadThrough(path);
            if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content))
                return null;
            if (folder.LinkTarget(name) is not null)
                return "it is a link"; // Encrypting it would change whatever file somebody linked there.
            // ReadKeptCopyAsync gives back text, so other content would be lost.
            return Utf8.IsValid(content) ? null : "it isn't UTF-8 text";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Says which plain kept copies can't be encrypted. Kept copies that stay plain are no file that anybody edits, so
    /// group and others lose their rights to them (not on Windows). Where that fails and everyone can read one, it is
    /// said. What a link leads to is never changed: whoever can write to the folder could link any file of the app's
    /// account there.
    /// </summary>
    private void CheckKeptCopies(SecretFolder folder, bool encrypting)
    {
        const UnixFileMode groupAndOthers = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                                            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        string[] copies;
        try
        {
            copies = [.. KeptCopies(folder)];
        }
        catch (SupprocomSecretsException exception)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "KeptCopiesNotChecked",
                $"'{DirectoryPath}' can't be searched for old copies with settings in plain text ({exception.InnerException?.GetType().Name})."));
            return;
        }

        foreach (string name in copies)
        {
            string path = Path.Combine(DirectoryPath, name);
            if (encrypting && WhyLeftPlain(folder, name, path) is { } why)
            {
                _options.Notify(new SupprocomSecretsNotice(
                    "KeptCopyNotEncrypted",
                    $"'{path}' holds settings in plain text and couldn't be encrypted ({why}). Delete it or move it away."));
            }

            if (OperatingSystem.IsWindows())
            {
                WarnIfEveryoneCanRead(path, IsPlainCopy);
                continue;
            }

            try
            {
                if (folder.LinkTarget(name) is not null)
                {
                    WarnIfEveryoneCanRead(path, IsPlainCopy);
                    continue;
                }

                if (folder.ModeOf(name) is not { } mode || (mode & groupAndOthers) == 0)
                    continue;
                // The name may be a link by now, so the change is made on the file that is open and was looked at.
                using SecretFile? copy = folder.OpenFile(name);
                if (copy is null || !IsPlainContent(copy.ReadAll()))
                    continue;
                Disk.BeforeRightsHook?.Invoke(path);
                copy.SetMode(copy.Mode & ~groupAndOthers);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                WarnIfEveryoneCanRead(path, IsPlainCopy);
            }
        }
    }

    internal static bool CanWriteFolder(string path)
    {
        using SecretFolder folder = SecretFolder.Open(path);
        return folder.CanCreateFile();
    }

    /// <summary>
    /// The settings that are new or changed, and the one that the caller names to be saved or deleted, changed or not.
    /// </summary>
    private static List<string> Saved(IReadOnlyDictionary<string, string> before, ParsedSecretDocument after, string? named)
    {
        List<string> saved =
        [
            .. after.Values
                .Where(item => !before.TryGetValue(item.Key, out string? old) || old != item.Value)
                .Select(item => item.Key)
        ];
        if (named is not null)
            saved.Add(named);
        return saved;
    }

    /// <summary>
    /// Why one of these settings can't be saved: a process variable with another value would replace it at the next
    /// start. <see langword="null"/> when none would.
    /// </summary>
    internal SupprocomSecretsException? EnvironmentRefusal(IReadOnlyDictionary<string, string> after, IEnumerable<string> keys)
    {
        if (_options.FileOverridesProcessEnvironment)
            return null;
        Dictionary<string, (string Name, string Value)> variables = SupprocomSecretsConfigurationProvider.ProcessVariables();
        foreach (string key in keys)
        {
            if (after.TryGetValue(key, out string? value) && variables.TryGetValue(key, out var variable) && variable.Value != value)
            {
                return new SupprocomSecretsException(
                    "KeyComesFromEnvironment",
                    $"The environment variable '{variable.Name}' has another value for '{key}', and the app uses that one. Change or remove the variable.");
            }
        }

        return null;
    }

    /// <summary>
    /// A setting that the provider has too would never be used, so saving or deleting it here is refused. The names come
    /// from the app's own start, or from the provider when the configuration wasn't loaded with these options.
    /// </summary>
    private async Task RefuseProviderKeysAsync(string? fromFile, List<string> saved, string? deleted, CancellationToken cancellationToken)
    {
        if (saved.Count == 0 || ProviderRuntime.SelectSource(_options, fromFile) is not { } source)
            return;

        IReadOnlySet<string> provided = _options.ProviderKeys ??
            (await ProviderRuntime.LoadAsync(source, _options, Registered.GetValueOrDefault(RegisteredUnder, []), cancellationToken).ConfigureAwait(false)).Values.Keys
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (saved.FirstOrDefault(provided.Contains) is { } key)
        {
            string call = key == deleted ? "DeleteSecretAsync" : "SaveSecretAsync";
            throw new SupprocomSecretsException(
                "KeyComesFromProvider",
                $"The app reads '{key}' from '{ProviderResolver.SafeLabel(source)}'. Change it there, or use {call} on the app's configuration.");
        }
    }

    // Other accounts never get to write here, however loose this process's own defaults are.
    private void CreateDirectory() => Guard("EnvDirectoryCreateFailed", DirectoryPath, () =>
    {
        SecretFolder.CreateDirectory(DirectoryPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        return true;
    });

    /// <summary>
    /// The folder and the name of a settings file, or of what it leads to when it is a link, so that the plain text isn't
    /// left behind where the link leads. A link of a stranger isn't followed.
    /// </summary>
    private static (SecretFolder Folder, string Name) Locate(string path) =>
        Guard("EnvFileReadFailed", path, () =>
        {
            if (SecretFolder.IsFolderPath(path))
                throw new SupprocomSecretsException("EnvFileIsFolder", $"'{path}' is a folder, not a file.");
            return SecretFolder.Locate(path, RefuseLinkOfAStranger);
        });

    // In a folder that every account can write to, anybody can put a link, so only some owners' links are followed there.
    internal static SupprocomSecretsException? LinkRefusal(string link, uint? linkOwner, SecretFolder folder) =>
        folder.Stranger(linkOwner) is { } owner
            ? new SupprocomSecretsException(
                "LinkOfAnotherAccount",
                $"'{link}' is a link that belongs to account {owner}, which owns neither the app nor the folder '{folder.Path}', so it isn't followed. Make it a link of the folder's owner, or put the file there.")
            : null;

    private static void RefuseLinkOfAStranger(string link, uint? linkOwner, SecretFolder folder)
    {
        if (LinkRefusal(link, linkOwner, folder) is { } refusal)
            throw refusal;
    }

    // The name is resolved here, once; the lock holds the folder that it led to.
    private async Task<HeldFiles> EnterAsync(CancellationToken cancellationToken, string? path = null)
    {
        string file = path ?? ActivePath;
        (SecretFolder folder, string name) = Locate(file);
        UnixFileMode mode;
        try
        {
            mode = Guard("EnvFileReadFailed", file, () => LockMode(folder, name));
        }
        catch
        {
            folder.Dispose();
            throw;
        }

        // UGG override: UGG7001
        // Why: this is the pause between two tries, not a limit; the limit is LockTimeout, from the options.
        FileLock held = await FileLock.EnterAsync(folder, name, mode, _fileOptions.LockTimeout, TimeSpan.FromMilliseconds(20), cancellationToken)
            .ConfigureAwait(false);
        return new HeldFiles(held, folder.Path == Disk.FolderOf(file) ? folder : SecretFolder.Open(Disk.FolderOf(file)));
    }

    /// <summary>
    /// The rights of a new lock file. An account that can open it can keep the app waiting, so only those that may write
    /// the settings get it.
    /// </summary>
    private static UnixFileMode LockMode(SecretFolder folder, string name)
    {
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        // UGG override: UGG7001
        // Why: a lock file is always its owner's to read and write.
        UnixFileMode mode = folder.ModeOf(name) ?? owner;
        return owner |
            (mode.HasFlag(UnixFileMode.GroupWrite) ? UnixFileMode.GroupRead | UnixFileMode.GroupWrite : 0) |
            (mode.HasFlag(UnixFileMode.OtherWrite) ? UnixFileMode.OtherRead | UnixFileMode.OtherWrite : 0);
    }

    /// <summary>Reads a file, or its template when it's missing or empty. Nothing is written yet.</summary>
    private async Task<OpenedFile> OpenOrTemplateAsync(
        SecretFolder folder, string name, SecretFolder settings, string path, string templateName, bool recover, CancellationToken cancellationToken)
    {
        string templatePath = Path.Combine(DirectoryPath, templateName);
        byte[] content;
        FilePermissionSnapshot rights;
        uint? nameCount;
        using (SecretFile? file = OpenToRead(folder, name, "EnvFileReadFailed"))
        {
            if (file is null || file.Length == 0)
            {
                // An empty file that is there keeps its rights. A link that leads nowhere is there too.
                bool exists = file is not null || settings.LinkTarget(Path.GetFileName(path)) is not null;
                FilePermissionSnapshot? empty = file is null ? null : Guard("EnvFileReadFailed", path, () => file.Rights);
                return SecretFolder.HasFile(templatePath)
                    ? new OpenedFile(await ReadTemplateAsync(templatePath, path, cancellationToken).ConfigureAwait(false), Protects(false), true, NeedsSaving: true) { Rights = empty }
                    : OpenedFile.Missing(path, Protects(false)) with { Exists = exists, Rights = empty };
            }

            (content, rights) = await ReadWithRightsAsync(file, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
            nameCount = file.LinkCount;
        }

        // UGG override: UGG3103
        // Why: the app asked for the template in place of a file that cannot be read, and the FileReset notice says why.
        try
        {
            return await OpenAsync(content, path, cancellationToken).ConfigureAwait(false) with { Rights = rights, NameCount = nameCount };
        }
        catch (SupprocomSecretsException exception) when (
            recover && _fileOptions.Recovery == SecretFileRecovery.QuarantineAndRestoreTemplate &&
            exception.Code is not ("InstallationKeyReadFailed" or "InstallationKeyReadDenied" or "KeyLocationUnavailable" or "KeyLocationInAppFolder"))
        {
            // Recovery never writes through a link: what it leads to may be anybody's file.
            if (settings.LinkTarget(Path.GetFileName(path)) is not null)
            {
                throw new SupprocomSecretsException(
                    "RecoveryRefusedForLink",
                    $"{exception.Message} '{path}' is a link to '{Path.Combine(folder.Path, name)}', so it wasn't replaced by the template. Repair that file, or remove the link.",
                    exception);
            }

            if (!SecretFolder.HasFile(templatePath))
            {
                throw new SupprocomSecretsException(
                    "RecoveryTemplateMissing",
                    $"Cannot recover '{path}' because template '{templatePath}' does not exist.",
                    exception);
            }

            ParsedSecretDocument template = await ReadTemplateAsync(templatePath, path, cancellationToken).ConfigureAwait(false);
            return new OpenedFile(template, Protects(false), true, NeedsSaving: true)
            {
                Rights = rights,
                Keep = new KeptOriginal(content, ".unreadable-", "RecoveryQuarantineFailed", new SupprocomSecretsNotice(
                    "FileReset", $"{exception.Message} ALL SETTINGS WERE RESET to the template '{templatePath}'."))
            };
        }
    }

    private async Task<OpenedFile> OpenAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        bool legacy = SecretFileProtectionCodec.IsEnvelope(content);
        string text;
        if (legacy)
        {
            text = await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            text = DecodeText(content, path, "InvalidDocumentEncoding");
        }

        // The kept original is encrypted again, because its own key may be about to go.
        KeptOriginal? keep = legacy
            ? new KeptOriginal(Encoding.UTF8.GetBytes(text), ".pre-supprocom-upgrade-", "UpgradePreservationFailed", new SupprocomSecretsNotice(
                "FileUpgraded", $"'{path}' was converted from the format of 0.1.x."))
            : null;
        string modern;
        // A JSON object is never a .env: its first line starts with a brace or with a slash.
        if (_fileOptions.Import == SecretFileImport.JsonWithCommentsOnce && SecretDocumentParser.TryParseJsonObject(text, path, out _))
        {
            modern = JsonWithCommentsImporter.Import(text, path);
            keep = new KeptOriginal(Encoding.UTF8.GetBytes(text), ".pre-supprocom-import-", "ImportPreservationFailed", new SupprocomSecretsNotice(
                "FileImported", $"The JSON settings in '{path}' were converted to .env lines."));
        }
        else
        {
            modern = SecretDocumentEditor.Modernize(text, path, legacy);
        }

        ParsedSecretDocument stored = SecretDocumentParser.Parse(modern, path);
        ValidateDocumentSemantics(stored);

        string? keyId = stored.Values
            .Where(item => EnvValueCipher.IsEncrypted(item.Value))
            .Select(item => EnvValueCipher.KeyIdOf(item.Key, item.Value))
            .FirstOrDefault();
        var sealedValues = new Dictionary<(string Name, string Value), string>();
        ParsedSecretDocument document = stored;
        byte[]? key = keyId is not null
            ? await _keys.ReadAsync(keyId, cancellationToken).ConfigureAwait(false)
            : await ReadCommentKeyAsync(stored, path, cancellationToken).ConfigureAwait(false);
        if (key is not null)
        {
            try
            {
                keyId ??= EnvValueCipher.KeyId(key);
                document = SecretDocumentParser.Parse(
                    SecretDocumentEditor.Transform(modern, path, (name, value) => Open(name, value, stored.Values.ContainsValue(value))),
                    path);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        string? Open(string name, string value, bool required)
        {
            if (!EnvValueCipher.IsEncrypted(value))
                return null;
            try
            {
                string plain = EnvValueCipher.Decrypt(name, value, key);
                sealedValues[(name.ToUpperInvariant(), plain)] = value;
                return plain;
            }
            catch (SupprocomSecretsException) when (!required)
            {
                return null; // A comment has no effect, so one that can't be opened stays as it is.
            }
        }

        int plainValues = stored.Values.Values.Concat(stored.Comments.Select(item => item.Value.Text))
            .Count(value => value.Length != 0 && !EnvValueCipher.IsEncrypted(value));
        bool encrypted = legacy || keyId is not null;
        bool protect = Protects(encrypted);
        bool wrongPrimaryKey = false;
        if (!legacy && protect && keyId is not null && _keys.HasConfiguredPrimaryKey)
        {
            byte[]? primaryKey = await _keys.ReadConfiguredPrimaryKeyAsync(cancellationToken).ConfigureAwait(false);
            if (primaryKey is not null)
            {
                try
                {
                    wrongPrimaryKey = keyId != EnvValueCipher.KeyId(primaryKey);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(primaryKey);
                }
            }
        }

        bool clearedKey = protect && (_keys.IsClearedKey(keyId) || _keys.OpenWithClearedKey(content, path) is not null);
        bool everyValueIsRight = protect ? plainValues == 0 && !wrongPrimaryKey && !clearedKey : keyId is null;
        return new OpenedFile(document, protect, true, keep is not null || modern != text || !everyValueIsRight)
        {
            SealedValues = sealedValues,
            KeyId = keyId,
            Keep = keep,
            WasPlain = !encrypted && keep is null && plainValues != 0,
            HasClearedKey = clearedKey,
            CanStayAsItIs = !clearedKey && (legacy || (keep is null && (!protect || plainValues == 0)))
        };
    }

    /// <summary>The key of the switched-off values when no active value names one, if this account has it.</summary>
    private async Task<byte[]?> ReadCommentKeyAsync(ParsedSecretDocument document, string path, CancellationToken cancellationToken)
    {
        var unread = new HashSet<string>(); // Keys that have had their notice.
        foreach ((string name, EnvValue value) in document.Comments.Where(item => EnvValueCipher.IsEncrypted(item.Value.Text)))
        {
            string? id = null;
            // UGG override: UGG3106
            // Why: a switched-off value whose key isn't on this machine or in the app's key store has no effect and stays as it is.
            try
            {
                id = EnvValueCipher.KeyIdOf(name, value.Text);
                return await _keys.ReadAsync(id, cancellationToken).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException exception) when (IsKeyNotHere(exception))
            {
                // Another account's value stays as it is.
            }
            catch (SupprocomSecretsException exception)
            {
                if (unread.Add(id ?? name))
                {
                    _options.Notify(new SupprocomSecretsNotice(
                        "SwitchedOffValueNotRead",
                        $"'{name}' in a comment of '{path}' stays as it is, because its key couldn't be read: {exception.Message}") { Keys = [name] });
                }
            }
        }

        return null;
    }

    // A key store that fails says why in an inner exception; one that only has no such key has no cause to name.
    private static bool IsKeyNotHere(SupprocomSecretsException exception) =>
        exception.Code == "InstallationKeyUnavailable" &&
        exception.InnerException is null or SupprocomSecretsException { InnerException: null };

    /// <summary>Encrypts what has to be encrypted and swaps the new file in. Unchanged values keep their encrypted text.</summary>
    private async Task SaveAsync(
        HeldFiles held, string path, string text, OpenedFile previous, CancellationToken cancellationToken, Action? inPlace = null)
    {
        ParsedSecretDocument document = SecretDocumentParser.Parse(text, path);
        ValidateDocumentSemantics(document);
        if (document.Values.FirstOrDefault(item => EnvValueCipher.IsEncrypted(item.Value)).Key is { } reserved)
        {
            throw new SupprocomSecretsException(
                "ReservedValue",
                $"The value of '{reserved}' starts with '{EnvValueCipher.Prefix}', which only this package may write.");
        }

        KeptOriginal? keep = previous.Keep;
        if (previous.IsProtected && (document.Values.Count != 0 || document.Comments.Count != 0 || keep is not null || _keys.MustRetireOldKey || HasPlainKeptCopy(held.Settings)))
        {
            byte[] key = await _keys.ReadForWritingAsync(previous.KeyId, cancellationToken).ConfigureAwait(false);
            try
            {
                bool sameKey = EnvValueCipher.KeyId(key) == previous.KeyId;
                text = SecretDocumentEditor.Transform(text, path, (name, value) =>
                    value.Length == 0 || EnvValueCipher.IsEncrypted(value) ? null // An empty value stays visibly empty, ready to be filled in.
                    : sameKey && previous.SealedValues.TryGetValue((name.ToUpperInvariant(), value), out string? old) ? old
                    : EnvValueCipher.Encrypt(name, value, key));
                if (keep is not null && !SecretFileProtectionCodec.IsEnvelope(keep.Content) && Utf8.IsValid(keep.Content))
                    keep = keep with { Content = SecretFileProtectionCodec.Encrypt(keep.Content, key) };
                // UGG override: UGG7001
                // Why: A file with one name has a link count of 1.
                bool hasOtherName = previous.WasPlain && previous.NameCount > 1;
                await InstallAsync(held.Folder, held.Name, Encoding.UTF8.GetBytes(text), previous.Rights, Beside(held, keep), null, "EnvFileWriteFailed", cancellationToken, inPlace).ConfigureAwait(false);
                if (hasOtherName)
                {
                    _options.Notify(new SupprocomSecretsNotice(
                        "ReadableCopies", $"The plain text of '{path}' is still in another place, because the file had a second name (a hard link). Delete that one too."));
                }

                if (previous.WasPlain)
                {
                    _options.Notify(new SupprocomSecretsNotice(
                        "FileEncrypted",
                        $"THE VALUES IN '{path}' ARE NOW ENCRYPTED, so other programs can't read them. That includes every NAME=value in a comment. Other comments and all names stay readable. " +
                        $"The key is {_keys.Describe(key)}. For a plain file, set {InstallationKeys.PlainFileLine}"));
                }

                WarnAboutTextAfterHash(document, previous.WasPlain);
                await EncryptKeptCopiesAsync(held.Settings, key, cancellationToken).ConfigureAwait(false);
                await _keys.RetireOldKeyAsync(
                    held.Settings,
                    key,
                    (folder, name, content, rights) => InstallAsync(folder, name, content, rights, null, null, "EnvFileWriteFailed", cancellationToken),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        await InstallAsync(held.Folder, held.Name, Encoding.UTF8.GetBytes(text), previous.Rights, Beside(held, keep), null, "EnvFileWriteFailed", cancellationToken, inPlace).ConfigureAwait(false);
        if (!previous.IsProtected && previous.KeyId is not null)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "FileDecrypted", $"The values in '{path}' are plain text now, because the app sets {InstallationKeys.PlainFileLine}"));
        }
    }

    private static (KeptOriginal Original, SecretFolder Folder)? Beside(HeldFiles held, KeptOriginal? keep) =>
        keep is null ? null : (keep, held.Settings);

    /// <summary>
    /// Names the values typed without quotes that have a comment behind them. 0.1.x read <c>A=abc #1</c> as a whole, so
    /// a password may be cut off there, and nobody can see that once the value is encrypted.
    /// </summary>
    private void WarnAboutTextAfterHash(ParsedSecretDocument document, bool wasPlain)
    {
        // An empty value stays plain text, so it is named only once, with the file's first encryption.
        string[] lines = SecretDocumentParser.SplitLines(document.RawText);
        string[] names =
        [
            .. document.Spans
                .Where(item => (item.Value.Text.Length != 0 || wasPlain) &&
                    lines[item.Value.LastLine][item.Value.End..].TrimStart().StartsWith('#') &&
                    lines[item.Value.FirstLine][item.Value.Start] is not ('"' or '\''))
                .Select(item => item.Key)
        ];
        if (names.Length != 0)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "TextAfterHashIgnored",
                $"In '{document.Path}', the text after # was read as a comment: {string.Join(", ", names.Select(name => name.Replace(":", "__", StringComparison.Ordinal)))}. " +
                "If it belongs to the value, type the whole value again in quotes and delete the text after it.") { Keys = names });
        }
    }

    /// <summary>0.1.x kept imported and unreadable files as they were, often in plain text.</summary>
    private async Task EncryptKeptCopiesAsync(SecretFolder folder, byte[] key, CancellationToken cancellationToken)
    {
        foreach (string name in KeptCopies(folder))
        {
            if (folder.LinkTarget(name) is not null)
                continue;
            byte[] content;
            FilePermissionSnapshot rights;
            using (SecretFile? file = OpenToRead(folder, name, "KeptCopyReadFailed"))
            {
                if (file is null)
                    continue;
                (content, rights) = await ReadWithRightsAsync(file, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
            }

            string? readable = _keys.OpenWithClearedKey(content, name);
            if (readable is not null)
            {
                _keys.WarnAboutClearedKey();
                content = Encoding.UTF8.GetBytes(readable);
            }
            else if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content) || !Utf8.IsValid(content))
            {
                continue;
            }

            rights.CloseToOthers();
            // A kept copy that has just become a link is replaced, not followed.
            await InstallAsync(folder, name, SecretFileProtectionCodec.Encrypt(content, key), rights, null, null, "EnvFileWriteFailed", cancellationToken)
                .ConfigureAwait(false);
            if (readable is null)
            {
                _options.Notify(new SupprocomSecretsNotice(
                    "KeptCopyEncrypted", $"'{Path.Combine(DirectoryPath, name)}' held settings in plain text and is encrypted now. ReadKeptCopyAsync reads it."));
            }
        }
    }

    // Only the copies that can be encrypted count, so that the others don't get the file saved on every start.
    private bool HasPlainKeptCopy(SecretFolder folder) => KeptCopies(folder).Any(name =>
    {
        if (folder.LinkTarget(name) is not null)
            return false;
        string path = Path.Combine(DirectoryPath, name);
        using SecretFile? file = Guard("KeptCopyReadFailed", path, () => folder.OpenFile(name));
        if (file is null)
            return false;
        byte[] content = Guard("KeptCopyReadFailed", path, file.ReadAll);
        return _keys.OpenWithClearedKey(content, path) is not null ||
            (content.Length != 0 && content[0] != SecretFileProtectionCodec.Version && Utf8.IsValid(content));
    });

    private IEnumerable<string> KeptCopies(SecretFolder folder) => folder.Exists
        ? Guard("KeptCopyReadFailed", DirectoryPath, () => folder.Names(".*"))
            .Where(name => name.StartsWith(".pre-supprocom-", StringComparison.Ordinal) || name.StartsWith(".unreadable-", StringComparison.Ordinal))
        : [];

    public async Task<string> ReadKeptCopyAsync(string fileName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ValidateFileName(fileName, nameof(fileName));
        string path = Path.Combine(DirectoryPath, fileName);
        if (!SecretFolder.HasFile(path))
            throw new SupprocomSecretsException("KeptCopyMissing", $"There is no '{path}'.");
        byte[] content = await ReadFileAsync(path, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
        return SecretFileProtectionCodec.IsEnvelope(content)
            ? await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false)
            : DecodeText(content, path, "InvalidDocumentEncoding");
    }

    // The rights are those of the file that was read; null for a new file, which is the owner's alone.
    private async Task InstallAsync(
        SecretFolder folder,
        string name,
        byte[] content,
        FilePermissionSnapshot? permissions,
        (KeptOriginal Original, SecretFolder Folder)? keep,
        Func<CancellationToken, Task>? beforeInstall,
        string failureCode,
        CancellationToken cancellationToken,
        Action? inPlace = null)
    {
        string path = Path.Combine(folder.Path, name);
        (KeptOriginal Original, SecretFolder Folder, string Name)? kept =
            keep is (var wanted, var beside) ? (wanted, beside, UniqueName(wanted.Prefix)) : null;
        SupprocomSecretsException? unflushed = await WriteBesideAsync(folder, name, content, permissions, failureCode, async () =>
        {
            if (kept is (var original, var at, var copy))
            {
                // Windows would give the copy the folder's rules, so it gets the file's. Elsewhere a new file is the owner's alone.
                FilePermissionSnapshot? keptRights = OperatingSystem.IsWindows() ? permissions : null;
                SupprocomSecretsException? unkept = await WriteBesideAsync(at, copy, original.Content, keptRights, original.FailureCode, async () =>
                {
                    if (ImportPreservationBeforeInstallHook is { } hook)
                        await hook(cancellationToken).ConfigureAwait(false);
                }, cancellationToken).ConfigureAwait(false);
                if (unkept is not null)
                    throw unkept; // The original stays where it is.
            }

            if (beforeInstall is not null)
                await beforeInstall(cancellationToken).ConfigureAwait(false);
        }, cancellationToken, inPlace).ConfigureAwait(false);
        if (permissions?.LostGroup == true)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "GroupNotKept", $"'{path}' belonged to a group that this account isn't in, so that group can't use the file any more. Give it back with chgrp and chmod, or add this account to the group."));
        }

        if (kept is (var old, var there, var oldName))
            _options.Notify(old.Notice with { Message = $"{old.Notice.Message} The old file is '{Path.Combine(there.Path, oldName)}'." });
        if (unflushed is not null)
            throw unflushed; // Only now, so that what happened to the file is told.
    }

    /// <summary>
    /// Writes a complete file beside the target and renames it, so a reader never sees half a file. When the file is in
    /// place but the disk reported an error, that error is returned, not thrown; <see langword="null"/> means all is well.
    /// </summary>
    private static async Task<SupprocomSecretsException?> WriteBesideAsync(
        SecretFolder folder,
        string name,
        byte[] content,
        FilePermissionSnapshot? permissions,
        string failureCode,
        Func<Task> beforeInstall,
        CancellationToken cancellationToken,
        Action? inPlace = null)
    {
        string path = Path.Combine(folder.Path, name);
        SecretFile? temporary = null;
        try
        {
            temporary = folder.CreateTemporary(".supprocom-");
            if (permissions is not null)
                temporary.Apply(permissions);
            await temporary.WriteAllAsync(content, cancellationToken).ConfigureAwait(false);
            await beforeInstall().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            string done = folder.Has(name) ? "replaced" : "written";
            folder.Replace(temporary, name);
            inPlace?.Invoke();
            try
            {
                folder.FlushExisting();
            }
            catch (IOException exception)
            {
                return new SupprocomSecretsException(
                    failureCode, $"'{path}' was {done}, but the disk reported an error, so the change may be lost.", exception);
            }

            return null;
        }
        catch (Exception exception)
        {
            Discard(temporary, exception);
            if (exception is IOException or UnauthorizedAccessException)
            {
                throw new SupprocomSecretsException(
                    CodeOf(failureCode, exception), $"Unable to write '{path}' ({exception.GetType().Name}).", exception);
            }

            throw;
        }
    }

    // The error that stopped the write is kept with the one about the file that is left behind.
    private static void Discard(SecretFile? temporary, Exception cause)
    {
        try
        {
            temporary?.Dispose();
        }
        catch (SupprocomSecretsException left) when (left.InnerException is { } exception)
        {
            throw new SupprocomSecretsException(left.Code, left.Message, new AggregateException(cause, exception));
        }
    }

    /// <summary>
    /// A missing permission has another remedy than, say, a full disk, so it has a code of its own: …Denied instead of …Failed.
    /// </summary>
    internal static string CodeOf(string failedCode, Exception exception) =>
        exception is UnauthorizedAccessException ? failedCode.Replace("Failed", "Denied", StringComparison.Ordinal) : failedCode;

    private static T Guard<T>(string code, string path, Func<T> action)
    {
        try
        {
            return action();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(CodeOf(code, exception), $"Unable to use '{path}' ({exception.GetType().Name}).", exception);
        }
    }

    /// <summary>What a path leads to, links followed. Only for reading: nothing is written where this leads.</summary>
    private static SecretFile OpenThrough(string path)
    {
        (SecretFolder folder, string name) = SecretFolder.Locate(path, static (_, _, _) => { });
        using (folder)
            return folder.OpenFile(name) ?? throw new FileNotFoundException($"There is no '{path}'.", path);
    }

    private static byte[] ReadThrough(string path)
    {
        using SecretFile file = OpenThrough(path);
        return file.ReadAll();
    }

    private static async Task<byte[]> ReadFileAsync(string path, string failureCode, CancellationToken cancellationToken)
    {
        try
        {
            using SecretFile file = OpenThrough(path);
            return await file.ReadAllAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw CannotRead(path, failureCode, exception);
        }
    }

    // Null when there is no such file.
    private static SecretFile? OpenToRead(SecretFolder folder, string name, string failureCode)
    {
        try
        {
            return folder.OpenFile(name);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw CannotRead(Path.Combine(folder.Path, name), failureCode, exception);
        }
    }

    /// <summary>
    /// A file's bytes and its rights, taken from one open file. The new file gets the rights of what was read, not those
    /// of whatever has the name by the time it is written.
    /// </summary>
    private static async Task<(byte[] Content, FilePermissionSnapshot Rights)> ReadWithRightsAsync(
        SecretFile file, string failureCode, CancellationToken cancellationToken)
    {
        try
        {
            FilePermissionSnapshot rights = file.Rights;
            return (await file.ReadAllAsync(cancellationToken).ConfigureAwait(false), rights);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw CannotRead(file.Path, failureCode, exception);
        }
    }

    private static SupprocomSecretsException CannotRead(string path, string failureCode, Exception exception) => new(
        CodeOf(failureCode, exception), $"Unable to read '{path}' ({exception.GetType().Name}).", exception);

    private static string DecodeText(byte[] content, string path, string failureCode)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(content);
        }
        catch (DecoderFallbackException)
        {
            throw new SupprocomSecretsException(failureCode, $"'{path}' is not valid UTF-8."); // The cause quotes a byte of it.
        }
    }

    private static SecretFileProtectionState Classify(byte[] content, string path)
    {
        if (SecretFileProtectionCodec.IsEnvelope(content))
            return SecretFileProtectionState.Protected;
        if (SecretFileProtectionCodec.HasEnvelopeMarker(content))
        {
            throw new SupprocomSecretsException(
                "InvalidProtectedDocument",
                $"Active file '{path}' contains an incomplete protection envelope.");
        }

        IReadOnlyCollection<string> values = StoredValues(content);
        return values.Count != 0 && values.All(EnvValueCipher.IsEncrypted)
            ? SecretFileProtectionState.Protected
            : SecretFileProtectionState.Plaintext;
    }

    private static string? KeyIdOf(byte[] content) =>
        StoredValues(content).FirstOrDefault(EnvValueCipher.IsEncrypted) is { } value
            ? EnvValueCipher.KeyIdOf("value", value)
            : null;

    private static IReadOnlyCollection<string> StoredValues(byte[] content)
    {
        try
        {
            ParsedSecretDocument document = SecretDocumentParser.Parse(Encoding.UTF8.GetString(content), "");
            return [.. document.Values.Values.Where(value => value.Length != 0), .. document.Comments.Select(item => item.Value.Text)];
        }
        catch (SupprocomSecretsException)
        {
            return []; // Unreadable text holds nothing that is known to be encrypted.
        }
    }

    /// <summary>Reads a template as the first content of <paramref name="path"/>.</summary>
    private static async Task<ParsedSecretDocument> ReadTemplateAsync(string templatePath, string path, CancellationToken cancellationToken)
    {
        byte[] content = await ReadFileAsync(templatePath, "TemplateReadFailed", cancellationToken).ConfigureAwait(false);
        if (content.Length == 0)
            throw new SupprocomSecretsException("InvalidTemplate", $"Template '{templatePath}' is empty.");
        if (SecretFileProtectionCodec.IsEnvelope(content))
        {
            throw new SupprocomSecretsException(
                "EncryptedTemplate",
                $"Template '{templatePath}' must be plaintext canonical dotenv.");
        }

        string text = SecretDocumentEditor.Modernize(DecodeText(content, templatePath, "InvalidDocumentEncoding"), templatePath, legacy: false);
        ValidateDocumentSemantics(SecretDocumentParser.Parse(text, templatePath));
        return SecretDocumentParser.Parse(text, path);
    }

    private DevelopmentSelection? SelectDevelopment()
    {
        if (!IsDevelopment)
            return null;

        string overlayTemplate = Path.Combine(DirectoryPath, _fileOptions.DevelopmentTemplateName);
        string replacementTemplate = Path.Combine(DirectoryPath, DevelopmentReplacementTemplateName);
        string overlayPath = Path.Combine(DirectoryPath, ".dev.env");
        string replacementPath = Path.Combine(DirectoryPath, ".env.development");

        bool hasOverlay = SecretFolder.HasFile(overlayTemplate) || SecretFolder.HasFile(overlayPath);
        bool hasReplacement = SecretFolder.HasFile(replacementTemplate) || SecretFolder.HasFile(replacementPath);
        if (hasOverlay && hasReplacement)
        {
            throw new SupprocomSecretsException(
                "AmbiguousDevelopmentTemplates",
                $"Development conventions '{overlayTemplate}' and '{replacementTemplate}' are both present.");
        }

        if (_fileOptions.DevelopmentName is not null)
        {
            string name = _fileOptions.DevelopmentName;
            string template = name.Equals(".env.development", StringComparison.OrdinalIgnoreCase)
                ? DevelopmentReplacementTemplateName
                : _fileOptions.DevelopmentTemplateName;
            return new DevelopmentSelection(name, template, _fileOptions.DevelopmentComposition);
        }

        if (hasReplacement)
            return new DevelopmentSelection(
                ".env.development",
                DevelopmentReplacementTemplateName,
                SecretFileComposition.Replace);
        if (hasOverlay)
            return new DevelopmentSelection(
                ".dev.env",
                _fileOptions.DevelopmentTemplateName,
                SecretFileComposition.Overlay);

        return null;
    }

    private string? GetEnvironmentName() =>
        _options.EnvironmentName
        ?? Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
        ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT");

    private void ValidatePaths()
    {
        ValidateFileName(_fileOptions.ActiveName, nameof(_fileOptions.ActiveName));
        ValidateFileName(_fileOptions.TemplateName, nameof(_fileOptions.TemplateName));
        ValidateFileName(_fileOptions.DevelopmentTemplateName, nameof(_fileOptions.DevelopmentTemplateName));
        if (_fileOptions.DevelopmentName is not null)
            ValidateFileName(_fileOptions.DevelopmentName, nameof(_fileOptions.DevelopmentName));
        if (SecretFolder.HasFile(DirectoryPath))
            throw new SupprocomSecretsException("EnvDirectoryIsFile", $"'{DirectoryPath}' is a file, not a folder.");
    }

    private static void ValidateFileName(string name, string option)
    {
        if (string.IsNullOrWhiteSpace(name) ||
            name is "." or ".." ||
            Path.IsPathRooted(name) ||
            name.Contains(Path.DirectorySeparatorChar) ||
            name.Contains(Path.AltDirectorySeparatorChar))
        {
            throw new SupprocomSecretsException(
                "InvalidFileName",
                $"File option '{option}' must be a single file name.");
        }
    }

    internal static void ValidateDocumentSemantics(ParsedSecretDocument document)
    {
        if (document.SourceDirective is not null)
            ValidateSourceDirective(document.SourceDirective);
    }

    internal static void ValidateSourceDirective(string source)
    {
        if (source.StartsWith('#') ||
            !Uri.TryCreate(source, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Scheme) ||
            uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 ||
            uri.Fragment.Length != 0)
        {
            throw new SupprocomSecretsException(
                "InvalidSecretSource",
                "SUPPROCOM_SECRET_SOURCE isn't a valid address. It must look like azure-keyvault://<your-vault>, with your vault's name in place of <your-vault>, and without a password, ? or #.");
        }

        if (uri.Scheme.Equals("env", StringComparison.OrdinalIgnoreCase))
        {
            throw new SupprocomSecretsException(
                "UnnecessaryEnvSource",
                "The built-in dotenv store is selected by omitting SUPPROCOM_SECRET_SOURCE; env:// is not a provider pointer.");
        }
    }

    private static string NormalizeMutationKey(string key)
    {
        string normalized = SecretDocumentParser.NormalizeConfigurationKey(key.Trim());
        if (normalized.Length == 0)
            throw new SupprocomSecretsException("InvalidMutationKey", "Secret mutation key cannot be empty.");
        return normalized;
    }

    // The new GUID in the name makes it one that no file has.
    private static string UniqueName(string prefix) => $"{prefix}{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}";

    /// <summary>The lock on the folder of a file, and the settings folder that the file's path names.</summary>
    private sealed class HeldFiles(FileLock held, SecretFolder settings) : IDisposable
    {
        public FileLock Lock => held;

        /// <summary>The folder of the file itself, or of what its link leads to. It is the locked one.</summary>
        public SecretFolder Folder => held.Folder;

        /// <summary>The file's name in <see cref="Folder"/>.</summary>
        public string Name => held.FileName;

        /// <summary>Where the templates, the kept copies and the other files are.</summary>
        public SecretFolder Settings => settings;

        public void Dispose()
        {
            settings.Dispose(); // Twice on one folder does no harm, when the two are the same.
            held.Dispose();
        }
    }

    private readonly record struct DevelopmentSelection(
        string Name,
        string TemplateName,
        SecretFileComposition Composition);

    private sealed record RotationDocument(
        string FileName,
        string Path,
        string Text,
        FilePermissionSnapshot Rights,
        bool IsActive);

    private sealed record RotationCopy(
        string FileName,
        string Path,
        byte[] PlainBytes,
        FilePermissionSnapshot Rights,
        bool WasPlain);

    /// <summary>The bytes of a file that is about to be replaced and must stay recoverable.</summary>
    /// <param name="Content">Its bytes. They are encrypted when the file is protected.</param>
    /// <param name="Prefix">The start of the name the original is kept under.</param>
    /// <param name="FailureCode">The error code when it can't be kept.</param>
    /// <param name="Notice">What the app is told once it is kept.</param>
    private sealed record KeptOriginal(byte[] Content, string Prefix, string FailureCode, SupprocomSecretsNotice Notice);

    /// <summary>A file's settings in plain text, with what is needed to save them again.</summary>
    private sealed record OpenedFile(ParsedSecretDocument Document, bool IsProtected, bool Exists, bool NeedsSaving)
    {
        /// <summary>The encrypted text of each value, by upper-case name and plain value, so that unchanged values stay the same.</summary>
        public IReadOnlyDictionary<(string Name, string Value), string> SealedValues { get; init; } =
            new Dictionary<(string Name, string Value), string>();

        public string? KeyId { get; init; }

        /// <summary>The rights of the file that was read; <see langword="null"/> when there was none.</summary>
        public FilePermissionSnapshot? Rights { get; init; }

        public KeptOriginal? Keep { get; init; }

        /// <summary>How many names the file that was read has; <see langword="null"/> when that can't be found out.</summary>
        public uint? NameCount { get; init; }

        /// <summary>Whether the file existed with settings, all of them in plain text.</summary>
        public bool WasPlain { get; init; }

        /// <summary>Whether the file must be encrypted again, because everybody knows the key that encrypted it.</summary>
        public bool HasClearedKey { get; init; }

        /// <summary>Whether the app may start when saving fails, as on a read-only disk: nothing is less safe than before.</summary>
        public bool CanStayAsItIs { get; init; }

        public static OpenedFile Missing(string path, bool isProtected) =>
            new(new ParsedSecretDocument(path, string.Empty), isProtected, false, false);
    }
}

/// <summary>A save that belongs in the store.</summary>
/// <param name="Source">The store.</param>
/// <param name="DevelopmentFile">The development file, if it sets the setting too.</param>
internal sealed record StoreRoute(Uri Source, string? DevelopmentFile);

/// <summary>What the files of one environment folder say.</summary>
/// <param name="Values">The settings.</param>
/// <param name="SourceDirective">The provider address, if a file names one.</param>
/// <param name="AnyFile">Whether any of the files exists.</param>
internal sealed record FileLoadResult(Dictionary<string, string> Values, string? SourceDirective, bool AnyFile);
