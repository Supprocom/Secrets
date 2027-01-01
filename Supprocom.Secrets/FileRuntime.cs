using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.Unicode;

namespace Supprocom.Secrets;

public sealed class SupprocomSecretFileStore :
    ISecretStore,
    ISecretDocumentStore,
    ISecretDocumentUpdater,
    ISecretFileProtectionManager
{
    private readonly SecretFileRuntime _runtime;

    public SupprocomSecretFileStore(SupprocomSecretsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _runtime = new SecretFileRuntime(options);
    }

    public SupprocomSecretFileStore(SupprocomSecretFileOptions options, string? environmentName = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        var root = new SupprocomSecretsOptions
        {
            EnvironmentName = environmentName
        };
        CopyFileOptions(options, root.File);
        _runtime = new SecretFileRuntime(root);
    }

    public async Task<IReadOnlyDictionary<string, string>> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        FileLoadResult result = await _runtime.LoadAsync(cancellationToken).ConfigureAwait(false);
        if (result.SourceDirective is not null)
        {
            throw new SupprocomSecretsException(
                "ExternalProviderPointer",
                "The local file contains SUPPROCOM_SECRET_SOURCE and is not itself the selected secret store.");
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
        await _runtime.MutateAsync(key, value, delete: false, cancellationToken).ConfigureAwait(false);
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        return _runtime.MutateAsync(key, value: null, delete: true, cancellationToken);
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

    private static void CopyFileOptions(
        SupprocomSecretFileOptions source,
        SupprocomSecretFileOptions target)
    {
        target.Directory = source.Directory;
        target.ActiveName = source.ActiveName;
        target.DevelopmentName = source.DevelopmentName;
        target.TemplateName = source.TemplateName;
        target.DevelopmentTemplateName = source.DevelopmentTemplateName;
        target.DevelopmentReplacementTemplateName = source.DevelopmentReplacementTemplateName;
        target.Import = source.Import;
        target.DevelopmentComposition = source.DevelopmentComposition;
        target.Recovery = source.Recovery;
        target.Protection = source.Protection;
        target.InstallationKeyPath = source.InstallationKeyPath;
        target.InstallationKeyStore = source.InstallationKeyStore;
    }
}

internal sealed class SecretFileRuntime
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> WriterLocks =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    internal static Func<CancellationToken, Task>? ImportPreservationBeforeInstallHook { get; set; }

    internal static Func<CancellationToken, Task>? UnprotectBeforeInstallHook { get; set; }

    private readonly SupprocomSecretsOptions _options;
    private readonly SupprocomSecretFileOptions _fileOptions;
    private string? _cachedKeyPath;

    public SecretFileRuntime(SupprocomSecretsOptions options)
    {
        _options = options;
        _fileOptions = options.File;
    }

    public string DirectoryPath => Path.GetFullPath(
        _fileOptions.Directory ?? Path.Combine(AppContext.BaseDirectory, "Environment"));

    public async Task<FileLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        Directory.CreateDirectory(DirectoryPath);
        bool protect = _fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm;
        if (!protect)
            CloseKeptCopies();
        DevelopmentSelection? development = SelectDevelopment();

        var files = new List<PhysicalFile>();
        if (development.HasValue && development.Value.Composition == SecretFileComposition.Replace)
        {
            files.Add(await LoadPhysicalAsync(
                    development.Value.Name,
                    development.Value.TemplateName,
                    cancellationToken)
                .ConfigureAwait(false));
        }
        else
        {
            PhysicalFile baseFile = await LoadPhysicalAsync(
                    _fileOptions.ActiveName,
                    _fileOptions.TemplateName,
                    cancellationToken)
                .ConfigureAwait(false);
            files.Add(baseFile);
            if (development.HasValue)
            {
                files.Add(await LoadPhysicalAsync(
                        development.Value.Name,
                        development.Value.TemplateName,
                        cancellationToken)
                    .ConfigureAwait(false));
            }
        }

        // After the files, so that the key has just proven to be the right one.
        if (protect)
        {
            foreach (string copy in KeptCopies())
                await EncryptOldCopyAsync(copy, cancellationToken).ConfigureAwait(false);
        }

        foreach (PhysicalFile file in files)
        {
            // The warning says that the file holds settings, so one with a value has to be there.
            if (file.Document.Values.Values.Concat(file.Document.LocalOptions.Values).Any(value => value.Length != 0))
                SecretFile.WarnIfEveryoneCanRead(file.Path);
        }

        string? source = null;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (PhysicalFile file in files)
        {
            if (file.Document.SourceDirective is not null)
            {
                if (source is not null)
                {
                    throw new SupprocomSecretsException(
                        "DuplicateSecretSource",
                        $"SUPPROCOM_SECRET_SOURCE is declared more than once across the composed files.");
                }

                source = file.Document.SourceDirective;
            }

            foreach (KeyValuePair<string, string> item in file.Document.Values)
                values[item.Key] = item.Value;
        }

        if (source is not null && values.Count != 0)
        {
            throw new SupprocomSecretsException(
                "PointerFileContainsConfiguration",
                "When SUPPROCOM_SECRET_SOURCE is selected, the composed dotenv files may contain only that directive, SUPPROCOM_LOCAL_OPTIONS, comments, and blank lines.");
        }

        var localOptions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (PhysicalFile file in files)
        {
            foreach (KeyValuePair<string, string> item in file.Document.LocalOptions)
                localOptions[item.Key] = item.Value;
        }

        foreach (KeyValuePair<string, string> item in localOptions)
            values[item.Key] = item.Value;

        if (source is not null)
            ValidateSourceDirective(source);

        return new FileLoadResult(
            values,
            source,
            localOptions,
            files.Count == 0 ? null : files[^1].Document);
    }

    public async Task<string> ReadDocumentAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        Directory.CreateDirectory(DirectoryPath);
        PhysicalFile file = await LoadPhysicalAsync(
                _fileOptions.ActiveName,
                _fileOptions.TemplateName,
                cancellationToken)
            .ConfigureAwait(false);
        return file.Document.RawText;
    }

    public async Task ReplaceDocumentAsync(string document, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        Directory.CreateDirectory(DirectoryPath);
        string activePath = Path.Combine(DirectoryPath, _fileOptions.ActiveName);
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, activePath);
        ValidateDocumentSemantics(parsed);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteAtomicAsync(activePath, document, null, FilePermissionSnapshot.Capture(activePath), cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            writerLock.Release();
        }
    }

    public async Task<SecretFileProtectionState> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        string activePath = Path.Combine(DirectoryPath, _fileOptions.ActiveName);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(activePath))
                return SecretFileProtectionState.Missing;

            byte[] bytes;
            try
            {
                bytes = await File.ReadAllBytesAsync(activePath, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                throw new SupprocomSecretsException(
                    "ProtectionFileReadFailed",
                    $"Unable to read the protection state of active file '{activePath}'.",
                    exception);
            }

            try
            {
                return ClassifyProtectionState(bytes, activePath);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        finally
        {
            writerLock.Release();
        }
    }

    public async Task UnprotectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        if (_fileOptions.Protection != SecretFileProtection.InstallationBoundAesGcm)
        {
            throw new SupprocomSecretsException(
                "ProtectionConfigurationMismatch",
                "Unprotect requires installation-bound AES-GCM protection to be configured.");
        }

        string activePath = Path.Combine(DirectoryPath, _fileOptions.ActiveName);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(activePath))
            {
                throw new SupprocomSecretsException(
                    "ProtectionFileMissing",
                    $"Cannot unprotect active file '{activePath}' because it does not exist.");
            }

            byte[] envelope;
            FilePermissionSnapshot rights;
            try
            {
                (envelope, rights) = await FilePermissionSnapshot.ReadAsync(activePath, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                throw new SupprocomSecretsException(
                    "ProtectionFileReadFailed",
                    $"Unable to read active file '{activePath}' for unprotect.",
                    exception);
            }

            try
            {
                SecretFileProtectionState state = ClassifyProtectionState(envelope, activePath);
                if (state == SecretFileProtectionState.Plaintext)
                {
                    throw new SupprocomSecretsException(
                        "ProtectionFileAlreadyPlaintext",
                        $"Active file '{activePath}' is already plaintext.");
                }

                string? plaintext = OpenWithClearedKey(envelope, activePath);
                if (plaintext is null)
                {
                    byte[] key = await GetExistingInstallationKeyAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        plaintext = SecretFileProtectionCodec.Decrypt(envelope, key, activePath);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(key);
                    }
                }

                await WritePlaintextAtomicAsync(activePath, plaintext, rights, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(envelope);
            }
        }
        finally
        {
            writerLock.Release();
        }
    }

    public async Task MutateAsync(
        string key,
        string? value,
        bool delete,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        string normalizedKey = NormalizeMutationKey(key);
        Directory.CreateDirectory(DirectoryPath);
        string activePath = Path.Combine(DirectoryPath, _fileOptions.ActiveName);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            PhysicalFile physical = await LoadPhysicalCoreAsync(
                    _fileOptions.ActiveName,
                    _fileOptions.TemplateName,
                    cancellationToken)
                .ConfigureAwait(false);
            ParsedSecretDocument document = physical.Document;

            if (document.SourceDirective is not null)
            {
                throw new SupprocomSecretsException(
                    "ExternalProviderPointer",
                    "The pointer file cannot be mutated through the built-in local store.");
            }

            bool isLocal = document.LocalOptions.ContainsKey(normalizedKey);
            if (isLocal)
            {
                JsonNode local = document.LocalOptionsNode
                    ?? throw new SupprocomSecretsException(
                        "InvalidLocalOptions",
                        "The local-options document structure is unavailable for mutation.");
                if (!MutateLocalNode(local, normalizedKey, value, delete))
                {
                    throw new SupprocomSecretsException(
                        "InvalidLocalOptions",
                        "The local-options document structure does not match its flattened configuration paths.");
                }

                document.LocalOptions.Clear();
                foreach (KeyValuePair<string, string> item in SecretDocumentParser.FlattenJsonNode(
                             local,
                             activePath,
                             "SUPPROCOM_LOCAL_OPTIONS"))
                {
                    document.LocalOptions[item.Key] = item.Value;
                }

                document.HasLocalOptions = local is JsonObject localObject && localObject.Count != 0;
            }
            else
            {
                if (delete)
                    document.Values.Remove(normalizedKey);
                else
                    document.Values[normalizedKey] = value!;
            }

            string serialized = SecretDocumentSerializer.Serialize(document);
            ParsedSecretDocument validated = SecretDocumentParser.Parse(serialized, activePath);
            ValidateDocumentSemantics(validated);
            await WriteAtomicAsync(activePath, serialized, null, physical.Rights, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writerLock.Release();
        }
    }

    public async Task UpdateDocumentAsync(
        Func<IReadOnlyList<SupprocomSecretSetting>, IReadOnlyList<SupprocomSecretSetting>> update,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(update);
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        Directory.CreateDirectory(DirectoryPath);

        string activePath = Path.Combine(DirectoryPath, _fileOptions.ActiveName);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);

        byte[] originalBytes = Array.Empty<byte>();
        bool originalExists = false;
        FilePermissionSnapshot? originalPermissions = null;
        try
        {
            originalExists = File.Exists(activePath);
            if (originalExists)
            {
                (originalBytes, originalPermissions) = await ReadUpdateSnapshotAsync(
                        activePath,
                        cancellationToken)
                    .ConfigureAwait(false);
            }

            try
            {
                PhysicalFile physical = await LoadPhysicalCoreAsync(
                        _fileOptions.ActiveName,
                        _fileOptions.TemplateName,
                        cancellationToken)
                    .ConfigureAwait(false);
                ParsedSecretDocument document = physical.Document;

                if (document.SourceDirective is not null)
                {
                    throw new SupprocomSecretsException(
                        "ExternalProviderPointer",
                        "The pointer file cannot be atomically updated through the built-in local store.");
                }

                if (document.HasLocalOptions)
                {
                    throw new SupprocomSecretsException(
                        "LocalOptionsUpdateUnsupported",
                        "Atomic structured updates cannot edit SUPPROCOM_LOCAL_OPTIONS documents.");
                }

                var snapshot = document.Values
                    .Select(item => new SupprocomSecretSetting(item.Key, item.Value))
                    .ToArray();
                IReadOnlyList<SupprocomSecretSetting> transformed =
                    update(Array.AsReadOnly(snapshot));
                if (transformed is null)
                {
                    throw new SupprocomSecretsException(
                        "DocumentUpdateResultMissing",
                        "The atomic document update callback returned no settings.");
                }

                string serialized = SecretDocumentSerializer.Serialize(
                    transformed.Select(setting =>
                        new KeyValuePair<string, string>(setting.Key, setting.Value)));
                ParsedSecretDocument validated = SecretDocumentParser.Parse(serialized, activePath);
                ValidateDocumentSemantics(validated);
                cancellationToken.ThrowIfCancellationRequested();
                await WriteAtomicAsync(activePath, serialized, null, physical.Rights, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                try
                {
                    await RestoreUpdateSnapshotAsync(
                            activePath,
                            originalExists,
                            originalBytes,
                            originalPermissions)
                        .ConfigureAwait(false);
                }
                catch (Exception rollbackException)
                {
                    throw new SupprocomSecretsException(
                        "DocumentUpdateRollbackFailed",
                        "Unable to restore the active file after an atomic document update failed.",
                        new AggregateException(exception, rollbackException));
                }

                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(originalBytes);
            writerLock.Release();
        }
    }

    private async Task<PhysicalFile> LoadPhysicalAsync(
        string name,
        string templateName,
        CancellationToken cancellationToken)
    {
        string activePath = Path.Combine(DirectoryPath, name);
        SemaphoreSlim writerLock = GetWriterLock(activePath);
        await writerLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await LoadPhysicalCoreAsync(name, templateName, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writerLock.Release();
        }
    }

    private async Task<PhysicalFile> LoadPhysicalCoreAsync(
        string name,
        string templateName,
        CancellationToken cancellationToken)
    {
        string activePath = Path.Combine(DirectoryPath, name);
        string templatePath = Path.Combine(DirectoryPath, templateName);

        if (!File.Exists(activePath) || new FileInfo(activePath).Length == 0)
        {
            // An empty file that is there keeps its rights.
            FilePermissionSnapshot? empty = FilePermissionSnapshot.Capture(activePath);
            if (!File.Exists(templatePath))
                return new PhysicalFile(
                    new ParsedSecretDocument(activePath, string.Empty),
                    activePath,
                    empty);

            return await CreateFromTemplateAsync(activePath, templatePath, empty, cancellationToken)
                .ConfigureAwait(false);
        }

        (byte[] originalBytes, FilePermissionSnapshot rights) =
            await FilePermissionSnapshot.ReadAsync(activePath, cancellationToken).ConfigureAwait(false);
        // What a cleared key encrypted is no secret, so it is treated like plain text and encrypted below.
        string? readable = _fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm
            ? OpenWithClearedKey(originalBytes, activePath)
            : null;
        if (readable is not null)
            originalBytes = Encoding.UTF8.GetBytes(readable);

        string plaintext;
        try
        {
            plaintext = await ReadPlaintextAsync(originalBytes, activePath, cancellationToken).ConfigureAwait(false);
        }
        catch (SupprocomSecretsException)
        {
            if (_fileOptions.Recovery != SecretFileRecovery.QuarantineAndRestoreTemplate)
                throw;

            return await RecoverAsync(activePath, templatePath, originalBytes, rights, cancellationToken)
                .ConfigureAwait(false);
        }

        try
        {
            ParsedSecretDocument parsed = SecretDocumentParser.Parse(plaintext, activePath);
            ValidateDocumentSemantics(parsed);
            await EnsureProtectedAsync(activePath, originalBytes, plaintext, rights, cancellationToken).ConfigureAwait(false);
            return new PhysicalFile(parsed, activePath, rights);
        }
        catch (Exception exception) when (readable is not null && (exception is IOException or UnauthorizedAccessException))
        {
            throw new SupprocomSecretsException(
                "EnvFileNotEncrypted",
                $"The values in '{activePath}' can't be encrypted again: {exception.Message} Make its folder writable for this account, and start the app again.",
                exception);
        }
        catch (SupprocomSecretsException parseException)
        {
            if (_fileOptions.Import != SecretFileImport.JsonWithCommentsOnce)
            {
                if (_fileOptions.Recovery != SecretFileRecovery.QuarantineAndRestoreTemplate)
                    throw;

                return await RecoverAsync(activePath, templatePath, originalBytes, rights, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (SecretDocumentParser.TryParseJsonObject(plaintext, activePath, out _, out _))
            {
                ParsedSecretDocument imported = JsonWithCommentsImporter.Import(plaintext, activePath);
                ValidateDocumentSemantics(imported);
                string canonical = SecretDocumentSerializer.Serialize(imported);
                ParsedSecretDocument reparsed = SecretDocumentParser.Parse(canonical, activePath);
                ValidateDocumentSemantics(reparsed);
                await PreserveOriginalAsync(activePath, originalBytes, cancellationToken).ConfigureAwait(false);
                await WriteAtomicAsync(activePath, canonical, null, rights, cancellationToken).ConfigureAwait(false);
                return new PhysicalFile(reparsed, activePath, rights);
            }

            if (_fileOptions.Recovery != SecretFileRecovery.QuarantineAndRestoreTemplate)
                throw new SupprocomSecretsException(
                    parseException.Code,
                    parseException.Message,
                    parseException);

            return await RecoverAsync(activePath, templatePath, originalBytes, rights, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task<PhysicalFile> CreateFromTemplateAsync(
        string activePath,
        string templatePath,
        FilePermissionSnapshot? permissions,
        CancellationToken cancellationToken)
    {
        byte[] templateBytes = await File.ReadAllBytesAsync(templatePath, cancellationToken).ConfigureAwait(false);
        ParsedSecretDocument template = ValidateTemplate(templateBytes, templatePath);
        await WriteAtomicAsync(activePath, template.RawText, templateBytes, permissions, cancellationToken).ConfigureAwait(false);
        ParsedSecretDocument active = SecretDocumentParser.Parse(template.RawText, activePath);
        return new PhysicalFile(active, activePath, permissions);
    }

    private async Task<PhysicalFile> RecoverAsync(
        string activePath,
        string templatePath,
        byte[] originalBytes,
        FilePermissionSnapshot permissions,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(templatePath))
        {
            throw new SupprocomSecretsException(
                "RecoveryTemplateMissing",
                $"Cannot recover '{activePath}' because template '{templatePath}' does not exist.");
        }

        byte[] templateBytes = await File.ReadAllBytesAsync(templatePath, cancellationToken).ConfigureAwait(false);
        ParsedSecretDocument template = ValidateTemplate(templateBytes, templatePath);
        string? temporary = await PrepareAtomicFileAsync(
                activePath,
                template.RawText,
                templateBytes,
                cancellationToken,
                permissions)
            .ConfigureAwait(false);

        string quarantinePath = CreateUniqueSibling(activePath, ".unreadable-");
        bool quarantined = false;
        try
        {
            File.Move(activePath, quarantinePath);
            quarantined = true;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            DeleteTemporaryFile(temporary);
            throw new SupprocomSecretsException(
                "RecoveryQuarantineFailed",
                $"Unable to quarantine unreadable active file '{activePath}'.",
                exception);
        }

        try
        {
            File.Move(temporary!, activePath);
            temporary = null;
            ParsedSecretDocument restored = SecretDocumentParser.Parse(template.RawText, activePath);
            _ = originalBytes;
            if (_fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm)
                await EncryptNewCopyAsync(quarantinePath, cancellationToken).ConfigureAwait(false);
            else
                SecretFile.CloseNewCopy(quarantinePath);
            return new PhysicalFile(restored, activePath, permissions);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            if (quarantined && !File.Exists(activePath) && File.Exists(quarantinePath))
            {
                try
                {
                    File.Move(quarantinePath, activePath);
                }
                catch (Exception rollbackException) when (
                    rollbackException is IOException or UnauthorizedAccessException or ArgumentException or
                    NotSupportedException)
                {
                    throw new SupprocomSecretsException(
                        "RecoveryRollbackFailed",
                        $"Unable to restore unreadable active file '{activePath}' after recovery failed.",
                        rollbackException);
                }
            }

            throw new SupprocomSecretsException(
                "RecoveryReplacementFailed",
                $"Unable to install the validated recovery file '{activePath}'.",
                exception);
        }
        finally
        {
            DeleteTemporaryFile(temporary);
        }
    }

    // Up to 0.1.7.1, the array of an app's own key store was cleared after use. A store that returned it again gave 32 zero
    // bytes as the key, and everybody knows those. Null for content that another key encrypted, and in an app without its
    // own key store, which can't have such content.
    private string? OpenWithClearedKey(byte[] content, string path)
    {
        if (_fileOptions.InstallationKeyStore is null or FileInstallationKeyStore || !SecretFileProtectionCodec.IsEnvelope(content))
            return null;
        string text;
        try
        {
            text = SecretFileProtectionCodec.Decrypt(content, new byte[32], path);
        }
        catch (SupprocomSecretsException)
        {
            return null;
        }

        SecretFile.Report(
            $"Supprocom.Secrets: ANYBODY WITH A COPY OF THE SETTINGS IN '{DirectoryPath}' CAN READ THEM. An error in an earlier " +
            "version of this package encrypted them with a key that isn't secret. Change the passwords in them, and delete old copies.");
        return text;
    }

    private async Task<string> ReadPlaintextAsync(
        byte[] bytes,
        string path,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (SecretFileProtectionCodec.IsEnvelope(bytes))
        {
            if (_fileOptions.Protection != SecretFileProtection.InstallationBoundAesGcm)
            {
                throw new SupprocomSecretsException(
                    "ProtectedFileRequiresProtection",
                    $"Active file '{path}' is protected and requires installation-bound AES-GCM configuration.");
            }

            byte[] key = await GetExistingInstallationKeyAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return SecretFileProtectionCodec.Decrypt(bytes, key, path);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException exception)
        {
            throw new SupprocomSecretsException(
                "InvalidDocumentEncoding",
                $"Active file '{path}' is not valid UTF-8.",
                exception);
        }
    }

    private static SecretFileProtectionState ClassifyProtectionState(byte[] bytes, string path)
    {
        if (SecretFileProtectionCodec.IsEnvelope(bytes))
            return SecretFileProtectionState.Protected;

        if (SecretFileProtectionCodec.HasEnvelopeMarker(bytes))
        {
            throw new SupprocomSecretsException(
                "InvalidProtectedDocument",
                $"Active file '{path}' contains an incomplete protection envelope.");
        }

        return SecretFileProtectionState.Plaintext;
    }

    private async Task WritePlaintextAtomicAsync(
        string path,
        string plaintext,
        FilePermissionSnapshot permissions,
        CancellationToken cancellationToken)
    {
        byte[] payload = Encoding.UTF8.GetBytes(plaintext);
        string? temporary = null;
        try
        {
            temporary = await PreparePayloadFileAsync(
                    path,
                    payload,
                    permissions,
                    cancellationToken)
                .ConfigureAwait(false);

            if (UnprotectBeforeInstallHook is { } hook)
                await hook(cancellationToken).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, path, overwrite: true);
            temporary = null;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SupprocomSecretsException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new SupprocomSecretsException(
                "ProtectionUnprotectWriteFailed",
                $"Unable to install the plaintext active file '{path}'.",
                exception);
        }
        finally
        {
            DeleteTemporaryFile(temporary);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private async Task EnsureProtectedAsync(
        string path,
        byte[] originalBytes,
        string plaintext,
        FilePermissionSnapshot permissions,
        CancellationToken cancellationToken)
    {
        if (_fileOptions.Protection != SecretFileProtection.InstallationBoundAesGcm ||
            SecretFileProtectionCodec.IsEnvelope(originalBytes))
        {
            return;
        }

        await WriteAtomicAsync(path, plaintext, null, permissions, cancellationToken).ConfigureAwait(false);
    }

    // The rights are those of the file that was read; null for a new file, which is the owner's alone.
    private async Task WriteAtomicAsync(
        string path,
        string plaintext,
        byte[]? originalPlaintextBytes,
        FilePermissionSnapshot? permissions,
        CancellationToken cancellationToken)
    {
        string temporary = await PrepareAtomicFileAsync(
                path,
                plaintext,
                originalPlaintextBytes,
                cancellationToken,
                permissions)
            .ConfigureAwait(false);
        string? leftPlain = _fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm
            ? SecretFile.PlainTargetOfLink(path)
            : null;
        try
        {
            File.Move(temporary, path, overwrite: true);
            temporary = string.Empty;
        }
        finally
        {
            DeleteTemporaryFile(temporary);
        }

        if (leftPlain is not null)
        {
            SecretFile.Report(
                $"Supprocom.Secrets: '{leftPlain}' still holds settings in plain text. '{Path.GetFileName(path)}' was a link " +
                "to it and is now an encrypted file of its own. Delete it or move it away.");
        }
    }

    private async Task<string> PrepareAtomicFileAsync(
        string path,
        string plaintext,
        byte[]? originalPlaintextBytes,
        CancellationToken cancellationToken,
        FilePermissionSnapshot? permissions)
    {
        byte[] payload;
        if (_fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm)
        {
            byte[] key = await GetInstallationKeyAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                payload = SecretFileProtectionCodec.Encrypt(plaintext, key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        else
        {
            payload = originalPlaintextBytes?.ToArray() ?? Encoding.UTF8.GetBytes(plaintext);
        }

        try
        {
            return await PreparePayloadFileAsync(path, payload, permissions, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            if (_fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm)
                CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static async Task<string> PreparePayloadFileAsync(
        string path,
        byte[] payload,
        FilePermissionSnapshot? permissions,
        CancellationToken cancellationToken)
    {
        string directory = Path.GetDirectoryName(path) ?? throw new InvalidOperationException("Missing file directory.");
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, $".supprocom-{Guid.NewGuid():N}.tmp");
        try
        {
            await using (FileStream stream = SecretFile.Create(temporary, bufferSize: 81920))
            {
                permissions?.Apply(stream);
                await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            return temporary;
        }
        catch
        {
            DeleteTemporaryFile(temporary);
            throw;
        }
    }

    private static void DeleteTemporaryFile(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return;

        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static async Task<(byte[] Content, FilePermissionSnapshot Rights)> ReadUpdateSnapshotAsync(
        string activePath,
        CancellationToken cancellationToken)
    {
        try
        {
            return await FilePermissionSnapshot.ReadAsync(activePath, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            throw new SupprocomSecretsException(
                "DocumentUpdateReadFailed",
                $"Unable to read active file '{activePath}' before an atomic document update.",
                exception);
        }
    }

    private static async Task RestoreUpdateSnapshotAsync(
        string activePath,
        bool originalExists,
        byte[] originalBytes,
        FilePermissionSnapshot? originalPermissions)
    {
        if (!originalExists)
        {
            if (File.Exists(activePath))
                File.Delete(activePath);
            return;
        }

        string temporary = await PreparePayloadFileAsync(
                activePath,
                originalBytes,
                originalPermissions,
                CancellationToken.None)
            .ConfigureAwait(false);
        try
        {
            File.Move(temporary, activePath, overwrite: true);
            temporary = string.Empty;
        }
        finally
        {
            DeleteTemporaryFile(temporary);
        }
    }

    private async Task PreserveOriginalAsync(
        string activePath,
        byte[] originalBytes,
        CancellationToken cancellationToken)
    {
        string sibling = CreateUniqueSibling(activePath, ".pre-supprocom-import-");
        // A new file is for this account only. On Windows the copy gets the active file's rules, as before.
        FilePermissionSnapshot? permissions = OperatingSystem.IsWindows()
            ? FilePermissionSnapshot.Capture(activePath)
            : null;
        byte[] content = originalBytes;
        if (_fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm &&
            !SecretFileProtectionCodec.IsEnvelope(originalBytes))
        {
            byte[] key = await GetInstallationKeyAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                content = SecretFileProtectionCodec.Encrypt(originalBytes.AsSpan(), key);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        string? temporary = null;
        try
        {
            temporary = await PreparePayloadFileAsync(activePath, content, permissions, cancellationToken)
                .ConfigureAwait(false);
            if (new FileInfo(temporary).Length != content.Length)
            {
                throw new SupprocomSecretsException(
                    "ImportPreservationFailed",
                    "The preserved import source did not contain the complete original document.");
            }

            if (ImportPreservationBeforeInstallHook is { } hook)
                await hook(cancellationToken).ConfigureAwait(false);

            File.Move(temporary, sibling);
            temporary = null;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SupprocomSecretsException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new SupprocomSecretsException(
                "ImportPreservationFailed",
                "Unable to preserve the exact original import document.",
                exception);
        }
        finally
        {
            DeleteTemporaryFile(temporary);
        }
    }

    // The copies of this and earlier versions that lie beside the files: imported and unreadable originals.
    private IEnumerable<string> KeptCopies()
    {
        try
        {
            return Directory.GetFiles(DirectoryPath)
                .Where(path => Path.GetFileName(path) is { } name &&
                    (name.StartsWith(".pre-supprocom-", StringComparison.Ordinal) ||
                     name.StartsWith(".unreadable-", StringComparison.Ordinal)))
                .ToArray();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            if (_fileOptions.Protection == SecretFileProtection.InstallationBoundAesGcm)
            {
                SecretFile.Report(
                    $"Supprocom.Secrets: '{DirectoryPath}' can't be searched for old copies with settings in plain text " +
                    $"({exception.GetType().Name}).");
            }

            return [];
        }
    }

    /// <summary>Without protection a kept copy stays plain, but only this account may read it.</summary>
    private void CloseKeptCopies()
    {
        if (OperatingSystem.IsWindows())
            return;

        foreach (string path in KeptCopies())
        {
            try
            {
                byte[] content = File.ReadAllBytes(path);
                if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content))
                    continue;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // It can't be told to be encrypted, so it is closed like a plain one.
            }

            SecretFile.Close(path);
        }
    }

    /// <summary>A copy from before this start: the app started with it so far, so it goes on doing so.</summary>
    private async Task EncryptOldCopyAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await EncryptKeptCopyAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            // Removed since it was listed, or a link that leads nowhere.
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            SecretFile.ReportNotEncrypted(path, exception.GetType().Name);
        }
    }

    /// <summary>The copy that this start makes of an unreadable file: failing to encrypt it is an error.</summary>
    private async Task EncryptNewCopyAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await EncryptKeptCopyAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A missing permission has another remedy than, say, a full disk, so it has a code of its own.
            throw new SupprocomSecretsException(
                exception is UnauthorizedAccessException ? "EnvFileWriteDenied" : "EnvFileWriteFailed",
                $"Unable to encrypt the kept copy '{path}'.",
                exception);
        }
    }

    /// <summary>
    /// Encrypts a plain kept copy in the whole-file format, beside it and moved into place. A copy that is a link, or
    /// that nobody could read again once encrypted, stays as it is and is named.
    /// </summary>
    private async Task EncryptKeptCopyAsync(string path, CancellationToken cancellationToken)
    {
        bool isLink = new FileInfo(path).LinkTarget is not null;
        byte[] content = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        if (OpenWithClearedKey(content, path) is { } readable)
            content = Encoding.UTF8.GetBytes(readable);
        else if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content))
            return;

        // What a link leads to may be any file of this account, so it is never changed.
        if (isLink)
        {
            SecretFile.ReportNotEncrypted(path, "it is a link");
            return;
        }

        // Decryption gives text, so other bytes would be lost.
        if (!Utf8.IsValid(content))
        {
            SecretFile.Close(path);
            SecretFile.ReportNotEncrypted(path, "it isn't UTF-8 text");
            return;
        }

        byte[] key = await GetInstallationKeyAsync(cancellationToken).ConfigureAwait(false);
        byte[] envelope;
        try
        {
            envelope = SecretFileProtectionCodec.Encrypt(content.AsSpan(), key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(content);
        }

        // On Windows the copy keeps its rules; elsewhere the encrypted copy is for this account only.
        FilePermissionSnapshot? permissions = OperatingSystem.IsWindows()
            ? FilePermissionSnapshot.Capture(path)
            : null;
        string temporary = await PreparePayloadFileAsync(path, envelope, permissions, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            File.Move(temporary, path, overwrite: true);
            temporary = string.Empty;
        }
        finally
        {
            DeleteTemporaryFile(temporary);
        }
    }

    private ParsedSecretDocument ValidateTemplate(byte[] bytes, string templatePath)
    {
        if (bytes.Length == 0)
            throw new SupprocomSecretsException("InvalidTemplate", $"Template '{templatePath}' is empty.");
        if (SecretFileProtectionCodec.IsEnvelope(bytes))
        {
            throw new SupprocomSecretsException(
                "EncryptedTemplate",
                $"Template '{templatePath}' must be plaintext canonical dotenv.");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException exception)
        {
            throw new SupprocomSecretsException(
                "InvalidTemplate",
                $"Template '{templatePath}' is not valid UTF-8.",
                exception);
        }

        ParsedSecretDocument document = SecretDocumentParser.Parse(text, templatePath);
        if (document.RawText.Length == 0)
            throw new SupprocomSecretsException("InvalidTemplate", $"Template '{templatePath}' is empty.");
        ValidateDocumentSemantics(document);
        return document;
    }

    private DevelopmentSelection? SelectDevelopment()
    {
        if (!string.Equals(GetEnvironmentName(), "Development", StringComparison.OrdinalIgnoreCase))
            return null;

        string overlayTemplate = Path.Combine(DirectoryPath, _fileOptions.DevelopmentTemplateName);
        string replacementTemplate = Path.Combine(DirectoryPath, _fileOptions.DevelopmentReplacementTemplateName);
        string overlayPath = Path.Combine(DirectoryPath, ".dev.env");
        string replacementPath = Path.Combine(DirectoryPath, ".env.development");

        bool hasOverlay = File.Exists(overlayTemplate) || File.Exists(overlayPath);
        bool hasReplacement = File.Exists(replacementTemplate) || File.Exists(replacementPath);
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
                ? _fileOptions.DevelopmentReplacementTemplateName
                : _fileOptions.DevelopmentTemplateName;
            return new DevelopmentSelection(name, template, _fileOptions.DevelopmentComposition);
        }

        if (hasReplacement)
            return new DevelopmentSelection(
                ".env.development",
                _fileOptions.DevelopmentReplacementTemplateName,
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

    private void ValidateFileNames()
    {
        ValidateFileName(_fileOptions.ActiveName, nameof(_fileOptions.ActiveName));
        ValidateFileName(_fileOptions.TemplateName, nameof(_fileOptions.TemplateName));
        ValidateFileName(_fileOptions.DevelopmentTemplateName, nameof(_fileOptions.DevelopmentTemplateName));
        ValidateFileName(
            _fileOptions.DevelopmentReplacementTemplateName,
            nameof(_fileOptions.DevelopmentReplacementTemplateName));
        if (_fileOptions.DevelopmentName is not null)
            ValidateFileName(_fileOptions.DevelopmentName, nameof(_fileOptions.DevelopmentName));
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
        if (document.SourceDirective is not null && document.Values.Count != 0)
        {
            throw new SupprocomSecretsException(
                "PointerFileContainsConfiguration",
                "When SUPPROCOM_SECRET_SOURCE is selected, the dotenv document may contain only that directive, SUPPROCOM_LOCAL_OPTIONS, comments, and blank lines.");
        }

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
                "SUPPROCOM_SECRET_SOURCE must be a URI-shaped provider pointer without embedded credentials.");
        }

        if (uri.Scheme.Equals("env", StringComparison.OrdinalIgnoreCase))
        {
            throw new SupprocomSecretsException(
                "UnnecessaryEnvSource",
                "The built-in dotenv store is selected by omitting SUPPROCOM_SECRET_SOURCE; env:// is not a provider pointer.");
        }
    }

    private static bool MutateLocalNode(
        JsonNode root,
        string normalizedKey,
        string? value,
        bool delete)
    {
        string[] segments = normalizedKey.Split(':', StringSplitOptions.None);
        JsonNode? current = root;
        for (int index = 0; index < segments.Length - 1; index++)
        {
            if (current is JsonObject objectNode)
            {
                if (!TryGetJsonProperty(objectNode, segments[index], out _, out current))
                    return false;
            }
            else if (current is JsonArray arrayNode &&
                     int.TryParse(segments[index], out int arrayIndex) &&
                     arrayIndex >= 0 && arrayIndex < arrayNode.Count)
            {
                current = arrayNode[arrayIndex];
            }
            else
            {
                return false;
            }

            if (current is null)
                return false;
        }

        string leaf = segments[^1];
        switch (current)
        {
            case JsonObject objectNode when TryGetJsonProperty(objectNode, leaf, out string propertyName, out _):
                if (delete)
                    objectNode.Remove(propertyName);
                else
                    objectNode[propertyName] = JsonValue.Create(value);
                return true;
            case JsonArray arrayNode when int.TryParse(leaf, out int arrayIndex) &&
                arrayIndex >= 0 && arrayIndex < arrayNode.Count:
                if (delete)
                    arrayNode.RemoveAt(arrayIndex);
                else
                    arrayNode[arrayIndex] = JsonValue.Create(value);
                return true;
            default:
                return false;
        }
    }

    private static bool TryGetJsonProperty(
        JsonObject objectNode,
        string name,
        out string propertyName,
        out JsonNode? value)
    {
        foreach (KeyValuePair<string, JsonNode?> property in objectNode)
        {
            if (property.Key.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                propertyName = property.Key;
                value = property.Value;
                return true;
            }
        }

        propertyName = string.Empty;
        value = null;
        return false;
    }

    private static string NormalizeMutationKey(string key)
    {
        string normalized = SecretDocumentParser.NormalizeConfigurationKey(key.Trim());
        if (normalized.Length == 0)
            throw new SupprocomSecretsException("InvalidMutationKey", "Secret mutation key cannot be empty.");
        return normalized;
    }

    private static SemaphoreSlim GetWriterLock(string activePath) =>
        WriterLocks.GetOrAdd(Path.GetFullPath(activePath), _ => new SemaphoreSlim(1, 1));

    private async Task<byte[]> GetInstallationKeyAsync(CancellationToken cancellationToken)
    {
        if (_fileOptions.InstallationKeyStore is not null)
        {
            // The callers clear their key after use, and the store may return the same array again.
            return [.. await _fileOptions.InstallationKeyStore.GetOrCreateKeyAsync(cancellationToken).ConfigureAwait(false) ?? []];
        }

        string path = _fileOptions.InstallationKeyPath ?? Path.Combine(DirectoryPath, ".installation.key");
        if (!string.Equals(_cachedKeyPath, path, StringComparison.Ordinal))
            _cachedKeyPath = path;
        return await new FileInstallationKeyStore(path).GetOrCreateKeyAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<byte[]> GetExistingInstallationKeyAsync(CancellationToken cancellationToken)
    {
        string path = _fileOptions.InstallationKeyPath ?? Path.Combine(DirectoryPath, ".installation.key");
        if (!string.Equals(_cachedKeyPath, path, StringComparison.Ordinal))
            _cachedKeyPath = path;

        if (_fileOptions.InstallationKeyStore is not null)
        {
            return [.. await _fileOptions.InstallationKeyStore.ReadExistingKeyAsync(cancellationToken).ConfigureAwait(false) ?? []];
        }

        return await new FileInstallationKeyStore(path).ReadExistingKeyAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private static string CreateUniqueSibling(string activePath, string prefix)
    {
        string directory = Path.GetDirectoryName(activePath) ?? throw new InvalidOperationException("Missing file directory.");
        for (int attempt = 0; attempt < 10; attempt++)
        {
            string candidate = Path.Combine(
                directory,
                $"{prefix}{DateTime.UtcNow:yyyyMMddHHmmssfff}-{Guid.NewGuid():N}");
            if (!File.Exists(candidate))
                return candidate;
        }

        throw new SupprocomSecretsException(
            "UniqueSiblingFailed",
            $"Unable to allocate a unique recovery sibling for '{activePath}'.");
    }

    private readonly record struct DevelopmentSelection(
        string Name,
        string TemplateName,
        SecretFileComposition Composition);

    private sealed record PhysicalFile(ParsedSecretDocument Document, string Path, FilePermissionSnapshot? Rights);
}

internal sealed record FileLoadResult(
    Dictionary<string, string> Values,
    string? SourceDirective,
    Dictionary<string, string> LocalOptions,
    ParsedSecretDocument? LastDocument);
