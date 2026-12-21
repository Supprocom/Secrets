using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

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
        target.ChosenProtection = source.ChosenProtection;
        target.Optional = source.Optional;
        target.LockTimeout = source.LockTimeout;
        target.LockRetryDelay = source.LockRetryDelay;
        target.InstallationKeyPath = source.InstallationKeyPath;
        target.InstallationKeyStore = source.InstallationKeyStore;
    }
}

/// <summary>Reads and changes the files of one environment folder.</summary>
internal sealed class SecretFileRuntime
{
    internal static Func<CancellationToken, Task>? ImportPreservationBeforeInstallHook { get; set; }

    internal static Func<CancellationToken, Task>? UnprotectBeforeInstallHook { get; set; }

    private readonly SupprocomSecretsOptions _options;
    private readonly SupprocomSecretFileOptions _fileOptions;
    private readonly InstallationKeys _keys;

    public SecretFileRuntime(SupprocomSecretsOptions options)
    {
        _options = options;
        _fileOptions = options.File;
        _keys = new InstallationKeys(_fileOptions, DirectoryPath, options.Warning);
    }

    public string DirectoryPath => Path.GetFullPath(
        _fileOptions.Directory ?? Path.Combine(AppContext.BaseDirectory, "Environment"));

    private string ActivePath => Path.Combine(DirectoryPath, _fileOptions.ActiveName);

    private bool IsProtected =>
        (_fileOptions.ChosenProtection ?? DefaultProtection) == SecretFileProtection.InstallationBoundAesGcm;

    /// <summary>What applies when the app didn't choose.</summary>
    private static SecretFileProtection DefaultProtection => SecretFileProtection.None;

    public async Task<FileLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        DevelopmentSelection? development = SelectDevelopment();

        var names = new List<(string Name, string Template)>();
        if (development is not { Composition: SecretFileComposition.Replace })
            names.Add((_fileOptions.ActiveName, _fileOptions.TemplateName));
        if (development is { } selected)
            names.Add((selected.Name, selected.TemplateName));

        string? source = null;
        bool anyFile = false;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string name, string template) in names)
        {
            OpenedFile file = await LoadFileAsync(name, template, cancellationToken).ConfigureAwait(false);
            anyFile |= file.Exists;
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

        return new FileLoadResult(values, source, anyFile);
    }

    public async Task<string> ReadDocumentAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        OpenedFile file = await LoadFileAsync(_fileOptions.ActiveName, _fileOptions.TemplateName, cancellationToken)
            .ConfigureAwait(false);
        return file.Document.RawText;
    }

    public async Task ReplaceDocumentAsync(string document, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        document = SecretDocumentEditor.Modernize(document, ActivePath, legacy: false);
        ValidateDocumentSemantics(SecretDocumentParser.Parse(document, ActivePath));
        CreateDirectory();
        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        string? keyId = IsProtected && File.Exists(ActivePath)
            ? KeyIdOf(await ReadFileAsync(ActivePath, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false))
            : null;
        await SaveAsync(ActivePath, document, OpenedFile.Missing(ActivePath) with { KeyId = keyId }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SecretFileProtectionState> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        return File.Exists(ActivePath)
            ? Classify(await ReadFileAsync(ActivePath, "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false), ActivePath)
            : SecretFileProtectionState.Missing;
    }

    public async Task UnprotectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        if (!IsProtected)
        {
            throw new SupprocomSecretsException(
                "ProtectionConfigurationMismatch",
                "Unprotect requires installation-bound AES-GCM protection to be configured.");
        }

        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        if (!File.Exists(ActivePath))
        {
            throw new SupprocomSecretsException(
                "ProtectionFileMissing",
                $"Cannot unprotect active file '{ActivePath}' because it does not exist.");
        }

        byte[] content = await ReadFileAsync(ActivePath, "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false);
        if (Classify(content, ActivePath) == SecretFileProtectionState.Plaintext && KeyIdOf(content) is null)
        {
            throw new SupprocomSecretsException(
                "ProtectionFileAlreadyPlaintext",
                $"Active file '{ActivePath}' is already plaintext.");
        }

        string text = SecretFileProtectionCodec.IsEnvelope(content)
            ? await OpenOldTextAsync(content, cancellationToken).ConfigureAwait(false)
            : (await OpenAsync(content, ActivePath, cancellationToken).ConfigureAwait(false)).Document.RawText;
        await InstallAsync(
                ActivePath,
                Encoding.UTF8.GetBytes(text),
                keep: null,
                UnprotectBeforeInstallHook,
                "ProtectionUnprotectWriteFailed",
                cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>The settings of a file from 0.1.x, or its exact text when it isn't a .env, such as JSON.</summary>
    private async Task<string> OpenOldTextAsync(byte[] content, CancellationToken cancellationToken)
    {
        string text = await _keys.OpenOldFileAsync(content, ActivePath, cancellationToken).ConfigureAwait(false);
        try
        {
            return SecretDocumentEditor.Modernize(text, ActivePath, legacy: true);
        }
        catch (SupprocomSecretsException)
        {
            return text;
        }
    }

    public Task MutateAsync(string key, string? value, CancellationToken cancellationToken)
    {
        string name = NormalizeMutationKey(key);
        return ChangeAsync(
            document => SecretDocumentEditor.Set(document.RawText, ActivePath, name, value),
            cancellationToken);
    }

    public Task UpdateDocumentAsync(
        Func<IReadOnlyList<SupprocomSecretSetting>, IReadOnlyList<SupprocomSecretSetting>> update,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(update);
        return ChangeAsync(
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
            cancellationToken);
    }

    /// <summary>Opens the active file, changes its text and saves it once, so a failure leaves the file untouched.</summary>
    private async Task ChangeAsync(Func<ParsedSecretDocument, string> change, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateFileNames();
        CreateDirectory();
        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(ActivePath, _fileOptions.TemplateName, cancellationToken).ConfigureAwait(false);
        string changed = change(file.Document);
        cancellationToken.ThrowIfCancellationRequested();
        await RefuseProviderKeysAsync(file.Document, SecretDocumentParser.Parse(changed, ActivePath), cancellationToken).ConfigureAwait(false);
        await SaveAsync(ActivePath, changed, file, cancellationToken).ConfigureAwait(false);
    }

    private async Task<OpenedFile> LoadFileAsync(string name, string templateName, CancellationToken cancellationToken)
    {
        string path = Path.Combine(DirectoryPath, name);
        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(path, templateName, cancellationToken).ConfigureAwait(false);
        if (file.NeedsSaving || (IsProtected && file.Exists && _keys.MustRetireOldKey))
        {
            try
            {
                await SaveAsync(path, file.Document.RawText, file, cancellationToken).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException exception) when (
                file.CanStayAsItIs && exception.Code is "EnvFileWriteFailed" or "UpgradePreservationFailed" or "OldKeyNotRemoved")
            {
                _options.Warning(exception.Message);
            }
        }

        if (IsProtected && file.Exists)
            _keys.WarnAboutKeyInFolder();
        return file;
    }

    /// <summary>
    /// A setting that the provider has too would never be used, so saving it here is refused. The names come from the
    /// app's own start, or from the provider when the configuration wasn't loaded with these options.
    /// </summary>
    private async Task RefuseProviderKeysAsync(ParsedSecretDocument before, ParsedSecretDocument after, CancellationToken cancellationToken)
    {
        string[] saved =
        [
            .. after.Values
                .Where(item => !before.Values.TryGetValue(item.Key, out string? old) || old != item.Value)
                .Select(item => item.Key)
        ];
        if (saved.Length == 0 || ProviderRuntime.SelectSource(_options, before.SourceDirective) is not { } source)
            return;

        IReadOnlySet<string> provided = _options.ProviderKeys ??
            (await ProviderRuntime.LoadAsync(source, _options, [], cancellationToken).ConfigureAwait(false)).Keys
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (saved.FirstOrDefault(provided.Contains) is { } key)
        {
            throw new SupprocomSecretsException(
                "KeyComesFromProvider",
                $"'{key}' wasn't saved, because the app reads it from '{ProviderResolver.SafeLabel(source)}'. Change it there.");
        }
    }

    private void CreateDirectory() => Guard("EnvDirectoryCreateFailed", DirectoryPath, () => Directory.CreateDirectory(DirectoryPath));

    private Task<FileLock> EnterAsync(CancellationToken cancellationToken) =>
        FileLock.EnterAsync(DirectoryPath, _fileOptions.LockTimeout, _fileOptions.LockRetryDelay, cancellationToken);

    /// <summary>Reads a file, or its template when it's missing or empty. Nothing is written yet.</summary>
    private async Task<OpenedFile> OpenOrTemplateAsync(string path, string templateName, CancellationToken cancellationToken)
    {
        string templatePath = Path.Combine(DirectoryPath, templateName);
        var info = new FileInfo(path);
        if (!info.Exists || info.Length == 0)
        {
            if (Directory.Exists(path))
                throw new SupprocomSecretsException("EnvFileReadFailed", $"'{path}' is a folder, not a file.");
            return File.Exists(templatePath)
                ? new OpenedFile(await ReadTemplateAsync(templatePath, path, cancellationToken).ConfigureAwait(false), true, NeedsSaving: true)
                : OpenedFile.Missing(path) with { Exists = info.Exists };
        }

        byte[] content = await ReadFileAsync(path, "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        try
        {
            return await OpenAsync(content, path, cancellationToken).ConfigureAwait(false);
        }
        catch (SupprocomSecretsException exception) when (
            _fileOptions.Recovery == SecretFileRecovery.QuarantineAndRestoreTemplate &&
            exception.Code is not ("InstallationKeyReadFailed" or "KeyLocationUnavailable"))
        {
            if (!File.Exists(templatePath))
            {
                throw new SupprocomSecretsException(
                    "RecoveryTemplateMissing",
                    $"Cannot recover '{path}' because template '{templatePath}' does not exist.",
                    exception);
            }

            ParsedSecretDocument template = await ReadTemplateAsync(templatePath, path, cancellationToken).ConfigureAwait(false);
            return new OpenedFile(template, true, NeedsSaving: true)
            {
                Keep = new KeptOriginal(content, ".unreadable-", "RecoveryQuarantineFailed", $"{exception.Message} The settings were reset to the template.")
            };
        }
    }

    private async Task<OpenedFile> OpenAsync(byte[] content, string path, CancellationToken cancellationToken)
    {
        bool legacy = SecretFileProtectionCodec.IsEnvelope(content);
        string text;
        if (legacy)
        {
            RequireProtection(path);
            text = await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            text = DecodeText(content, path, "InvalidDocumentEncoding");
        }

        // The kept original is encrypted again, because its own key may be about to go.
        KeptOriginal? keep = legacy
            ? new KeptOriginal(Encoding.UTF8.GetBytes(text), ".pre-supprocom-upgrade-", "UpgradePreservationFailed", null)
            : null;
        string modern;
        try
        {
            modern = SecretDocumentEditor.Modernize(text, path, legacy);
        }
        catch (SupprocomSecretsException) when (
            _fileOptions.Import == SecretFileImport.JsonWithCommentsOnce &&
            SecretDocumentParser.TryParseJsonObject(text, path, out _, out _))
        {
            modern = JsonWithCommentsImporter.Import(text, path);
            keep = new KeptOriginal(Encoding.UTF8.GetBytes(text), ".pre-supprocom-import-", "ImportPreservationFailed", null);
        }

        ParsedSecretDocument stored = SecretDocumentParser.Parse(modern, path);
        ValidateDocumentSemantics(stored);

        var sealedValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? keyId = null;
        foreach ((string name, string value) in stored.Values)
        {
            if (EnvValueCipher.IsEncrypted(value))
            {
                sealedValues[name] = value;
                keyId ??= EnvValueCipher.KeyIdOf(name, value);
            }
        }

        ParsedSecretDocument document = stored;
        if (keyId is not null)
        {
            RequireProtection(path);
            byte[] key = await _keys.ReadAsync(keyId, cancellationToken).ConfigureAwait(false);
            try
            {
                document = SecretDocumentParser.Parse(
                    SecretDocumentEditor.Apply(modern, path, sealedValues.Select(item =>
                        new KeyValuePair<string, string?>(item.Key, EnvValueCipher.Decrypt(item.Key, item.Value, key)))),
                    path);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        bool needsSaving = keep is not null || (IsProtected && sealedValues.Count != stored.Values.Count) || modern != text;
        return new OpenedFile(document, true, needsSaving)
        {
            SealedValues = sealedValues,
            KeyId = keyId,
            Keep = keep,
            CanStayAsItIs = legacy || (keep is null && (!IsProtected || sealedValues.Count == stored.Values.Count))
        };
    }

    private void RequireProtection(string path)
    {
        if (!IsProtected)
        {
            throw new SupprocomSecretsException(
                "ProtectedFileRequiresProtection",
                $"Active file '{path}' is protected and requires installation-bound AES-GCM configuration.");
        }
    }

    /// <summary>Encrypts what has to be encrypted and swaps the new file in. Unchanged values keep their encrypted text.</summary>
    private async Task SaveAsync(string path, string text, OpenedFile previous, CancellationToken cancellationToken)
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
        if (IsProtected && (document.Values.Count != 0 || keep is not null || _keys.MustRetireOldKey))
        {
            byte[] key = await _keys.ReadForWritingAsync(previous.KeyId, cancellationToken).ConfigureAwait(false);
            try
            {
                bool sameKey = EnvValueCipher.KeyId(key) == previous.KeyId;
                text = SecretDocumentEditor.Apply(text, path, document.Values.Select(item =>
                    new KeyValuePair<string, string?>(
                        item.Key,
                        sameKey && previous.SealedValues.TryGetValue(item.Key, out string? old) && previous.Document.Values[item.Key] == item.Value
                            ? old
                            : EnvValueCipher.Encrypt(item.Key, item.Value, key))));
                if (keep is { Reset: null })
                    keep = keep with { Content = SecretFileProtectionCodec.Encrypt(Encoding.UTF8.GetString(keep.Content), key) };
                await InstallAsync(path, Encoding.UTF8.GetBytes(text), keep, null, "EnvFileWriteFailed", cancellationToken).ConfigureAwait(false);
                await _keys.RetireOldKeyAsync(
                    key,
                    (other, content) => InstallAsync(other, content, null, null, "EnvFileWriteFailed", cancellationToken),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        await InstallAsync(path, Encoding.UTF8.GetBytes(text), keep, null, "EnvFileWriteFailed", cancellationToken).ConfigureAwait(false);
    }

    private async Task InstallAsync(
        string path,
        byte[] content,
        KeptOriginal? keep,
        Func<CancellationToken, Task>? beforeInstall,
        string failureCode,
        CancellationToken cancellationToken)
    {
        string? keptAt = keep is null ? null : CreateUniqueSibling(path, keep.Prefix);
        FilePermissionSnapshot? permissions = Guard(failureCode, path, () => FilePermissionSnapshot.Capture(path));
        await WriteBesideAsync(path, content, permissions, failureCode, async () =>
        {
            if (keep is not null)
            {
                await WriteBesideAsync(keptAt!, keep.Content, null, keep.FailureCode, async () =>
                {
                    if (ImportPreservationBeforeInstallHook is { } hook)
                        await hook(cancellationToken).ConfigureAwait(false);
                }, cancellationToken).ConfigureAwait(false);
            }

            if (beforeInstall is not null)
                await beforeInstall(cancellationToken).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);
        if (keep?.Reset is { } reset)
            _options.Warning($"{reset} The old file is '{keptAt}'.");
    }

    /// <summary>Writes a complete file beside the target and renames it, so a reader never sees half a file.</summary>
    private static async Task WriteBesideAsync(
        string path,
        byte[] content,
        FilePermissionSnapshot? permissions,
        string failureCode,
        Func<Task> beforeInstall,
        CancellationToken cancellationToken)
    {
        string temporary = Path.Combine(Path.GetDirectoryName(path)!, $".supprocom-{Guid.NewGuid():N}.tmp");
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using (var stream = new FileStream(temporary, options))
            {
                permissions?.Apply(temporary);
                await stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            await beforeInstall().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception exception)
        {
            DeleteTemporaryFile(temporary, exception);
            if (exception is IOException or UnauthorizedAccessException)
            {
                throw new SupprocomSecretsException(
                    failureCode, $"Unable to write '{path}' ({exception.GetType().Name}).", exception);
            }

            throw;
        }
    }

    // The temporary file may hold secrets, so leaving it behind is an error of its own.
    private static void DeleteTemporaryFile(string path, Exception cause)
    {
        try
        {
            File.Delete(path);
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                "TemporaryFileLeftBehind",
                $"Delete '{path}' by hand: it may hold secrets, and it couldn't be removed.",
                new AggregateException(cause, exception));
        }
    }

    private static T Guard<T>(string code, string path, Func<T> action)
    {
        try
        {
            return action();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(code, $"Unable to use '{path}' ({exception.GetType().Name}).", exception);
        }
    }

    private static async Task<byte[]> ReadFileAsync(string path, string failureCode, CancellationToken cancellationToken)
    {
        try
        {
            return await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                failureCode, $"Unable to read '{path}' ({exception.GetType().Name}).", exception);
        }
    }

    private static string DecodeText(byte[] content, string path, string failureCode)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(content);
        }
        catch (DecoderFallbackException exception)
        {
            throw new SupprocomSecretsException(failureCode, $"'{path}' is not valid UTF-8.", exception);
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
            return SecretDocumentParser.Parse(Encoding.UTF8.GetString(content), "").Values.Values;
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

        string text = SecretDocumentEditor.Modernize(DecodeText(content, templatePath, "InvalidTemplate"), templatePath, legacy: false);
        ValidateDocumentSemantics(SecretDocumentParser.Parse(text, templatePath));
        return SecretDocumentParser.Parse(text, path);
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

    private static string NormalizeMutationKey(string key)
    {
        string normalized = SecretDocumentParser.NormalizeConfigurationKey(key.Trim());
        if (normalized.Length == 0)
            throw new SupprocomSecretsException("InvalidMutationKey", "Secret mutation key cannot be empty.");
        return normalized;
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

    /// <summary>The bytes of a file that is about to be replaced and must stay recoverable.</summary>
    /// <param name="Content">Its bytes. Unless they couldn't be read, they are encrypted when the file is protected.</param>
    /// <param name="Prefix">The start of the name the original is kept under.</param>
    /// <param name="FailureCode">The error code when it can't be kept.</param>
    /// <param name="Reset">Why the settings were reset, or <see langword="null"/> when they weren't.</param>
    private sealed record KeptOriginal(byte[] Content, string Prefix, string FailureCode, string? Reset);

    /// <summary>A file's settings in plain text, with what is needed to save them again.</summary>
    private sealed record OpenedFile(ParsedSecretDocument Document, bool Exists, bool NeedsSaving)
    {
        public IReadOnlyDictionary<string, string> SealedValues { get; init; } = new Dictionary<string, string>();

        public string? KeyId { get; init; }

        public KeptOriginal? Keep { get; init; }

        /// <summary>Whether the app may start when saving fails, as on a read-only disk: nothing is less safe than before.</summary>
        public bool CanStayAsItIs { get; init; }

        public static OpenedFile Missing(string path) => new(new ParsedSecretDocument(path, string.Empty), false, false);
    }
}

/// <summary>What the files of one environment folder say.</summary>
/// <param name="Values">The settings.</param>
/// <param name="SourceDirective">The provider address, if a file names one.</param>
/// <param name="AnyFile">Whether any of the files exists.</param>
internal sealed record FileLoadResult(Dictionary<string, string> Values, string? SourceDirective, bool AnyFile);
