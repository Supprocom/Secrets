using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

public sealed class SupprocomSecretFileStore :
    ISecretStore,
    ISecretDocumentStore,
    ISecretDocumentUpdater,
    ISecretFileProtectionManager
{
    private readonly SecretFileRuntime _runtime;
    private readonly SupprocomSecretsOptions _options;

    public SupprocomSecretFileStore(SupprocomSecretsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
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
        _options = root;
        _runtime = new SecretFileRuntime(root);
    }

    /// <summary>What happened to the files so far, such as an import or a reset.</summary>
    public IReadOnlyList<SupprocomSecretsNotice> Notices => _options.Notices;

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
        _keys = new InstallationKeys(_fileOptions, DirectoryPath, options.Notify);
    }

    public string DirectoryPath => Path.GetFullPath(
        _fileOptions.Directory ?? Path.Combine(AppContext.BaseDirectory, "Environment"));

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
            OpenedFile file = await LoadFileAsync(name, template, recover: true, cancellationToken).ConfigureAwait(false);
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
        ValidatePaths();
        OpenedFile file = await LoadFileAsync(_fileOptions.ActiveName, _fileOptions.TemplateName, recover: false, cancellationToken)
            .ConfigureAwait(false);
        return file.Document.RawText;
    }

    public async Task ReplaceDocumentAsync(string document, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        document = SecretDocumentEditor.Modernize(document, ActivePath, legacy: false);
        ValidateDocumentSemantics(SecretDocumentParser.Parse(document, ActivePath));
        CreateDirectory();
        using FileLock held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        byte[] current = [];
        FilePermissionSnapshot? rights = null;
        if (File.Exists(ActivePath))
            (current, rights) = await ReadWithRightsAsync(FollowLink(ActivePath), "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        string? keyId = KeyIdOf(current);
        bool protect = Protects(keyId is not null || SecretFileProtectionCodec.IsEnvelope(current));
        await SaveAsync(ActivePath, document, OpenedFile.Missing(ActivePath, protect) with { KeyId = keyId, Rights = rights }, cancellationToken).ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
    }

    public async Task<SecretFileProtectionState> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePaths();
        using FileLock _ = await EnterAsync(cancellationToken).ConfigureAwait(false);
        return File.Exists(ActivePath)
            ? Classify(await ReadFileAsync(FollowLink(ActivePath), "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false), ActivePath)
            : SecretFileProtectionState.Missing;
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

        using FileLock held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        if (!File.Exists(ActivePath))
        {
            throw new SupprocomSecretsException(
                "ProtectionFileMissing",
                $"Cannot unprotect active file '{ActivePath}' because it does not exist.");
        }

        (byte[] content, FilePermissionSnapshot rights) =
            await ReadWithRightsAsync(FollowLink(ActivePath), "ProtectionFileReadFailed", cancellationToken).ConfigureAwait(false);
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
                rights,
                keep: null,
                UnprotectBeforeInstallHook,
                "ProtectionUnprotectWriteFailed",
                cancellationToken)
            .ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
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
        ValidatePaths();
        CreateDirectory();
        using FileLock held = await EnterAsync(cancellationToken).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(ActivePath, _fileOptions.TemplateName, recover: false, cancellationToken).ConfigureAwait(false);
        string changed = change(file.Document);
        cancellationToken.ThrowIfCancellationRequested();
        await RefuseProviderKeysAsync(file.Document, SecretDocumentParser.Parse(changed, ActivePath), cancellationToken).ConfigureAwait(false);
        await SaveAsync(ActivePath, changed, file, cancellationToken).ConfigureAwait(false);
        WarnIfSavedWithoutLock(held, ActivePath);
    }

    private async Task<OpenedFile> LoadFileAsync(string name, string templateName, bool recover, CancellationToken cancellationToken)
    {
        string path = Path.Combine(DirectoryPath, name);
        using FileLock held = await EnterAsync(cancellationToken, path).ConfigureAwait(false);
        OpenedFile file = await OpenOrTemplateAsync(path, templateName, recover, cancellationToken).ConfigureAwait(false);
        if (file.NeedsSaving || (file.IsProtected && file.Exists && (_keys.MustRetireOldKey || HasPlainKeptCopy())))
        {
            // Asked first, so that a folder that can't be written doesn't get a new key on every start.
            bool canWrite = CanWriteFolder(Disk.FolderOf(FollowLink(path)));
            if (!canWrite && !file.CanStayAsItIs && file.WasPlain)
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
                await SaveOnLoadAsync(path, file, cancellationToken).ConfigureAwait(false);
                WarnIfSavedWithoutLock(held, path);
            }
        }

        if (file.IsProtected && file.Exists)
        {
            _keys.WarnAboutKeyInFolder();
            WarnAboutReadableFiles(file.Document);
        }

        if (file.Exists)
            WarnIfEveryoneCanRead(path, HoldsPlainValue);
        CheckKeptCopies(file.IsProtected);
        return file;
    }

    private void WarnIfSavedWithoutLock(FileLock held, string path)
    {
        if (held.NotLocked is { } reason)
        {
            // On Linux a link is never opened, whatever the rights of what it leads to.
            (string why, string remedy) = OperatingSystem.IsLinux() && new FileInfo(held.LockPath).LinkTarget is not null
                ? ("that is a link, which isn't followed", "Delete the link.")
                : ($"this account can't open it ({reason.GetType().Name})", "Give this account the right to read that file.");
            _options.Notify(new SupprocomSecretsNotice(
                "SavedWithoutLock",
                $"'{path}' was saved without the lock '{held.LockPath}', because {why}. If another process saves at the same time, one of the two changes is lost. {remedy}"));
        }
    }

    private async Task SaveOnLoadAsync(string path, OpenedFile file, CancellationToken cancellationToken)
    {
        try
        {
            await SaveAsync(path, file.Document.RawText, file, cancellationToken).ConfigureAwait(false);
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
    private void WarnAboutReadableFiles(ParsedSecretDocument settings)
    {
        if (!Protects(alreadyEncrypted: false))
            return;

        string[] templates = [_fileOptions.TemplateName, _fileOptions.DevelopmentTemplateName, _fileOptions.DevelopmentReplacementTemplateName];
        // An encrypted value is longer than its plain text, so a copy under any other name isn't larger than the file.
        var active = new FileInfo(FollowLink(ActivePath));
        long largestCopy = active.Exists ? active.Length : 0;
        string[] readable =
        [
            .. Guard("EnvFileReadFailed", DirectoryPath, () => Directory.GetFiles(DirectoryPath))
                .Where(path => Path.GetFileName(path) is { } name && name != _fileOptions.ActiveName && !templates.Contains(name) &&
                    (name.Contains(".env", StringComparison.OrdinalIgnoreCase) || name.Contains(_fileOptions.ActiveName, StringComparison.OrdinalIgnoreCase)
                        ? IsReadable(path)
                        : new FileInfo(path).Length <= largestCopy && HoldsTheSameSettings(path)))
                .Order(StringComparer.Ordinal)
        ];
        if (readable.Length != 0)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "ReadableCopies", $"Delete these files or move them away: {string.Join(", ", readable.Select(path => $"'{path}'"))}. They may hold settings in plain text, and a copy of the folder gives them away."));
        }

        bool HoldsTheSameSettings(string path)
        {
            try
            {
                return SecretDocumentParser.Parse(File.ReadAllText(path), path).Values.Any(item =>
                    item.Value.Length != 0 && !EnvValueCipher.IsEncrypted(item.Value) && settings.Values.ContainsKey(item.Key));
            }
            // UGG override: UGG3106
            // Guard: answers that a file beside the settings doesn't hold them.
            // From: the other files in the folder.
            // Not fixed there: they aren't this package's files and may hold anything.
            // Proof: PromiseTests.AFileThatIsNoEnvFileIsNotNamedBesideTheEncryptedOne
            // Trace: none; such a file is not named in the ReadableCopies notice.
            catch (Exception exception) when (exception is SupprocomSecretsException or IOException or UnauthorizedAccessException)
            {
                return false; // Not a .env file, and nothing in its name says that it is one.
            }
        }

        static bool IsReadable(string path)
        {
            try
            {
                byte[] content = File.ReadAllBytes(path);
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
    /// rights are the owner's choice, so they stay. It never stops a start.
    /// </summary>
    private void WarnIfEveryoneCanRead(string path, Func<string, bool> isPlain)
    {
        if (OperatingSystem.IsWindows())
            return;
        try
        {
            string real = InstallationKeys.RealPath(path);
            if (!File.GetUnixFileMode(real).HasFlag(UnixFileMode.OtherRead))
                return;
            // Others reach the file only when every folder on the way lets them through.
            for (string? folder = Path.GetDirectoryName(real); folder is not null; folder = Path.GetDirectoryName(folder))
            {
                if (!File.GetUnixFileMode(folder).HasFlag(UnixFileMode.OtherExecute))
                    return;
            }

            if (!isPlain(real))
                return;
            string quoted = "'" + path.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
            _options.Notify(new SupprocomSecretsNotice(
                "EnvFileReadableByAll",
                $"Every account on this machine can read '{path}', and it holds settings in plain text. To close it: chmod o-rwx {quoted}"));
        }
        // UGG override: UGG3106
        // Guard: keeps a warning that fails from stopping the start.
        // From: the file system, or the app's notice handler writing to a closed stream.
        // Not fixed there: both are outside this package.
        // Proof: PromiseTests.AWarningThatCannotBeGivenDoesNotStopTheStart
        // Trace: none; the notice is in Notices when only its handler failed.
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ObjectDisposedException or SupprocomSecretsException)
        {
            // A right or a file that can't be read, or a closed standard error, must not stop the start.
        }
    }

    /// <summary>Whether a .env on the disk has a value, active or commented out, that isn't encrypted.</summary>
    private static bool HoldsPlainValue(string path)
    {
        byte[] content = File.ReadAllBytes(path);
        if (SecretFileProtectionCodec.IsEnvelope(content))
            return false;
        ParsedSecretDocument document = SecretDocumentParser.Parse(Encoding.UTF8.GetString(content), path);
        return document.OldBlock is not null || document.Values.Values.Concat(document.Comments.Select(item => item.Value.Text))
            .Any(value => value.Length != 0 && !EnvValueCipher.IsEncrypted(value));
    }

    // A kept copy is plain when it isn't the whole-file format. One that this account can't read can't be told apart.
    private static bool IsPlainCopy(string path)
    {
        try
        {
            byte[] content = File.ReadAllBytes(path);
            return content.Length != 0 && !SecretFileProtectionCodec.IsEnvelope(content);
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }

    // Why a plain kept copy isn't encrypted; null when it can be, or isn't plain.
    private static string? WhyLeftPlain(string path)
    {
        try
        {
            byte[] content = File.ReadAllBytes(path);
            if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content))
                return null;
            if (new FileInfo(path).LinkTarget is not null)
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
    private void CheckKeptCopies(bool encrypting)
    {
        const UnixFileMode groupAndOthers = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                                            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        string[] copies;
        try
        {
            copies = [.. KeptCopies()];
        }
        catch (SupprocomSecretsException exception)
        {
            if (OperatingSystem.IsWindows())
                return;
            _options.Notify(new SupprocomSecretsNotice(
                "KeptCopiesNotChecked",
                $"'{DirectoryPath}' can't be searched for old copies with settings in plain text ({exception.InnerException?.GetType().Name})."));
            return;
        }

        foreach (string path in copies)
        {
            if (encrypting && WhyLeftPlain(path) is { } why)
            {
                _options.Notify(new SupprocomSecretsNotice(
                    "KeptCopyNotEncrypted",
                    $"'{path}' holds settings in plain text and couldn't be encrypted ({why}). Delete it or move it away."));
            }

            if (OperatingSystem.IsWindows())
                continue;
            try
            {
                if (new FileInfo(path).LinkTarget is not null)
                {
                    WarnIfEveryoneCanRead(path, IsPlainCopy);
                    continue;
                }

                UnixFileMode mode = File.GetUnixFileMode(path);
                if ((mode & groupAndOthers) == 0 || !IsPlainCopy(path))
                    continue;
                Disk.BeforeRightsHook?.Invoke(path);
                // The name may be a link by now, so on Linux the change is made on the file that is opened without one.
                if (OperatingSystem.IsLinux())
                {
                    using SafeFileHandle copy = Disk.OpenNotLink(path);
                    File.SetUnixFileMode(copy, mode & ~groupAndOthers);
                }
                else
                {
                    File.SetUnixFileMode(path, mode & ~groupAndOthers);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                WarnIfEveryoneCanRead(path, IsPlainCopy);
            }
        }
    }

    internal static bool CanWriteFolder(string folder)
    {
        string probe = Path.Combine(folder, $".supprocom-{Guid.NewGuid():N}.tmp");
        try
        {
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0, FileOptions.DeleteOnClose))
                return true;
        }
        // UGG override: UGG3106
        // Guard: answers that this account can't write to the folder.
        // From: the rights and the file system of the folder.
        // Not fixed there: they are the choice of whoever installed the app.
        // Proof: PromiseTests.AKeyThatCannotBeMovedIsReportedOnEveryStart
        // Trace: the callers act on the answer and say so, such as with OldKeyNotMoved.
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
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
            (await ProviderRuntime.LoadAsync(source, _options, [], cancellationToken).ConfigureAwait(false)).Values.Keys
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (saved.FirstOrDefault(provided.Contains) is { } key)
        {
            throw new SupprocomSecretsException(
                "KeyComesFromProvider",
                $"'{key}' wasn't saved, because the app reads it from '{ProviderResolver.SafeLabel(source)}'. Change it there.");
        }
    }

    // Other accounts never get to write here, however loose this process's own defaults are.
    private void CreateDirectory() => Guard("EnvDirectoryCreateFailed", DirectoryPath, () => OperatingSystem.IsWindows()
        ? Directory.CreateDirectory(DirectoryPath)
        : Directory.CreateDirectory(DirectoryPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute));

    /// <summary>The file itself when the path is a link, so that the plain text isn't left behind where the link leads.</summary>
    private static string FollowLink(string path) =>
        Guard("EnvFileReadFailed", path, () =>
        {
            RefuseFolder(path);
            if (new FileInfo(path) is not { LinkTarget: not null } link)
                return path;
            return OperatingSystem.IsLinux() ? FollowCheckedLinks(path, RefuseLinkOfAStranger) : link.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? path;
        });

    /// <summary>
    /// Resolves a link step by step and checks each link on the way, links to folders included. What comes out has no
    /// link in it, and it's what gets read and written, so a link can't be exchanged between the check and the use.
    /// </summary>
    internal static string FollowCheckedLinks(string path, Action<string, string> check)
    {
        string folder = InstallationKeys.RealPath(Disk.FolderOf(path));
        var rest = new Stack<string>([Path.GetFileName(path)]);
        for (int links = 0; rest.TryPop(out string? name);)
        {
            if (name == ".")
                continue;
            string next = name == ".." ? Path.GetDirectoryName(folder) ?? folder : Path.Combine(folder, name);
            if (name == ".." || new FileInfo(next).LinkTarget is not { } target)
            {
                folder = next;
                continue;
            }

            // UGG override: UGG7001
            // Why: Linux gives up after 40 links too.
            if (++links > 40)
                throw new IOException("Too many links.");
            check(next, folder);
            if (Path.IsPathRooted(target))
                folder = "/";
            string[] parts = target.Split('/', StringSplitOptions.RemoveEmptyEntries);
            for (int part = parts.Length - 1; part >= 0; part--)
                rest.Push(parts[part]);
        }

        return folder;
    }

    // In a folder that every account can write to, anybody can put a link, so only some owners' links are followed there.
    private static void RefuseLinkOfAStranger(string link, string folder)
    {
        if (InstallationKeys.StrangerIn(folder, () => InstallationKeys.LinkOwnerOf(link)) is { } owner)
        {
            throw new SupprocomSecretsException(
                "LinkOfAnotherAccount",
                $"'{link}' is a link that belongs to account {owner}, which owns neither the app nor the folder '{folder}', so it isn't followed. Make it a link of the folder's owner, or put the file there.");
        }
    }

    private static void RefuseFolder(string path)
    {
        if (Directory.Exists(path))
            throw new SupprocomSecretsException("EnvFileIsFolder", $"'{path}' is a folder, not a file.");
    }

    private Task<FileLock> EnterAsync(CancellationToken cancellationToken, string? path = null)
    {
        string file = FollowLink(path ?? ActivePath);
        return FileLock.EnterAsync(Disk.FolderOf(file), LockMode(file), _fileOptions.LockTimeout, _fileOptions.LockRetryDelay, cancellationToken);
    }

    /// <summary>
    /// The rights of a new lock file. An account that can open it can keep the app waiting, so only those that may write
    /// the settings get it.
    /// </summary>
    private static UnixFileMode LockMode(string file)
    {
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        UnixFileMode mode = Guard("EnvFileReadFailed", file, () =>
            OperatingSystem.IsWindows() || !File.Exists(file) ? owner : File.GetUnixFileMode(file));
        return owner |
            (mode.HasFlag(UnixFileMode.GroupWrite) ? UnixFileMode.GroupRead | UnixFileMode.GroupWrite : 0) |
            (mode.HasFlag(UnixFileMode.OtherWrite) ? UnixFileMode.OtherRead | UnixFileMode.OtherWrite : 0);
    }

    /// <summary>Reads a file, or its template when it's missing or empty. Nothing is written yet.</summary>
    private async Task<OpenedFile> OpenOrTemplateAsync(string path, string templateName, bool recover, CancellationToken cancellationToken)
    {
        string templatePath = Path.Combine(DirectoryPath, templateName);
        var info = new FileInfo(path);
        if (!info.Exists || info.Length == 0)
        {
            RefuseFolder(path);
            // An empty file that is there keeps its rights.
            FilePermissionSnapshot? empty = Guard("EnvFileReadFailed", path, () => FilePermissionSnapshot.Capture(FollowLink(path)));
            return File.Exists(templatePath)
                ? new OpenedFile(await ReadTemplateAsync(templatePath, path, cancellationToken).ConfigureAwait(false), Protects(false), true, NeedsSaving: true) { Rights = empty }
                : OpenedFile.Missing(path, Protects(false)) with { Exists = info.Exists, Rights = empty };
        }

        (byte[] content, FilePermissionSnapshot rights) =
            await ReadWithRightsAsync(FollowLink(path), "EnvFileReadFailed", cancellationToken).ConfigureAwait(false);
        try
        {
            return await OpenAsync(content, path, cancellationToken).ConfigureAwait(false) with { Rights = rights };
        }
        // UGG override: UGG3103
        // Guard: puts the template in the place of a file that can't be read, when the app asked for recovery.
        // From: the .env file on the disk.
        // Not fixed there: the file was damaged or lost its key outside the program.
        // Proof: PromiseTests.NoSavingMethodResetsADamagedFile
        // Trace: the FileReset notice gives the reason and the name under which the old file is kept.
        catch (SupprocomSecretsException exception) when (
            recover && _fileOptions.Recovery == SecretFileRecovery.QuarantineAndRestoreTemplate &&
            exception.Code is not ("InstallationKeyReadFailed" or "InstallationKeyReadDenied" or "KeyLocationUnavailable" or "KeyLocationInAppFolder"))
        {
            // Recovery never writes through a link: what it leads to may be anybody's file.
            if (new FileInfo(path).LinkTarget is not null)
            {
                throw new SupprocomSecretsException(
                    "RecoveryRefusedForLink",
                    $"{exception.Message} '{path}' is a link to '{FollowLink(path)}', so it wasn't replaced by the template. Repair that file, or remove the link.",
                    exception);
            }

            if (!File.Exists(templatePath))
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
            : await ReadCommentKeyAsync(stored, cancellationToken).ConfigureAwait(false);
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
        bool everyValueIsRight = protect ? plainValues == 0 : keyId is null;
        return new OpenedFile(document, protect, true, keep is not null || modern != text || !everyValueIsRight)
        {
            SealedValues = sealedValues,
            KeyId = keyId,
            Keep = keep,
            WasPlain = !encrypted && keep is null && plainValues != 0,
            CanStayAsItIs = legacy || (keep is null && (!protect || everyValueIsRight))
        };
    }

    /// <summary>The key of the switched-off values when no active value names one, if this account has it.</summary>
    private async Task<byte[]?> ReadCommentKeyAsync(ParsedSecretDocument document, CancellationToken cancellationToken)
    {
        foreach ((string name, EnvValue value) in document.Comments.Where(item => EnvValueCipher.IsEncrypted(item.Value.Text)))
        {
            try
            {
                return await _keys.ReadAsync(EnvValueCipher.KeyIdOf(name, value.Text), cancellationToken).ConfigureAwait(false);
            }
            // UGG override: UGG3106
            // Guard: tries the next switched-off value when the key of one isn't available.
            // From: encrypted values in comments, which may come from another account or machine.
            // Not fixed there: their key is not here.
            // Proof: PromiseTests.ASwitchedOffValueOfAnotherAccountStaysAsItIs
            // Trace: none; a comment has no effect, and the line stays in the file as it is.
            catch (SupprocomSecretsException)
            {
                // Another account's value stays as it is.
            }
        }

        return null;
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
        if (previous.IsProtected && (document.Values.Count != 0 || document.Comments.Count != 0 || keep is not null || _keys.MustRetireOldKey || HasPlainKeptCopy()))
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
                bool hasOtherName = previous.WasPlain && InstallationKeys.NameCountOf(FollowLink(path)) > 1;
                await InstallAsync(path, Encoding.UTF8.GetBytes(text), previous.Rights, keep, null, "EnvFileWriteFailed", cancellationToken).ConfigureAwait(false);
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
                await EncryptKeptCopiesAsync(key, cancellationToken).ConfigureAwait(false);
                await _keys.RetireOldKeyAsync(
                    key,
                    (other, content, rights) => InstallAsync(other, content, rights, null, null, "EnvFileWriteFailed", cancellationToken),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        await InstallAsync(path, Encoding.UTF8.GetBytes(text), previous.Rights, keep, null, "EnvFileWriteFailed", cancellationToken).ConfigureAwait(false);
        if (!previous.IsProtected && previous.KeyId is not null)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "FileDecrypted", $"The values in '{path}' are plain text now, because the app sets {InstallationKeys.PlainFileLine}"));
        }
    }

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
    private async Task EncryptKeptCopiesAsync(byte[] key, CancellationToken cancellationToken)
    {
        foreach (string path in KeptCopies())
        {
            if (new FileInfo(path).LinkTarget is not null)
                continue;
            (byte[] content, FilePermissionSnapshot rights) =
                await ReadWithRightsAsync(path, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
            if (content.Length == 0 || SecretFileProtectionCodec.IsEnvelope(content) || !Utf8.IsValid(content))
                continue;
            rights.CloseToOthers();
            await InstallAsync(path, SecretFileProtectionCodec.Encrypt(content, key), rights, null, null, "EnvFileWriteFailed", cancellationToken, replaceLink: true)
                .ConfigureAwait(false);
            _options.Notify(new SupprocomSecretsNotice(
                "KeptCopyEncrypted", $"'{path}' held settings in plain text and is encrypted now. ReadKeptCopyAsync reads it."));
        }
    }

    // Only the copies that can be encrypted count, so that the others don't get the file saved on every start.
    private bool HasPlainKeptCopy() => KeptCopies().Any(path =>
    {
        if (new FileInfo(path).LinkTarget is not null)
            return false;
        using FileStream file = Guard("KeptCopyReadFailed", path, () => File.OpenRead(path));
        return file.ReadByte() is not (-1 or SecretFileProtectionCodec.Version) && Utf8.IsValid(Guard("KeptCopyReadFailed", path, () => File.ReadAllBytes(path)));
    });

    private IEnumerable<string> KeptCopies() => Directory.Exists(DirectoryPath)
        ? Guard("KeptCopyReadFailed", DirectoryPath, () => Directory.GetFiles(DirectoryPath, ".*"))
            .Where(path => Path.GetFileName(path) is { } name &&
                (name.StartsWith(".pre-supprocom-", StringComparison.Ordinal) || name.StartsWith(".unreadable-", StringComparison.Ordinal)))
        : [];

    public async Task<string> ReadKeptCopyAsync(string fileName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ValidateFileName(fileName, nameof(fileName));
        string path = Path.Combine(DirectoryPath, fileName);
        if (!File.Exists(path))
            throw new SupprocomSecretsException("KeptCopyMissing", $"There is no '{path}'.");
        byte[] content = await ReadFileAsync(path, "KeptCopyReadFailed", cancellationToken).ConfigureAwait(false);
        return SecretFileProtectionCodec.IsEnvelope(content)
            ? await _keys.OpenOldFileAsync(content, path, cancellationToken).ConfigureAwait(false)
            : DecodeText(content, path, "InvalidDocumentEncoding");
    }

    // The rights are those of the file that was read; null for a new file, which is the owner's alone.
    private async Task InstallAsync(
        string path,
        byte[] content,
        FilePermissionSnapshot? permissions,
        KeptOriginal? keep,
        Func<CancellationToken, Task>? beforeInstall,
        string failureCode,
        CancellationToken cancellationToken,
        bool replaceLink = false)
    {
        (KeptOriginal Original, string At)? kept = keep is null ? null : (keep, CreateUniqueSibling(path, keep.Prefix));
        if (!replaceLink) // A kept copy that has just become a link is replaced, not followed.
            path = FollowLink(path);
        SupprocomSecretsException? unflushed = await WriteBesideAsync(path, content, permissions, failureCode, async () =>
        {
            if (kept is (var original, var at))
            {
                // Windows would give the copy the folder's rules, so it gets the file's. Elsewhere a new file is the owner's alone.
                FilePermissionSnapshot? keptRights = OperatingSystem.IsWindows() ? permissions : null;
                SupprocomSecretsException? unkept = await WriteBesideAsync(at, original.Content, keptRights, original.FailureCode, async () =>
                {
                    if (ImportPreservationBeforeInstallHook is { } hook)
                        await hook(cancellationToken).ConfigureAwait(false);
                }, cancellationToken).ConfigureAwait(false);
                if (unkept is not null)
                    throw unkept; // The original stays where it is.
            }

            if (beforeInstall is not null)
                await beforeInstall(cancellationToken).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);
        if (permissions?.LostGroup == true)
        {
            _options.Notify(new SupprocomSecretsNotice(
                "GroupNotKept", $"'{path}' belonged to a group that this account isn't in, so that group can't use the file any more. Give it back with chgrp and chmod, or add this account to the group."));
        }

        if (kept is (var old, var name))
            _options.Notify(old.Notice with { Message = $"{old.Notice.Message} The old file is '{name}'." });
        if (unflushed is not null)
            throw unflushed; // Only now, so that what happened to the file is told.
    }

    /// <summary>
    /// Writes a complete file beside the target and renames it, so a reader never sees half a file. When the file is in
    /// place but the disk reported an error, that error is returned, not thrown; <see langword="null"/> means all is well.
    /// </summary>
    private static async Task<SupprocomSecretsException?> WriteBesideAsync(
        string path,
        byte[] content,
        FilePermissionSnapshot? permissions,
        string failureCode,
        Func<Task> beforeInstall,
        CancellationToken cancellationToken)
    {
        string temporary = Path.Combine(Disk.FolderOf(path), $".supprocom-{Guid.NewGuid():N}.tmp");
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
                Disk.CreatedHook?.Invoke(temporary);
                permissions?.Apply(stream);
                await stream.WriteAsync(content, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            await beforeInstall().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            string done = File.Exists(path) ? "replaced" : "written";
            Disk.Move(temporary, path, overwrite: true);
            try
            {
                Disk.FlushExisting(Disk.FolderOf(path));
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
            DeleteTemporaryFile(temporary, exception);
            if (exception is IOException or UnauthorizedAccessException)
            {
                throw new SupprocomSecretsException(
                    CodeOf(failureCode, exception), $"Unable to write '{path}' ({exception.GetType().Name}).", exception);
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
        // UGG override: UGG3106
        // Guard: takes a missing folder to mean that there's no temporary file.
        // From: a folder that was removed while the file was written.
        // Not fixed there: another program removed it.
        // Proof: PromiseTests.AFolderRemovedDuringAWriteIsReportedAsAFailedWrite
        // Trace: none; the write itself fails with its own error.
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

    private static async Task<byte[]> ReadFileAsync(string path, string failureCode, CancellationToken cancellationToken)
    {
        try
        {
            return await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                CodeOf(failureCode, exception), $"Unable to read '{path}' ({exception.GetType().Name}).", exception);
        }
    }

    private static async Task<(byte[] Content, FilePermissionSnapshot Rights)> ReadWithRightsAsync(
        string path, string failureCode, CancellationToken cancellationToken)
    {
        try
        {
            return await FilePermissionSnapshot.ReadAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                CodeOf(failureCode, exception), $"Unable to read '{path}' ({exception.GetType().Name}).", exception);
        }
    }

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

    private void ValidatePaths()
    {
        ValidateFileName(_fileOptions.ActiveName, nameof(_fileOptions.ActiveName));
        ValidateFileName(_fileOptions.TemplateName, nameof(_fileOptions.TemplateName));
        ValidateFileName(_fileOptions.DevelopmentTemplateName, nameof(_fileOptions.DevelopmentTemplateName));
        ValidateFileName(
            _fileOptions.DevelopmentReplacementTemplateName,
            nameof(_fileOptions.DevelopmentReplacementTemplateName));
        if (_fileOptions.DevelopmentName is not null)
            ValidateFileName(_fileOptions.DevelopmentName, nameof(_fileOptions.DevelopmentName));
        if (File.Exists(DirectoryPath))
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

        /// <summary>Whether the file existed with settings, all of them in plain text.</summary>
        public bool WasPlain { get; init; }

        /// <summary>Whether the app may start when saving fails, as on a read-only disk: nothing is less safe than before.</summary>
        public bool CanStayAsItIs { get; init; }

        public static OpenedFile Missing(string path, bool isProtected) =>
            new(new ParsedSecretDocument(path, string.Empty), isProtected, false, false);
    }
}

/// <summary>What the files of one environment folder say.</summary>
/// <param name="Values">The settings.</param>
/// <param name="SourceDirective">The provider address, if a file names one.</param>
/// <param name="AnyFile">Whether any of the files exists.</param>
internal sealed record FileLoadResult(Dictionary<string, string> Values, string? SourceDirective, bool AnyFile);
