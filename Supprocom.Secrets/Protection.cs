using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Supprocom.Secrets;

public sealed class FileInstallationKeyStore : IInstallationKeyStore
{
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    internal const int KeySize = 32;
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> KeyLocks =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    // Keys whose folders this process has flushed.
    private static readonly ConcurrentDictionary<string, bool> FlushedKeys = new(KeyLocks.Comparer);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly string _path;
    private readonly Action<SupprocomSecretsNotice> _warn;

    internal static Func<CancellationToken, Task>? LegacyKeyMigrationBeforeInstallHook { get; set; }

    /// <summary>The key's file, so that it isn't taken for the one that 0.1.x kept beside the .env.</summary>
    internal string KeyPath => _path;

    public FileInstallationKeyStore(string path)
        : this(path, SupprocomSecretsNotice.Write)
    {
    }

    internal FileInstallationKeyStore(string path, Action<SupprocomSecretsNotice> warn)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("A key path is required.", nameof(path));

        _path = Path.GetFullPath(path);
        _warn = warn;
    }

    public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) =>
        GetOrCreateAsync(toWriteWith: false, cancellationToken);

    public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
        ReadExistingAsync(toWriteWith: false, cancellationToken);

    // New values are never written with a key that a stranger put there.
    internal Task<byte[]> GetOrCreateKeyToWriteWithAsync(CancellationToken cancellationToken) =>
        GetOrCreateAsync(toWriteWith: true, cancellationToken);

    internal Task<byte[]> ReadExistingKeyToWriteWithAsync(CancellationToken cancellationToken) =>
        ReadExistingAsync(toWriteWith: true, cancellationToken);

    private async Task<byte[]> GetOrCreateAsync(bool toWriteWith, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SemaphoreSlim keyLock = KeyLocks.GetOrAdd(_path, _ => new SemaphoreSlim(1, 1));
        await keyLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await GetOrCreateKeyCoreAsync(toWriteWith, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            keyLock.Release();
        }
    }

    private async Task<byte[]> ReadExistingAsync(bool toWriteWith, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SemaphoreSlim keyLock = KeyLocks.GetOrAdd(_path, _ => new SemaphoreSlim(1, 1));
        await keyLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!SecretFolder.HasFile(_path))
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyUnavailable",
                    $"The existing installation key '{_path}' is unavailable.");
            }

            return await ReadKeyAsync(toWriteWith, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            keyLock.Release();
        }
    }

    /// <summary>Creates a new key in a folder, in a file named after the key's own ID.</summary>
    internal static async Task<byte[]> CreateInDirectoryAsync(string directory, CancellationToken cancellationToken)
    {
        byte[] key = RandomNumberGenerator.GetBytes(KeySize);
        await KeepInDirectoryAsync(directory, key, cancellationToken).ConfigureAwait(false);
        return key;
    }

    /// <summary>Puts a key in a folder, in a file named after the key's own ID.</summary>
    internal static Task<bool> KeepInDirectoryAsync(string directory, byte[] key, CancellationToken cancellationToken) =>
        InstallAsync(Path.Combine(directory, $"{EnvValueCipher.KeyId(key)}.key"), key, cancellationToken);

    private async Task<byte[]> GetOrCreateKeyCoreAsync(bool toWriteWith, CancellationToken cancellationToken)
    {
        if (!SecretFolder.HasFile(_path))
        {
            byte[] key = RandomNumberGenerator.GetBytes(KeySize);
            if (await InstallAsync(_path, key, cancellationToken).ConfigureAwait(false))
                return key;
            CryptographicOperations.ZeroMemory(key);
        }

        byte[] existing = await ReadKeyAsync(toWriteWith, cancellationToken).ConfigureAwait(false);
        try
        {
            // The process that created it may have stopped before the disk had its name.
            FlushExistingKey(_path);
            return existing;
        }
        catch (IOException exception)
        {
            CryptographicOperations.ZeroMemory(existing);
            throw new SupprocomSecretsException(
                "InstallationKeyCreationFailed", $"The disk didn't confirm that it has the installation key '{_path}'.", exception);
        }
    }

    private static void FlushExistingKey(string path)
    {
        if (FlushedKeys.ContainsKey(path))
            return;
        string directory = Disk.FolderOf(path);
        using (SecretFolder folder = SecretFolder.Open(directory))
            folder.FlushExisting();
        SecretFolder.FlushAbove(directory);
        FlushedKeys.TryAdd(path, true);
    }

    /// <summary>
    /// Writes a complete key file and puts it in place; false when another process was first, and then its key stays. It
    /// returns when the disk has the key under its name, so no value is ever encrypted with a key that a power failure
    /// could take away. Only a file system that can neither link nor rename without replacing lets two processes both be
    /// first: see <see cref="SecretFolder.AddIfFree"/>.
    /// </summary>
    internal static async Task<bool> InstallAsync(string path, byte[] key, CancellationToken cancellationToken)
    {
        // Only a root folder has no folder of its own.
        string directory = Path.GetDirectoryName(path)
            ?? throw new SupprocomSecretsException("InstallationKeyUnavailable", $"'{path}' is a folder, not a key file.");
        try
        {
            string highest = CreatePrivateDirectory(directory);
            using SecretFolder folder = SecretFolder.Open(directory);
            using SecretFile temporary = await WriteKeyAsync(folder, key, cancellationToken).ConfigureAwait(false);
            bool first = folder.AddIfFree(temporary, Path.GetFileName(path));

            if (first)
            {
                folder.FlushNew();
                SecretFolder.FlushAbove(highest);
                FlushedKeys.TryAdd(path, true);
            }
            else
            {
                FlushExistingKey(path);
            }

            return first;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyCreationFailed", exception),
                $"Unable to create installation key '{path}' ({exception.GetType().Name}).",
                exception);
        }
    }

    /// <summary>
    /// Writes a complete key file and atomically replaces the key at <paramref name="path"/>, flushing the folder so
    /// the disk has the new key before callers encrypt any value with it.
    /// </summary>
    internal static async Task ReplaceKeyAsync(string path, byte[] key, CancellationToken cancellationToken)
    {
        string directory = Path.GetDirectoryName(path)
            ?? throw new SupprocomSecretsException("InstallationKeyUnavailable", $"'{path}' is a folder, not a key file.");
        try
        {
            string highest = CreatePrivateDirectory(directory);
            using SecretFolder folder = SecretFolder.Open(directory);
            using SecretFile temporary = await WriteKeyAsync(folder, key, cancellationToken).ConfigureAwait(false);
            folder.Replace(temporary, Path.GetFileName(path));
            folder.FlushExisting();
            SecretFolder.FlushAbove(highest);
            FlushedKeys.TryAdd(path, true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyCreationFailed", exception),
                $"Unable to replace installation key '{path}' ({exception.GetType().Name}).",
                exception);
        }
    }

    // Whoever can write to the folder of a key can put another key in its place.
    // Returns the highest folder that got a new name, or the folder itself when all of them were there.
    private static string CreatePrivateDirectory(string path)
    {
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        if (OperatingSystem.IsWindows())
        {
            SecretFolder.CreateDirectory(path, ownerOnly);
            return path;
        }

        using (SecretFolder there = SecretFolder.Open(path))
        {
            if (there.Exists)
                return path;
        }

        string? parent = Path.GetDirectoryName(path);
        string highest = parent is null ? path : CreatePrivateDirectory(parent);
        SecretFolder.CreateDirectory(path, ownerOnly);
        if (parent is not null)
        {
            using SecretFolder above = SecretFolder.Open(parent);
            above.FlushNew();
        }

        return highest;
    }

    /// <summary>A new file with the key, only for its owner, that still has to be put in place.</summary>
    private static async Task<SecretFile> WriteKeyAsync(SecretFolder folder, byte[] key, CancellationToken cancellationToken)
    {
        SecretFile temporary = folder.CreateTemporary(".supprocom-key-");
        try
        {
            temporary.CloseToOthers();
            await temporary.WriteAllAsync(key, cancellationToken).ConfigureAwait(false);
            return temporary;
        }
        catch
        {
            temporary.Dispose();
            throw;
        }
    }

    // The key is opened once: its owner, its folder and its rights are looked at on what is read.
    private async Task<byte[]> ReadKeyAsync(bool toWriteWith, CancellationToken cancellationToken)
    {
        byte[] content;
        SupprocomSecretsException? stranger = null;
        SecretFolder? folder = null;
        try
        {
            bool linked = false;
            try
            {
                (folder, string name) = SecretFolder.Locate(_path, (link, owner, holding) =>
                {
                    linked = true;
                    if (holding.Stranger(owner) is { } id)
                        stranger ??= KeyOfAStranger(link, id, holding.Path);
                });
                using SecretFile file = OpenKey(folder, name);
                CloseKeyToOthers(file, linked);
                if (folder.Stranger(InstallationKeys.KeyOwnerOf(file)) is { } other)
                    stranger ??= KeyOfAStranger(file.Path, other, folder.Path);
                if (toWriteWith && stranger is not null)
                    throw stranger;
                content = await file.ReadAllAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                throw new SupprocomSecretsException(
                    SecretFileRuntime.CodeOf("InstallationKeyReadFailed", exception),
                    $"Unable to read installation key '{_path}' ({exception.GetType().Name}).",
                    exception);
            }

            if (content.Length == KeySize)
                return content;

            byte[] key;
            try
            {
                key = DecodeLegacyKey(content);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(content);
            }

            try
            {
                // A rewritten file would be the app's own, and a stranger's key in it would pass for one.
                // Where the path is a link, the new file takes the link's place.
                if (stranger is null)
                {
                    using SecretFolder? own = linked ? SecretFolder.Open(Disk.FolderOf(_path)) : null;
                    await MigrateLegacyKeyAsync(own ?? folder, key, cancellationToken).ConfigureAwait(false);
                }
                return key;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(key);
                throw;
            }
        }
        finally
        {
            folder?.Dispose();
        }
    }

    private SecretFile OpenKey(SecretFolder folder, string name)
    {
        try
        {
            return folder.OpenFile(name) ?? throw new FileNotFoundException($"There is no '{_path}'.", _path);
        }
        catch (UnauthorizedAccessException) when (folder.ModeOf(name) is { } mode && (mode & Others) != 0)
        {
            WarnKeyNotRestricted();
            throw;
        }
    }

    private static SupprocomSecretsException KeyOfAStranger(string path, uint owner, string folder) => new(
        "KeyOfAnotherAccount",
        $"'{path}' belongs to account {owner}, which owns neither the app nor the folder '{folder}', where every account can write, " +
        "so nothing was written with this key. Put a key of the app's account there, or keep the key in a folder that only the app can write to.");

    private const UnixFileMode Others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                                        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    // A key on a read-only mount works as it is. Its owner is told when other accounts can read it.
    private void CloseKeyToOthers(SecretFile file, bool linked)
    {
        if (!OperatingSystem.IsWindows() && (file.Mode & Others) == 0)
            return;
        // What a link leads to is never changed: whoever can write to the folder could link any file there.
        if (!linked)
        {
            Disk.BeforeRightsHook?.Invoke(_path);
            try
            {
                file.CloseToOthers();
                return;
            }
            catch (SupprocomSecretsException)
            {
                WarnKeyNotRestricted();
                return;
            }
        }

        WarnKeyNotRestricted();
    }

    private void WarnKeyNotRestricted() => _warn(new SupprocomSecretsNotice(
        "KeyPermissionsNotRestricted",
        $"Other accounts may be able to read the key '{_path}', and its permissions can't be changed."));

    private byte[] DecodeLegacyKey(byte[] content)
    {
        string text;
        try
        {
            text = StrictUtf8.GetString(content);
        }
        catch (DecoderFallbackException)
        {
            throw InvalidLegacyKey("The installation key file is not valid UTF-8 Base64 text."); // The cause quotes a byte of it.
        }

        string trimmed = text.Trim();
        if (trimmed.Length == 0 || trimmed.Any(char.IsWhiteSpace) || trimmed.Any(character => character > 0x7F))
        {
            throw InvalidLegacyKey(
                "The installation key file must contain only one ASCII Base64 value with optional surrounding whitespace.");
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(trimmed);
        }
        catch (FormatException exception)
        {
            throw InvalidLegacyKey("The installation key file contains malformed Base64 text.", exception);
        }

        if (decoded.Length != KeySize ||
            !string.Equals(Convert.ToBase64String(decoded), trimmed, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(decoded);
            throw InvalidLegacyKey($"The installation key Base64 value must decode to exactly {KeySize} bytes.");
        }

        return decoded;
    }

    private async Task MigrateLegacyKeyAsync(SecretFolder folder, byte[] key, CancellationToken cancellationToken)
    {
        try
        {
            SecretFile written;
            // UGG override: UGG3106
            // Why: a key of the old form in a folder that cannot be written reads the same as it is.
            try
            {
                written = await WriteKeyAsync(folder, key, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return; // A read-only folder keeps the Base64 form, which reads the same.
            }

            using (written)
            {
                if (LegacyKeyMigrationBeforeInstallHook is { } hook)
                    await hook(cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                folder.Replace(written, Path.GetFileName(_path));
                SecretFolder.FlushAbove(_path); // Both forms of the key read the same, so no error here matters.
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyMigrationFailed", exception),
                $"Unable to replace the legacy installation key file '{_path}' with its canonical raw form.",
                exception);
        }
    }

    private SupprocomSecretsException InvalidLegacyKey(string reason, Exception? inner = null) =>
        inner is null
            ? new SupprocomSecretsException(
                "InvalidInstallationKey",
                $"Installation key file '{_path}' is invalid. {reason}")
            : new SupprocomSecretsException(
                "InvalidInstallationKey",
                $"Installation key file '{_path}' is invalid. {reason}",
                inner);
}

internal static class SecretFileProtectionCodec
{
    internal const byte Version = 1;
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    private const int NonceSize = 12;
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    private const int TagSize = 16;
    private const int MinimumEnvelopeSize = sizeof(byte) + NonceSize + TagSize; // The version byte comes first.

    public static bool IsEnvelope(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= MinimumEnvelopeSize && bytes[0] == Version;

    public static bool HasEnvelopeMarker(ReadOnlySpan<byte> bytes) =>
        bytes.Length != 0 && bytes[0] == Version;

    public static byte[] Encrypt(string plaintext, ReadOnlySpan<byte> key) =>
        Encrypt(Encoding.UTF8.GetBytes(plaintext), key);

    /// <summary>Encrypts the bytes and clears them.</summary>
    public static byte[] Encrypt(byte[] plainBytes, ReadOnlySpan<byte> key)
    {
        ValidateKey(key);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] cipher = new byte[plainBytes.Length];
        byte[] tag = new byte[TagSize];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plainBytes, cipher, tag);

            byte[] envelope = new byte[1 + nonce.Length + cipher.Length + tag.Length];
            envelope[0] = Version;
            nonce.CopyTo(envelope, 1);
            cipher.CopyTo(envelope, 1 + nonce.Length);
            tag.CopyTo(envelope, 1 + nonce.Length + cipher.Length);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public static string Decrypt(ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> key, string path)
    {
        ValidateKey(key);
        if (!IsEnvelope(envelope))
        {
            throw new SupprocomSecretsException(
                "InvalidProtectedDocument",
                $"Protected document '{path}' has an unsupported envelope.");
        }

        ReadOnlySpan<byte> nonce = envelope.Slice(1, NonceSize);
        ReadOnlySpan<byte> cipher = envelope.Slice(1 + NonceSize, envelope.Length - MinimumEnvelopeSize);
        ReadOnlySpan<byte> tag = envelope.Slice(envelope.Length - TagSize, TagSize);
        byte[] plaintext = new byte[cipher.Length];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, cipher, tag, plaintext);
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(plaintext);
        }
        catch (CryptographicException exception)
        {
            throw new SupprocomSecretsException(
                "ProtectedDocumentAuthentication",
                $"Unable to authenticate protected document '{path}'.",
                exception);
        }
        catch (DecoderFallbackException)
        {
            throw new SupprocomSecretsException(
                "ProtectedDocumentEncoding",
                $"Protected document '{path}' is not valid UTF-8."); // The cause quotes a byte of it.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>The text of a file that was encrypted with a cleared key, 32 zero bytes; <see langword="null"/> for any other.</summary>
    public static string? DecryptWithClearedKey(ReadOnlySpan<byte> content, string path)
    {
        if (!IsEnvelope(content))
            return null;
        try
        {
            return Decrypt(content, new byte[FileInstallationKeyStore.KeySize], path);
        }
        catch (SupprocomSecretsException)
        {
            return null;
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != FileInstallationKeyStore.KeySize)
        {
            throw new SupprocomSecretsException(
                "InvalidInstallationKey",
                $"Installation key must contain {FileInstallationKeyStore.KeySize} bytes.");
        }
    }
}
