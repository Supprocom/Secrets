using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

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
            if (!File.Exists(_path))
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
        if (!File.Exists(_path))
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
        Disk.FlushExisting(directory);
        Disk.FlushAbove(directory);
        FlushedKeys.TryAdd(path, true);
    }

    /// <summary>
    /// Writes a complete key file and puts it in place; false when another process was first, and then its key stays. It
    /// returns when the disk has the key under its name, so no value is ever encrypted with a key that a power failure
    /// could take away. Without hard links, two processes can still both be first: see <see cref="Disk.MoveIfFree"/>.
    /// </summary>
    private static async Task<bool> InstallAsync(string path, byte[] key, CancellationToken cancellationToken)
    {
        // Only a root folder has no folder of its own.
        string directory = Path.GetDirectoryName(path)
            ?? throw new SupprocomSecretsException("InstallationKeyUnavailable", $"'{path}' is a folder, not a key file.");
        string temporary = Path.Combine(directory, $".supprocom-key-{Guid.NewGuid():N}.tmp");
        try
        {
            string highest = CreatePrivateDirectory(directory);
            await WriteKeyAsync(temporary, key, cancellationToken).ConfigureAwait(false);
            bool first = Disk.MoveIfFree(temporary, path);

            if (first)
            {
                Disk.FlushNew(directory);
                Disk.FlushAbove(highest);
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
        finally
        {
            DeleteTemporary(temporary);
        }
    }

    // Whoever can write to the folder of a key can put another key in its place.
    // Returns the highest folder that got a new name, or the folder itself when all of them were there.
    private static string CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
            return path;
        }

        if (Directory.Exists(path))
            return path;
        string? parent = Path.GetDirectoryName(path);
        string highest = parent is null ? path : CreatePrivateDirectory(parent);
        Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if (parent is not null)
            Disk.FlushNew(parent);
        return highest;
    }

    private static async Task WriteKeyAsync(string path, byte[] key, CancellationToken cancellationToken)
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
        await using var stream = new FileStream(path, options);
        Disk.CreatedHook?.Invoke(path);
        RestrictKeyPermissions(path, stream.SafeFileHandle);
        await stream.WriteAsync(key, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<byte[]> ReadKeyAsync(bool toWriteWith, CancellationToken cancellationToken)
    {
        RestrictExistingKey();

        byte[] content;
        SupprocomSecretsException? stranger = null;
        try
        {
            // A link's owner is looked at by its name, the file's on the open file that is read.
            string file = _path;
            if (OperatingSystem.IsLinux())
            {
                try
                {
                    file = SecretFileRuntime.FollowCheckedLinks(_path, (link, folder) =>
                    {
                        if (InstallationKeys.StrangerIn(folder, () => InstallationKeys.LinkOwnerOf(link)) is { } owner)
                            throw KeyOfAStranger(link, owner, folder);
                    });
                }
                catch (SupprocomSecretsException exception)
                {
                    stranger = exception;
                }
            }

            var reading = new FileStreamOptions { Mode = FileMode.Open, Access = FileAccess.Read, Share = FileShare.Read, Options = FileOptions.Asynchronous };
            await using var stream = new FileStream(file, reading);
            string holding = Disk.FolderOf(Path.GetFullPath(file));
            if (InstallationKeys.StrangerIn(holding, () => InstallationKeys.KeyOwnerOf(stream.SafeFileHandle)) is { } other)
                stranger ??= KeyOfAStranger(file, other, holding);
            if (toWriteWith && stranger is not null)
                throw stranger;

            using var buffer = new MemoryStream();
            await stream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
            content = buffer.ToArray();
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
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
            if (stranger is null)
                await MigrateLegacyKeyAsync(key, cancellationToken).ConfigureAwait(false);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static SupprocomSecretsException KeyOfAStranger(string path, uint owner, string folder) => new(
        "KeyOfAnotherAccount",
        $"'{path}' belongs to account {owner}, which owns neither the app nor the folder '{folder}', where every account can write, " +
        "so nothing was written with this key. Put a key of the app's account there, or keep the key in a folder that only the app can write to.");

    // A key on a read-only mount works as it is. Its owner is told when other accounts can read it.
    private void RestrictExistingKey()
    {
        const UnixFileMode others = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                                    UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        try
        {
            if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(_path) & others) == 0)
                return;
            // What a link leads to is never changed: whoever can write to the folder could link any file there.
            if (new FileInfo(_path).LinkTarget is null)
            {
                Disk.BeforeRightsHook?.Invoke(_path);
                using SafeFileHandle? key = OperatingSystem.IsLinux() ? Disk.OpenNotLink(_path) : null;
                RestrictKeyPermissions(_path, key);
                return;
            }
        }
        catch (Exception exception) when (exception is SupprocomSecretsException or IOException or UnauthorizedAccessException)
        {
        }

        _warn(new SupprocomSecretsNotice(
            "KeyPermissionsNotRestricted",
            $"Other accounts may be able to read the key '{_path}', and its permissions can't be changed."));
    }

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

    private async Task MigrateLegacyKeyAsync(byte[] key, CancellationToken cancellationToken)
    {
        string temporary = Path.Combine(Disk.FolderOf(_path), $".supprocom-key-{Guid.NewGuid():N}.tmp");
        try
        {
            try
            {
                await WriteKeyAsync(temporary, key, cancellationToken).ConfigureAwait(false);
            }
            // UGG override: UGG3106
            // Guard: leaves a key of the old form as it is when its folder can't be written.
            // From: a key on a read-only folder or mount.
            // Not fixed there: mounting it read-only is a valid choice.
            // Proof: PromiseTests.AnOldFormOfKeyInAReadOnlyFolderStaysAsItIs
            // Trace: none; both forms read as the same key.
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return; // A read-only folder keeps the Base64 form, which reads the same.
            }

            if (LegacyKeyMigrationBeforeInstallHook is { } hook)
                await hook(cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            Disk.Move(temporary, _path, overwrite: true);
            Disk.FlushAbove(_path); // Both forms of the key read the same, so no error here matters.
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("InstallationKeyMigrationFailed", exception),
                $"Unable to replace the legacy installation key file '{_path}' with its canonical raw form.",
                exception);
        }
        finally
        {
            DeleteTemporary(temporary);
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

    private static void DeleteTemporary(string path)
    {
        try
        {
            File.Delete(path);
        }
        // UGG override: UGG3106
        // Guard: takes a missing folder to mean that there's no temporary file.
        // From: a key's folder that was removed while the key was written.
        // Not fixed there: another program removed it.
        // Proof: PromiseTests.AKeyFolderRemovedDuringAWriteIsReportedAsAFailedWrite
        // Trace: none; the write itself fails with its own error.
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                "TemporaryFileLeftBehind",
                $"Delete '{path}' by hand: it holds a key, and it couldn't be removed.",
                exception);
        }
    }

    // With an open file, Linux changes that file, whatever has its name by now.
    private static void RestrictKeyPermissions(string path, SafeFileHandle? file = null)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                SecurityIdentifier? user = identity.User;
                if (user is null)
                    throw new InvalidOperationException("The current Windows identity has no security identifier.");

                var file = new FileInfo(path);
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.SetAccessRule(new FileSystemAccessRule(
                    user,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));
                file.SetAccessControl(security);
                return;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyPermissions",
                    $"Unable to restrict installation key permissions for '{path}'.",
                    exception);
            }
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                if (file is null)
                    File.SetUnixFileMode(path, owner);
                else
                    File.SetUnixFileMode(file, owner);
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidOperationException or
                PlatformNotSupportedException)
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyPermissions",
                    $"Unable to restrict installation key permissions for '{path}'.",
                    exception);
            }
        }
    }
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
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    private const int MinimumEnvelopeSize = 1 + NonceSize + TagSize;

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
