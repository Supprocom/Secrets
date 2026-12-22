using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Supprocom.Secrets;

public sealed class FileInstallationKeyStore : IInstallationKeyStore
{
    private const int KeySize = 32;
    private const int MaxConcurrentAttempts = 6;
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> KeyLocks =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, bool> FlushedNames = new(StringComparer.Ordinal);
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private readonly string _path;

    internal static Func<CancellationToken, Task>? LegacyKeyMigrationBeforeInstallHook { get; set; }

    /// <summary>Called with the key's path before a new key is put there. For tests.</summary>
    internal static Action<string>? NewKeyBeforeInstallHook { get; set; }

    /// <summary>Called with a folder and the error of its flush, zero for none; returns the error to act on. For tests.</summary>
    internal static Func<string, int, int>? FlushHook { get; set; }

    /// <summary>The user ID that owns a link itself, not what it leads to. For tests.</summary>
    internal static Func<string, uint?> LinkOwnerOf { get; set; } = path => OwnerOf(path, 0x100);

    /// <summary>The user ID that owns an open key file. For tests.</summary>
    internal static Func<SafeFileHandle, uint?> KeyOwnerOf { get; set; } =
        file => Owner(result => StatxOpen(file, "", 0x1000, 0x8, result));

    public FileInstallationKeyStore(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("A key path is required.", nameof(path));

        _path = Path.GetFullPath(path);
    }

    public async Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        SemaphoreSlim keyLock = KeyLocks.GetOrAdd(_path, _ => new SemaphoreSlim(1, 1));
        await keyLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            bool existed = File.Exists(_path);
            byte[] key = await GetOrCreateKeyCoreAsync(cancellationToken).ConfigureAwait(false);
            // Also for a key that was found: another process may have created it a moment ago.
            FlushNames(created: !existed);
            return key;
        }
        finally
        {
            keyLock.Release();
        }
    }

    public async Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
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

            return await ReadKeyAsync(toEncryptWith: false, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            keyLock.Release();
        }
    }

    private async Task<byte[]> GetOrCreateKeyCoreAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string? directory = Path.GetDirectoryName(_path);
        try
        {
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                "InstallationKeyCreationFailed",
                $"Unable to create the installation key directory for '{_path}'.",
                exception);
        }

        for (int attempt = 0; attempt < MaxConcurrentAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (File.Exists(_path))
                return await ReadKeyAsync(toEncryptWith: true, cancellationToken).ConfigureAwait(false);

            byte[] key = RandomNumberGenerator.GetBytes(KeySize);
            string temporary = Path.Combine(
                directory ?? Path.GetTempPath(),
                $".supprocom-key-{Guid.NewGuid():N}.tmp");
            bool installed = false;
            try
            {
                await using (FileStream stream = SecretFile.Create(temporary, bufferSize: 4096))
                {
                    RestrictKeyPermissions(temporary, stream.SafeFileHandle);
                    await stream.WriteAsync(key, cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }

                if (new FileInfo(temporary).Length != KeySize)
                {
                    throw new SupprocomSecretsException(
                        "InvalidInstallationKey",
                        "The temporary installation key did not contain 32 bytes after flushing.");
                }

                try
                {
                    NewKeyBeforeInstallHook?.Invoke(_path);
                    if (PutNewKey(temporary, _path))
                    {
                        installed = true;
                        return key;
                    }

                    // Another process put its key there first. The next attempt reads that one.
                    if (attempt + 1 >= MaxConcurrentAttempts)
                    {
                        throw new SupprocomSecretsException(
                            "InstallationKeyCreationFailed",
                            $"Another process won installation key creation for '{_path}', but its key could not be read in time.");
                    }
                }
                catch (IOException) when (File.Exists(_path))
                {
                    if (attempt + 1 >= MaxConcurrentAttempts)
                    {
                        throw new SupprocomSecretsException(
                            "InstallationKeyCreationFailed",
                            $"Another process won installation key creation for '{_path}', but its key could not be read in time.");
                    }
                }
            }
            catch (SupprocomSecretsException)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (IOException exception) when (!File.Exists(_path))
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyCreationFailed",
                    $"Unable to create installation key '{_path}'.",
                    exception);
            }
            catch (UnauthorizedAccessException exception) when (!File.Exists(_path))
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyCreationFailed",
                    $"Unable to create installation key '{_path}'.",
                    exception);
            }
            finally
            {
                if (!installed)
                    CryptographicOperations.ZeroMemory(key);
                DeleteTemporary(temporary);
            }

            if (attempt + 1 < MaxConcurrentAttempts)
                await RetryConcurrentReadAsync(attempt, cancellationToken).ConfigureAwait(false);
        }

        throw new SupprocomSecretsException(
            "InstallationKeyCreationFailed",
            $"Unable to establish installation key '{_path}' after bounded concurrent-creation retries.");
    }

    // False when a file is already there. link() never replaces one, as rename() would.
    private static bool PutNewKey(string temporary, string path)
    {
        if (OperatingSystem.IsLinux())
        {
            if (Link(temporary, path) == 0)
                return true; // The temporary name is deleted by the caller.

            const int notPermitted = 1, exists = 17, notImplemented = 38, notSupported = 95;
            int error = Marshal.GetLastPInvokeError();
            if (error == exists)
                return false;
            if (error is not (notPermitted or notImplemented or notSupported))
                throw new IOException(Marshal.GetPInvokeErrorMessage(error));
        }

        // Windows, and file systems without hard links. On the latter two processes can still collide here,
        // because File.Move looks for the target and then renames.
        File.Move(temporary, path);
        return true;
    }

    // On Linux a file's name is part of its folder, so without this a power failure can leave encrypted values
    // without their key. Whenever this call created the key, else once for each key path in a process.
    private void FlushNames(bool created)
    {
        if (!OperatingSystem.IsLinux() || !created && FlushedNames.ContainsKey(_path))
            return;

        const int ioError = 5, closeOnExec = 0x80000;
        string? own = Path.GetDirectoryName(_path);
        // The key's folder, and those above it, which may be new too, up to one that can't be opened.
        for (string? folder = own; folder is not null; folder = Path.GetDirectoryName(folder))
        {
            int file = Open(folder, closeOnExec);
            if (file < 0)
                break;
            int error = FSync(file) == 0 ? 0 : Marshal.GetLastPInvokeError();
            _ = Close(file);
            error = FlushHook?.Invoke(folder, error) ?? error;
            if (error == ioError && folder == own)
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyCreationFailed",
                    $"The disk reported an error for the folder of installation key '{_path}'.");
            }
        }

        FlushedNames[_path] = true;
    }

    [DllImport("libc", EntryPoint = "link", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Link(string existing, string added);

    [DllImport("libc", EntryPoint = "open", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern int Open(string path, int flags);

    [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
    private static extern int FSync(int file);

    [DllImport("libc", EntryPoint = "close", SetLastError = true)]
    private static extern int Close(int file);

    // In a folder that every account can write to, anybody can put a key or a link to one. Returns why an account that
    // owns one there may not be trusted with new values, or null when it's the app's account, root or the folder's owner.
    private static SupprocomSecretsException? Stranger(string path, Func<uint?> ownerOf)
    {
        if (!OperatingSystem.IsLinux())
            return null;
        string folder = Path.GetDirectoryName(path)!;
        if (!File.GetUnixFileMode(folder).HasFlag(UnixFileMode.OtherWrite) || ownerOf() is not { } owner || owner == 0 ||
            owner == EffectiveUser() || OwnerOf(folder) is not { } holder || owner == holder)
        {
            return null;
        }

        return new SupprocomSecretsException(
            "KeyOfAnotherAccount",
            $"'{path}' belongs to account {owner}, which owns neither the app nor the folder '{folder}', where every account can write, " +
            "so nothing was encrypted with this key. Put a key of the app's account there, or keep the key in a folder that only the app can write to.");
    }

    // Looks at the key's name, and at each link that leads on from it.
    private SupprocomSecretsException? LinkOfAStranger()
    {
        if (!OperatingSystem.IsLinux())
            return null;
        string path = _path;
        for (int links = 0; links < 40 && new FileInfo(path).LinkTarget is { } target; links++)
        {
            if (Stranger(path, () => LinkOwnerOf(path)) is { } stranger)
                return stranger;
            path = Path.GetFullPath(target, SecretFile.RealPath(Path.GetDirectoryName(path)!));
        }

        return null;
    }

    private static uint? OwnerOf(string path, int flags = 0) => Owner(result => Statx(-100, path, flags, 0x8, result));

    private static uint? Owner(Func<byte[], int> statx)
    {
        if (!OperatingSystem.IsLinux())
            return null;
        byte[] result = new byte[256];
        try
        {
            return statx(result) == 0 ? BitConverter.ToUInt32(result, 20) : null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }
    }

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int Statx(int directory, string path, int flags, uint mask, byte[] result);

    [DllImport("libc", EntryPoint = "statx", CharSet = CharSet.Ansi)]
    private static extern int StatxOpen(SafeFileHandle file, string path, int flags, uint mask, byte[] result);

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint EffectiveUser();

    private async Task<byte[]> ReadKeyAsync(bool toEncryptWith, CancellationToken cancellationToken)
    {
        SupprocomSecretsException? stranger = LinkOfAStranger();
        if (toEncryptWith && stranger is not null)
            throw stranger;

        // What a link leads to may be any file of this account, so its rights are never changed.
        if (!OperatingSystem.IsWindows() && new FileInfo(_path).LinkTarget is not null)
            SecretFile.WarnIfEveryoneCanRead(_path, isKey: true);
        else
            RestrictKeyPermissions(_path);

        byte[] key;
        try
        {
            // The owner is that of the open file which is read.
            await using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
            if (OperatingSystem.IsLinux())
                stranger ??= Stranger(SecretFile.RealPath(_path), () => KeyOwnerOf(stream.SafeFileHandle));
            if (toEncryptWith && stranger is not null)
                throw stranger;

            using var buffer = new MemoryStream();
            await stream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
            key = buffer.ToArray();
            CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (SupprocomSecretsException)
        {
            throw; // It is an InvalidOperationException too, which the next catch takes.
        }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidOperationException or
                PlatformNotSupportedException)
        {
            throw new SupprocomSecretsException(
                "InstallationKeyReadFailed",
                $"Unable to read installation key '{_path}'.",
                exception);
        }

        if (key.Length == KeySize)
            return key;

        byte[] decodedKey;
        try
        {
            decodedKey = DecodeLegacyKey(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        try
        {
            // A rewritten file would be the app's own, and a stranger's key in it would pass for one.
            if (stranger is null)
                await MigrateLegacyKeyAsync(decodedKey, cancellationToken).ConfigureAwait(false);
            return decodedKey;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(decodedKey);
            throw;
        }
    }

    private byte[] DecodeLegacyKey(byte[] content)
    {
        string text;
        try
        {
            text = StrictUtf8.GetString(content);
        }
        catch (DecoderFallbackException exception)
        {
            throw InvalidLegacyKey("The installation key file is not valid UTF-8 Base64 text.", exception);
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
            throw InvalidLegacyKey("The installation key Base64 value must decode to exactly 32 bytes.");
        }

        return decoded;
    }

    private async Task MigrateLegacyKeyAsync(byte[] key, CancellationToken cancellationToken)
    {
        string directory = Path.GetDirectoryName(_path) ?? Path.GetTempPath();
        string temporary = Path.Combine(directory, $".supprocom-key-{Guid.NewGuid():N}.tmp");
        bool installed = false;
        try
        {
            await using (FileStream stream = SecretFile.Create(temporary, bufferSize: 4096))
            {
                RestrictKeyPermissions(temporary, stream.SafeFileHandle);
                await stream.WriteAsync(key, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            if (new FileInfo(temporary).Length != KeySize)
            {
                throw new SupprocomSecretsException(
                    "InstallationKeyMigrationFailed",
                    "The canonical installation key replacement did not contain 32 bytes after flushing.");
            }

            Func<CancellationToken, Task>? hook = LegacyKeyMigrationBeforeInstallHook;
            if (hook is not null)
                await hook(cancellationToken).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, _path, overwrite: true);
            installed = true;
        }
        catch (SupprocomSecretsException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw new SupprocomSecretsException(
                "InstallationKeyMigrationFailed",
                $"Unable to replace the legacy installation key file '{_path}' with its canonical raw form.",
                exception);
        }
        finally
        {
            if (!installed)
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

    private static async Task RetryConcurrentReadAsync(
        int attempt,
        CancellationToken cancellationToken) =>
        await Task.Delay(TimeSpan.FromMilliseconds(10 * (attempt + 1)), cancellationToken)
            .ConfigureAwait(false);

    private static void DeleteTemporary(string path)
    {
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

                var info = new FileInfo(path);
                var security = new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                security.SetAccessRule(new FileSystemAccessRule(
                    user,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));
                info.SetAccessControl(security);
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
                    SecretFile.SetMode(path, owner);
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
    private const byte Version = 1;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MinimumEnvelopeSize = 1 + NonceSize + TagSize;

    public static bool IsEnvelope(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= MinimumEnvelopeSize && bytes[0] == Version;

    public static bool HasEnvelopeMarker(ReadOnlySpan<byte> bytes) =>
        bytes.Length != 0 && bytes[0] == Version;

    public static byte[] Encrypt(string plaintext, ReadOnlySpan<byte> key)
    {
        ValidateKey(key);
        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            return Encrypt(plainBytes.AsSpan(), key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <summary>The same format for a file's exact bytes, which needn't be text.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plainBytes, ReadOnlySpan<byte> key)
    {
        ValidateKey(key);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] cipher = new byte[plainBytes.Length];
        byte[] tag = new byte[TagSize];

        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plainBytes, cipher, tag);

        byte[] envelope = new byte[1 + nonce.Length + cipher.Length + tag.Length];
        envelope[0] = Version;
        nonce.CopyTo(envelope, 1);
        cipher.CopyTo(envelope, 1 + nonce.Length);
        tag.CopyTo(envelope, 1 + nonce.Length + cipher.Length);
        return envelope;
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
        catch (DecoderFallbackException exception)
        {
            throw new SupprocomSecretsException(
                "ProtectedDocumentEncoding",
                $"Protected document '{path}' is not valid UTF-8.",
                exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new SupprocomSecretsException("InvalidInstallationKey", "Installation key must contain 32 bytes.");
    }
}
