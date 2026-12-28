using System.Security.Cryptography;
using System.Text;

namespace Supprocom.Secrets;

/// <summary>Encrypts single values, so that the file stays an ordinary .env with readable names.</summary>
internal static class EnvValueCipher
{
    public const string Prefix = "encrypted:v1:";
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    private const int NonceSize = 12;
    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    private const int TagSize = 16;
    // UGG override: UGG7001
    // Why: Saved values are padded to this size, so that a ciphertext doesn't show how long a password is.
    private const int BlockSize = 64;
    private const byte EndOfValue = 0x80;
    private const int KeyIdLength = 8;

    // UGG override: UGG7001
    // Why: The format of saved values fixes this size; with another one, existing files couldn't be opened.
    public static string KeyId(ReadOnlySpan<byte> key) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, "supprocom-secrets key id"u8))[..KeyIdLength];

    public static bool IsEncrypted(string value) => value.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>The ID of the key that opens a value, or null when the text isn't a valid encrypted value.</summary>
    public static string? TryKeyIdOf(string value) =>
        IsEncrypted(value) && value[Prefix.Length..].Split(':') is [{ Length: KeyIdLength } id, _] && id.All(char.IsAsciiHexDigitLower)
            ? id
            : null;

    /// <summary>The ID of the key that opens a value.</summary>
    public static string KeyIdOf(string name, string value) =>
        TryKeyIdOf(value) ?? throw Damaged(name);

    /// <summary>
    /// The value's own name is authenticated, so a ciphertext moved to another name is refused. The value is filled up
    /// to whole blocks, so the ciphertext doesn't show how long a password is.
    /// </summary>
    public static string Encrypt(string name, string value, byte[] key)
    {
        int length = Encoding.UTF8.GetByteCount(value);
        byte[] plain = new byte[(length / BlockSize + 1) * BlockSize];
        Encoding.UTF8.GetBytes(value, plain);
        plain[length] = EndOfValue;
        byte[] sealedValue = new byte[NonceSize + plain.Length + TagSize];
        RandomNumberGenerator.Fill(sealedValue.AsSpan(0, NonceSize));
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(sealedValue.AsSpan(0, NonceSize), plain, sealedValue.AsSpan(NonceSize, plain.Length), sealedValue.AsSpan(NonceSize + plain.Length), Name(name));
        CryptographicOperations.ZeroMemory(plain);
        return $"{Prefix}{KeyId(key)}:{Convert.ToBase64String(sealedValue)}";
    }

    public static string Decrypt(string name, string text, byte[] key)
    {
        if (KeyIdOf(name, text) != KeyId(key))
        {
            throw new SupprocomSecretsException(
                "ValueKeyUnavailable",
                $"The value of '{name}' was encrypted with another key than the rest of the file.");
        }

        try
        {
            byte[] sealedValue = Convert.FromBase64String(text[(Prefix.Length + KeyIdLength + 1)..]);
            byte[] plain = new byte[sealedValue.Length - NonceSize - TagSize];
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(sealedValue.AsSpan(0, NonceSize), sealedValue.AsSpan(NonceSize, plain.Length), sealedValue.AsSpan(NonceSize + plain.Length), plain, Name(name));
            int length = plain.AsSpan().LastIndexOf(EndOfValue);
            if (length < 0)
                throw Damaged(name);
            string value = Encoding.UTF8.GetString(plain, 0, length);
            CryptographicOperations.ZeroMemory(plain);
            return value;
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or OverflowException)
        {
            throw Damaged(name);
        }
    }

    private static SupprocomSecretsException Damaged(string name) =>
        new("ValueAuthenticationFailed", $"The encrypted value of '{name}' was changed or belongs to another name.");

    private static byte[] Name(string name) => Encoding.UTF8.GetBytes(name.ToUpperInvariant());
}
