using System.Security.Cryptography;
using System.Text;

namespace Supprocom.Secrets;

/// <summary>Prototype: encrypts single values, so that the file stays an ordinary .env with readable names.</summary>
internal static class EnvValueCipher
{
    public const string Prefix = "encrypted:v1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    public static string KeyId(ReadOnlySpan<byte> key) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, "supprocom-secrets key id"u8))[..8];

    /// <summary>The value's own name is authenticated, so a ciphertext moved to another name is refused.</summary>
    public static string Encrypt(string name, string value, byte[] key)
    {
        byte[] plain = Encoding.UTF8.GetBytes(value);
        byte[] sealedValue = new byte[NonceSize + plain.Length + TagSize];
        RandomNumberGenerator.Fill(sealedValue.AsSpan(0, NonceSize));
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(sealedValue.AsSpan(0, NonceSize), plain, sealedValue.AsSpan(NonceSize, plain.Length), sealedValue.AsSpan(NonceSize + plain.Length), Name(name));
        CryptographicOperations.ZeroMemory(plain);
        return $"{Prefix}{KeyId(key)}:{Convert.ToBase64String(sealedValue)}";
    }

    public static string Decrypt(string name, string text, IReadOnlyList<byte[]> keys)
    {
        string[] parts = text[Prefix.Length..].Split(':');
        byte[]? key = parts.Length == 2 ? keys.FirstOrDefault(candidate => KeyId(candidate) == parts[0]) : null;
        if (key is null)
            throw new SupprocomSecretsException("ValueKeyUnavailable", $"No available key opens '{name}'.");
        try
        {
            byte[] sealedValue = Convert.FromBase64String(parts[1]);
            byte[] plain = new byte[sealedValue.Length - NonceSize - TagSize];
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(sealedValue.AsSpan(0, NonceSize), sealedValue.AsSpan(NonceSize, plain.Length), sealedValue.AsSpan(NonceSize + plain.Length), plain, Name(name));
            return Encoding.UTF8.GetString(plain);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or OverflowException)
        {
            throw new SupprocomSecretsException("ValueAuthenticationFailed", $"The encrypted value of '{name}' was changed or belongs to another name.");
        }
    }

    /// <summary>Encrypts every plain value and re-encrypts values under an older key; comments and order stay.</summary>
    public static string Protect(string document, string path, IReadOnlyList<byte[]> keys)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path);
        foreach ((string name, string value) in parsed.Values)
        {
            bool isEncrypted = value.StartsWith(Prefix, StringComparison.Ordinal);
            if (isEncrypted && value.StartsWith($"{Prefix}{KeyId(keys[0])}:", StringComparison.Ordinal))
                continue;
            string plain = isEncrypted ? Decrypt(name, value, keys) : value;
            document = SecretDocumentEditor.Set(document, path, name, Encrypt(name, plain, keys[0]));
        }

        return document;
    }

    private static byte[] Name(string name) => Encoding.UTF8.GetBytes(name.ToUpperInvariant());
}

/// <summary>Changes one assignment and leaves every other line, comment and the order as they are.</summary>
internal static class SecretDocumentEditor
{
    public static string Set(string document, string path, string name, string? value)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path);
        List<string> lines = document.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').ToList();
        string assignment = $"{name.Replace(":", "__", StringComparison.Ordinal)}={(value is null ? "" : EnvGrammar.WriteValue(value))}";
        if (parsed.Spans.TryGetValue(name, out (int First, int Last) span))
        {
            lines.RemoveRange(span.First, span.Last - span.First + 1);
            if (value is not null)
                lines.Insert(span.First, assignment);
        }
        else if (value is not null)
        {
            int end = lines.Count > 0 && lines[^1].Length == 0 ? lines.Count - 1 : lines.Count;
            lines.Insert(end, assignment);
            if (end == lines.Count - 1)
                lines.Add(string.Empty);
        }

        return string.Join('\n', lines);
    }
}
