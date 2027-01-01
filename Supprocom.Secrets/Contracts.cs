namespace Supprocom.Secrets;

public interface ISecretStore
{
    /// <summary>
    /// The secrets that the last <see cref="LoadAsync"/> left out because they are disabled in the store: the setting's
    /// name, and the name the store knows it by. The app doesn't start with one, unless
    /// <see cref="SupprocomSecretsOptions.AllowDisabledProviderSecrets"/> is set.
    /// </summary>
    IReadOnlyDictionary<string, string> DisabledSecrets => new Dictionary<string, string>();

    Task<IReadOnlyDictionary<string, string>> LoadAsync(
        CancellationToken cancellationToken = default);

    Task SetAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default);

    Task DeleteAsync(
        string key,
        CancellationToken cancellationToken = default);
}

public enum SecretFileProtectionState
{
    Missing,
    Plaintext,
    Protected
}

public interface ISecretStoreProvider
{
    string Scheme { get; }

    Task<ISecretStore> OpenAsync(
        Uri source,
        CancellationToken cancellationToken = default);
}

/// <summary>An app's own place for its key. The package copies the array it gets, so a store may return the same one each time.</summary>
public interface IInstallationKeyStore
{
    Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default);

    Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
        throw new SupprocomSecretsException(
            "InstallationKeyStoreIncomplete",
            "The configured installation key store cannot read an existing key without creating one.");
}
