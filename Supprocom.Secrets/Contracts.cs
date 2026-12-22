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

public interface ISecretDocumentStore
{
    Task<string> ReadDocumentAsync(
        CancellationToken cancellationToken = default);

    Task ReplaceDocumentAsync(
        string document,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Atomically transforms the active canonical local document while coordinating with the package file writer.
/// </summary>
public interface ISecretDocumentUpdater
{
    /// <summary>
    /// Invokes a synchronous, non-reentrant transform exactly once with an immutable normalized snapshot while
    /// the package writer gate is held. The result is written once, atomically; lines that didn't change keep their
    /// place and comments. A callback, output, cancellation or write failure leaves the file as it was.
    /// </summary>
    /// <param name="update">
    /// A synchronous transform that must not call this store or re-enter the update operation. Throwing aborts the
    /// update before the new document is committed.
    /// </param>
    /// <param name="cancellationToken">The cancellation token for the update and its atomic commit.</param>
    Task UpdateDocumentAsync(
        Func<IReadOnlyList<SupprocomSecretSetting>, IReadOnlyList<SupprocomSecretSetting>> update,
        CancellationToken cancellationToken = default);
}

public enum SecretFileProtectionState
{
    Missing,
    Plaintext,
    Protected
}

public interface ISecretFileProtectionManager
{
    Task<SecretFileProtectionState> GetStateAsync(
        CancellationToken cancellationToken = default);

    Task UnprotectAsync(
        CancellationToken cancellationToken = default);
}

public interface ISecretStoreProvider
{
    string Scheme { get; }

    Task<ISecretStore> OpenAsync(
        Uri source,
        CancellationToken cancellationToken = default);
}

public interface IInstallationKeyStore
{
    Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default);

    Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
        throw new SupprocomSecretsException(
            "InstallationKeyStoreIncomplete",
            "The configured installation key store cannot read an existing key without creating one.");
}
