using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;

namespace Supprocom.Secrets.AzureKeyVault;

/// <summary>
/// Reads settings from Azure Key Vault when <c>SUPPROCOM_SECRET_SOURCE</c> is <c>azure-keyvault://&lt;your-vault&gt;</c>. For other
/// Azure clouds, write the full host, such as <c>azure-keyvault://&lt;your-vault&gt;.vault.azure.cn</c>.
/// </summary>
public sealed class AzureKeyVaultProvider : ISecretStoreProvider
{
    private readonly TokenCredential _credential;
    private readonly SecretClientOptions _clientOptions;

    /// <summary>Signs in with <see cref="DefaultAzureCredential"/>: a managed identity, the AZURE_ variables or the Azure CLI.</summary>
    public AzureKeyVaultProvider()
        : this(new DefaultAzureCredential())
    {
    }

    /// <summary>
    /// Signs in with the app's own credential. The adapter adds a policy to <paramref name="clientOptions"/> that notes a lost
    /// answer. It changes nothing that the app has set.
    /// </summary>
    public AzureKeyVaultProvider(TokenCredential credential, SecretClientOptions? clientOptions = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        _credential = credential;
        _clientOptions = LostAnswerPolicy.AddTo(clientOptions ?? new SecretClientOptions());
    }

    /// <inheritdoc/>
    public string Scheme => "azure-keyvault";

    /// <summary>How many secrets are fetched at the same time.</summary>
    // UGG override: UGG7001
    // Why: this is the default of a setting that the app can change.
    public int ParallelRequests { get; init; } = 16;

    /// <inheritdoc/>
    public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (source.Host.Length == 0 || source.AbsolutePath is not ("" or "/"))
        {
            throw new SecretStoreException(
                SecretStoreFailure.NotFound,
                "the address must be azure-keyvault:// and the vault's name, with nothing after it.");
        }

        string host = source.Host.Contains('.') ? source.Authority : $"{source.Host}.vault.azure.net";
        var client = new SecretClient(new Uri($"https://{host}"), _credential, _clientOptions);
        return Task.FromResult<ISecretStore>(new AzureKeyVaultStore(client, ParallelRequests, _clientOptions.Retry.Delay));
    }
}
