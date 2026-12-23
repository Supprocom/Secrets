namespace Supprocom.Secrets;

/// <summary>Selects the external store and loads its settings.</summary>
internal static class ProviderRuntime
{
    /// <summary>The store named by the process or by the file; <see langword="null"/> when neither names one.</summary>
    public static Uri? SelectSource(SupprocomSecretsOptions options, string? fromFile)
    {
        string? fromProcess = Environment.GetEnvironmentVariable(SecretDocumentParser.SourceKey);
        if (string.IsNullOrWhiteSpace(fromProcess))
            fromProcess = null;
        string? selected = options.FileOverridesProcessEnvironment ? fromFile ?? fromProcess : fromProcess ?? fromFile;
        if (selected is null)
            return null;
        SecretFileRuntime.ValidateSourceDirective(selected);
        return new Uri(selected, UriKind.Absolute);
    }

    /// <summary>Loads every setting of the store, or fails. It never returns a part of them.</summary>
    public static async Task<ProvidedSettings> LoadAsync(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders,
        CancellationToken cancellationToken)
    {
        using var session = new ProviderSession(source, options, manualProviders, cancellationToken);
        ProvidedSettings provided = await session.LoadAsync().ConfigureAwait(false);
        if (provided.Disabled.Count != 0 && !options.AllowDisabledProviderSecrets)
        {
            throw new SupprocomSecretsException(
                "ProviderSecretDisabled",
                $"The app can't start, because secrets are disabled in '{session.Label}': {Describe(provided.Disabled)}. Enable them, delete them, or set options.AllowDisabledProviderSecrets = true to start without them.");
        }

        return provided;
    }

    /// <summary>Names each secret as the store does, and the setting it stands for.</summary>
    public static string Describe(IReadOnlyDictionary<string, string> secrets) =>
        string.Join(", ", secrets.Select(item => item.Key == item.Value ? $"'{item.Value}'" : $"'{item.Value}' ({item.Key})"));

    internal static string CodeOf(SecretStoreFailure failure) => failure switch
    {
        SecretStoreFailure.SignInFailed => "ProviderSignInFailed",
        SecretStoreFailure.AccessDenied => "ProviderAccessDenied",
        SecretStoreFailure.NotFound => "ProviderNotFound",
        SecretStoreFailure.SecretNotFound => "ProviderSecretNotFound",
        SecretStoreFailure.Unreachable => "ProviderUnreachable",
        SecretStoreFailure.Rejected => "ProviderRejected",
        _ => "ProviderRequestFailed"
    };
}

/// <summary>What a store holds.</summary>
/// <param name="Values">The settings.</param>
/// <param name="Disabled">The secrets it holds but doesn't give out: the setting's name, and the store's own name for it.</param>
internal sealed record ProvidedSettings(IReadOnlyDictionary<string, string> Values, IReadOnlyDictionary<string, string> Disabled);
