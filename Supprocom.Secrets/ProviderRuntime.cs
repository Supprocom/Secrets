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
    public static async Task<IReadOnlyDictionary<string, string>> LoadAsync(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders,
        CancellationToken cancellationToken)
    {
        TimeSpan limit = options.ProviderLoadTimeout;
        if (limit != Timeout.InfiniteTimeSpan && (limit <= TimeSpan.Zero || limit.TotalMilliseconds > int.MaxValue))
        {
            throw new SupprocomSecretsException(
                "InvalidProviderTimeout",
                "ProviderLoadTimeout must be longer than zero, or Timeout.InfiniteTimeSpan for no limit.");
        }

        ISecretStoreProvider provider = ProviderResolver.Resolve(source, options, manualProviders);
        string label = ProviderResolver.SafeLabel(source);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(limit);

        // An adapter may block or ignore the token, so the wait ends here in any case.
        ISecretStore store = await RunAsync(
            "ProviderOpenFailed", () => provider.OpenAsync(source, timeout.Token)).ConfigureAwait(false);
        IReadOnlyDictionary<string, string> loaded = await RunAsync(
            "ProviderLoadFailed", () => store.LoadAsync(timeout.Token)).ConfigureAwait(false);

        var settings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in loaded)
        {
            if (!settings.TryAdd(key, value))
                throw new SupprocomSecretsException("DuplicateProviderKey", $"'{label}' has '{key}' twice, in different letter case.");
        }

        return settings;

        async Task<T> RunAsync<T>(string failureCode, Func<Task<T>> action)
        {
            try
            {
                return await Task.Run(action, CancellationToken.None).WaitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                throw new SupprocomSecretsException(
                    "ProviderTimeout", $"'{label}' didn't answer within {limit.TotalSeconds:0.###} seconds.");
            }
            catch (SecretStoreException exception)
            {
                throw new SupprocomSecretsException(CodeOf(exception.Failure), $"'{label}' can't be used: {exception.Message}");
            }
            catch (Exception exception)
            {
                // Its message may contain a value, so only its type is named.
                throw new SupprocomSecretsException(
                    failureCode, $"The '{source.Scheme}' adapter failed for '{label}' ({exception.GetType().Name}).");
            }
        }
    }

    private static string CodeOf(SecretStoreFailure failure) => failure switch
    {
        SecretStoreFailure.SignInFailed => "ProviderSignInFailed",
        SecretStoreFailure.AccessDenied => "ProviderAccessDenied",
        SecretStoreFailure.NotFound => "ProviderNotFound",
        SecretStoreFailure.Unreachable => "ProviderUnreachable",
        _ => "ProviderRequestFailed"
    };
}
