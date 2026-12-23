namespace Supprocom.Secrets;

/// <summary>
/// One use of the external store, by a start or by a save. All of it has one time limit, and every error of the adapter
/// becomes a <see cref="SupprocomSecretsException"/> without a value.
/// </summary>
internal sealed class ProviderSession : IDisposable
{
    private readonly Uri _source;
    private readonly ISecretStoreProvider _provider;
    private readonly TimeSpan _limit;
    private readonly CancellationToken _cancellationToken;
    private readonly CancellationTokenSource _timeout;
    private ISecretStore? _store;

    public ProviderSession(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders,
        CancellationToken cancellationToken)
    {
        _limit = options.ProviderLoadTimeout;
        if (_limit != Timeout.InfiniteTimeSpan && (_limit <= TimeSpan.Zero || _limit.TotalMilliseconds > int.MaxValue))
        {
            throw new SupprocomSecretsException(
                "InvalidProviderTimeout",
                "ProviderLoadTimeout must be longer than zero, or Timeout.InfiniteTimeSpan for no limit.");
        }

        _source = source;
        _provider = ProviderResolver.Resolve(source, options, manualProviders);
        Label = ProviderResolver.SafeLabel(source);
        _cancellationToken = cancellationToken;
        _timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _timeout.CancelAfter(_limit);
    }

    /// <summary>The store's name in messages.</summary>
    public string Label { get; }

    /// <summary>Opens the store and loads every setting of it, disabled ones apart.</summary>
    public async Task<ProvidedSettings> LoadAsync()
    {
        // An adapter may block or ignore the token, so the wait ends here in any case.
        ISecretStore store = await RunAsync(
            "ProviderOpenFailed", () => _provider.OpenAsync(_source, _timeout.Token)).ConfigureAwait(false);
        _store = store;
        IReadOnlyDictionary<string, string> loaded = await RunAsync(
            "ProviderLoadFailed", () => store.LoadAsync(_timeout.Token)).ConfigureAwait(false);

        var settings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in loaded)
        {
            if (!settings.TryAdd(key, value))
                throw new SupprocomSecretsException("DuplicateProviderKey", $"'{Label}' has '{key}' twice, in different letter case.");
        }

        return new ProvidedSettings(settings, store.DisabledSecrets);
    }

    public Task SetAsync(string key, string value) =>
        WriteAsync("ProviderSaveFailed", $"Saving in '{Label}' failed", store => store.SetAsync(key, value, _timeout.Token));

    public Task DeleteAsync(string key) =>
        WriteAsync("ProviderDeleteFailed", $"Deleting from '{Label}' failed", store => store.DeleteAsync(key, _timeout.Token));

    /// <summary>
    /// Whether an error of a save or a delete leaves no doubt that the store is as it was. After any other one, such as
    /// a timeout, nobody knows.
    /// </summary>
    public static bool ChangedNothing(SupprocomSecretsException error) => error.Code is
        "ProviderSignInFailed" or "ProviderAccessDenied" or "ProviderNotFound" or "ProviderSecretNotFound" or
        "ProviderRejected" or "ProviderCannotSave";

    public void Dispose() => _timeout.Dispose();

    private Task<bool> WriteAsync(string failureCode, string failed, Func<ISecretStore, Task> write)
    {
        ISecretStore store = _store ?? throw new InvalidOperationException("The store wasn't loaded.");
        // The adapter is started even with a token that was cancelled already, so it is looked at here.
        _cancellationToken.ThrowIfCancellationRequested();
        return RunAsync(
            failureCode,
            async () =>
            {
                try
                {
                    await write(store).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is NotSupportedException or NotImplementedException)
                {
                    throw new AdapterCannotSaveException();
                }

                return true;
            },
            failed);
    }

    /// <param name="failureCode">The error code when the adapter fails without saying why.</param>
    /// <param name="action">The call of the adapter.</param>
    /// <param name="failed">How a message begins when the store says why; without it, that the store can't be used.</param>
    private async Task<T> RunAsync<T>(string failureCode, Func<Task<T>> action, string? failed = null)
    {
        try
        {
            return await Task.Run(action, CancellationToken.None).WaitAsync(_timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(_cancellationToken);
        }
        catch (OperationCanceledException) when (_timeout.IsCancellationRequested)
        {
            throw new SupprocomSecretsException(
                "ProviderTimeout", $"'{Label}' didn't answer within {_limit.TotalSeconds:0.###} seconds.");
        }
        catch (SecretStoreException exception)
        {
            throw new SupprocomSecretsException(ProviderRuntime.CodeOf(exception.Failure), $"{failed ?? $"'{Label}' can't be used"}: {exception.Message}");
        }
        catch (AdapterCannotSaveException)
        {
            throw new SupprocomSecretsException("ProviderCannotSave", $"The adapter for '{_source.Scheme}' can't save.");
        }
        catch (Exception exception)
        {
            // Its message may contain a value, so only its type is named.
            throw new SupprocomSecretsException(
                failureCode, $"The '{_source.Scheme}' adapter failed for '{Label}' ({exception.GetType().Name}).");
        }
    }

    /// <summary>The adapter's save or delete says that it isn't there.</summary>
    private sealed class AdapterCannotSaveException : Exception;
}
