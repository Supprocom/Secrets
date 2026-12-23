using System.Collections;
using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Supprocom.Secrets;
using UnnecessaryGuardGuard;

namespace Microsoft.Extensions.Configuration;

public static class SupprocomSecretsConfigurationExtensions
{
    private const string ManualProvidersProperty = "Supprocom.Secrets.ManualProviders";

    public static IConfigurationBuilder AddSupprocomSecrets(
        this IConfigurationBuilder configuration,
        Action<SupprocomSecretsOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var options = new SupprocomSecretsOptions();
        configure?.Invoke(options);
        return configuration.AddSupprocomSecrets(options);
    }

    public static IConfigurationBuilder AddSupprocomSecrets(
        this IConfigurationBuilder configuration,
        SupprocomSecretsOptions options)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        var source = new SupprocomSecretsConfigurationSource(options);

        // The host has already added the process variables and the command line. Both come after the files.
        IConfigurationSource? processVariables = options.FileOverridesProcessEnvironment
            ? null
            : configuration.Sources.FirstOrDefault(item =>
                item is EnvironmentVariablesConfigurationSource { Prefix: null or "" });
        if (processVariables is null)
            configuration.Sources.Add(source);
        else
            configuration.Sources.Insert(configuration.Sources.IndexOf(processVariables), source);
        return configuration;
    }

    /// <summary>
    /// Saves a setting where the next start reads it from: in the selected store, or else in the settings file. The app
    /// has the new value when this returns.
    /// </summary>
    /// <param name="configuration">The app's own configuration, such as <c>app.Configuration</c>.</param>
    /// <param name="key">The setting's name, such as <c>Mail:Password</c>.</param>
    /// <param name="value">The new value.</param>
    /// <param name="cancellationToken">Ends the wait. A store may have saved the value by then.</param>
    /// <exception cref="SupprocomSecretsException">
    /// The value wasn't saved, or the store didn't say whether it was; the message says which. Nothing is saved when the
    /// next start wouldn't use the value.
    /// </exception>
    public static Task SaveSecretAsync(
        this IConfiguration configuration, string key, string value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);
        return ChangeSecretAsync(configuration, key, value, cancellationToken);
    }

    /// <summary>
    /// Deletes a setting from the settings file and from the selected store, so that the next start doesn't get it from
    /// them. The app no longer has it when this returns. A setting that is nowhere is no error.
    /// </summary>
    /// <param name="configuration">The app's own configuration, such as <c>app.Configuration</c>.</param>
    /// <param name="key">The setting's name, such as <c>Mail:Password</c>.</param>
    /// <param name="cancellationToken">Ends the wait. Parts of the delete may be done by then.</param>
    /// <exception cref="SupprocomSecretsException">The setting wasn't deleted everywhere; the message says what is left.</exception>
    public static Task DeleteSecretAsync(
        this IConfiguration configuration, string key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        return ChangeSecretAsync(configuration, key, value: null, cancellationToken);
    }

    private static Task ChangeSecretAsync(
        IConfiguration configuration, string key, string? value, CancellationToken cancellationToken) =>
        SecretFileRuntime.SavingAsync(inPlace =>
        {
            List<IConfigurationProvider> providers = configuration is IConfigurationRoot root ? Flatten(root) : [];
            int ours = providers.FindLastIndex(provider => provider is SupprocomSecretsConfigurationProvider);
            return ours >= 0 && providers[ours] is SupprocomSecretsConfigurationProvider found
                ? found.ChangeSecretAsync(configuration, key, value, providers[(ours + 1)..], inPlace, cancellationToken)
                : throw new SupprocomSecretsException(
                    "SupprocomSecretsNotAdded",
                    "Call this on the app's own configuration, after AddSupprocomSecrets, and not on a section of it.");
        });

    /// <summary>The providers in their order; a chained configuration stands for its own ones.</summary>
    private static List<IConfigurationProvider> Flatten(IConfigurationRoot root) =>
    [
        .. root.Providers.SelectMany(provider => provider is ChainedConfigurationProvider { Configuration: IConfigurationRoot chained }
            ? Flatten(chained)
            : [provider])
    ];

    public static IConfigurationBuilder AddSupprocomSecretsProvider(
        this IConfigurationBuilder configuration,
        ISecretStoreProvider provider)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(provider);
        if (StoredProviders(configuration) is not { } providers)
        {
            providers = [];
            configuration.Properties[ManualProvidersProperty] = providers;
        }

        providers.Add(provider);
        return configuration;
    }

    internal static IReadOnlyList<ISecretStoreProvider> GetManualProviders(IConfigurationBuilder builder) =>
        StoredProviders(builder) ?? (IReadOnlyList<ISecretStoreProvider>)[];

    // Null until the first provider is added.
    private static List<ISecretStoreProvider>? StoredProviders(IConfigurationBuilder builder)
    {
        if (!builder.Properties.TryGetValue(ManualProvidersProperty, out object? value))
            return null;
        return value as List<ISecretStoreProvider>
            ?? throw new InvalidOperationException($"The configuration property '{ManualProvidersProperty}' holds another object.");
    }
}

internal sealed class SupprocomSecretsConfigurationSource : IConfigurationSource
{
    public SupprocomSecretsConfigurationSource(SupprocomSecretsOptions options)
    {
        Options = options;
    }

    public SupprocomSecretsOptions Options { get; }

    public IConfigurationProvider Build(IConfigurationBuilder builder) =>
        new SupprocomSecretsConfigurationProvider(
            Options,
            SupprocomSecretsConfigurationExtensions.GetManualProviders(builder));
}

internal sealed class SupprocomSecretsConfigurationProvider : ConfigurationProvider
{
    private readonly SupprocomSecretsOptions _options;
    private readonly IReadOnlyList<ISecretStoreProvider> _manualProviders;

    /// <summary>One save at a time, so that what the app shows is what was saved last.</summary>
    private readonly SemaphoreSlim _oneSave = new(1, 1);

    public SupprocomSecretsConfigurationProvider(
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders)
    {
        _options = options;
        _manualProviders = manualProviders;
    }

    public override void Load()
    {
        try
        {
            Data = LoadDataAsync(_options.StartupCancellationToken).GetAwaiter().GetResult();
        }
        catch (SupprocomSecretsException)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            throw new SupprocomSecretsException(
                "ConfigurationLoadCancelled",
                "Supprocom.Secrets configuration loading was cancelled.");
        }
        catch (Exception exception)
        {
            throw new SupprocomSecretsException(
                "ConfigurationLoadFailed",
                $"Supprocom.Secrets configuration loading failed ({exception.GetType().Name}).");
        }
    }

    private async Task<IDictionary<string, string?>> LoadDataAsync(CancellationToken cancellationToken)
    {
        var runtime = new SecretFileRuntime(_options);
        runtime.Remember([.. _options.ProviderAdapters, .. _manualProviders]);
        FileLoadResult local = await runtime.LoadAsync(cancellationToken).ConfigureAwait(false);
        Uri? source = ProviderRuntime.SelectSource(_options, local.SourceDirective);
        if (source is null && !local.AnyFile && !_options.File.Optional)
        {
            throw new SupprocomSecretsException(
                "EnvFileMissing",
                $"There is no '{Path.Combine(runtime.DirectoryPath, _options.File.ActiveName)}'. Create it, set the {SecretDocumentParser.SourceKey} variable to use a provider, or set File.Optional when the app may run without settings.");
        }

        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, string value) in local.Values)
            data[key] = value;

        _options.OverriddenKeys = [];
        _options.ProviderKeys = null;
        if (source is not null)
        {
            (IReadOnlyDictionary<string, string> provided, IReadOnlyDictionary<string, string> disabled) = await ProviderRuntime
                .LoadAsync(source, _options, _manualProviders, cancellationToken)
                .ConfigureAwait(false);
            _options.ProviderKeys = provided.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
            _options.OverriddenKeys = [.. local.Values.Keys.Where(_options.ProviderKeys.Contains).Order(StringComparer.OrdinalIgnoreCase)];
            foreach ((string key, string value) in provided)
                data[key] = value;
            if (disabled.Count != 0)
            {
                string[] fromFile = [.. disabled.Keys.Where(local.Values.ContainsKey).Order(StringComparer.OrdinalIgnoreCase)];
                _options.Notify(new SupprocomSecretsNotice(
                    "ProviderSecretsDisabled",
                    $"Disabled in '{ProviderResolver.SafeLabel(source)}', so the app doesn't get them from there: {ProviderRuntime.Describe(disabled)}." +
                    (fromFile.Length == 0 ? "" : $" THE APP USES THE VALUE IN THE ENVIRONMENT FILE FOR: {string.Join(", ", fromFile)}.")) { Keys = [.. disabled.Keys] });
            }

            if (_options.OverriddenKeys.Count != 0)
            {
                _options.Notify(new SupprocomSecretsNotice(
                    "KeysOverriddenByProvider",
                    $"The environment file also sets {string.Join(", ", _options.OverriddenKeys)}, but the app uses the values from '{ProviderResolver.SafeLabel(source)}'.") { Keys = _options.OverriddenKeys });
            }
        }

        if (!_options.FileOverridesProcessEnvironment)
            ApplyProcessVariables(data);

        return data;
    }

    /// <summary>Saves a setting, or deletes it when <paramref name="value"/> is null, where the next start reads it from.</summary>
    /// <param name="configuration">The configuration that the call was made on.</param>
    /// <param name="key">The setting's name.</param>
    /// <param name="value">The new value, or null.</param>
    /// <param name="later">The providers whose values go before the ones of this provider.</param>
    /// <param name="inPlace">Called when an error from then on mustn't say that nothing was saved.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    public async Task ChangeSecretAsync(
        IConfiguration configuration,
        string key,
        string? value,
        IReadOnlyList<IConfigurationProvider> later,
        Action inPlace,
        CancellationToken cancellationToken)
    {
        string name = SecretDocumentParser.NormalizeConfigurationKey(key.Trim());
        var runtime = new SecretFileRuntime(_options);
        StoreRoute? route;
        bool removeLine = false;
        await _oneSave.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            RefuseWithoutEffect(runtime, name, value, later);
            route = await runtime.ChangeUnlessStoredAsync(name, value, inPlace, cancellationToken).ConfigureAwait(false);
            if (route is null)
                Show(name, value);
            else if (value is null)
                await DeleteFromStoreAsync(runtime, route, name, inPlace, cancellationToken).ConfigureAwait(false);
            else
            {
                // Looked at before anything is saved, so that a wrong setting saves nothing.
                removeLine = RemovesOverriddenLine(configuration);
                await SaveIntoStoreAsync(route, name, value, inPlace, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _oneSave.Release();
        }

        // Outside the lock, so that a change callback may save too.
        OnReload();
        if (route is not null && value is not null)
            await AfterSaveIntoStoreAsync(runtime, route, name, removeLine).ConfigureAwait(false);
    }

    private bool RemovesOverriddenLine(IConfiguration configuration)
    {
        const string setting = "SUPPROCOM_REMOVE_OVERRIDDEN_LINE_ON_SAVE";
        // The variable counts also in an app that doesn't put the variables into its configuration.
        string? chosen = configuration[setting] ?? Environment.GetEnvironmentVariable(setting);
        if (chosen is null)
            return _options.RemoveOverriddenLineOnSave;
        return bool.TryParse(chosen, out bool remove)
            ? remove
            : throw new SupprocomSecretsException("InvalidRemoveOverriddenLine", $"Set {setting} to true or false.");
    }

    /// <summary>
    /// What happens to a setting's old line in the file once the store has the new value. A person may have written it, and
    /// it is what the app goes back to without the store, so it stays, and the start names it with
    /// KeysOverriddenByProvider, unless the app or the installation chose to have it removed.
    /// </summary>
    private async Task AfterSaveIntoStoreAsync(SecretFileRuntime runtime, StoreRoute route, string name, bool removeLine)
    {
        if (!removeLine)
            return;
        string store = ProviderResolver.SafeLabel(route.Source);
        try
        {
            // The value is saved, so the caller's token no longer counts: a cancelled call would look as if it weren't.
            if (!await runtime.RemoveOverriddenLineAsync(name, CancellationToken.None).ConfigureAwait(false))
                return;
        }
        catch (Exception exception)
        {
            string why = exception is SupprocomSecretsException ? exception.Message : $"{exception.GetType().Name}.";
            throw new SupprocomSecretsException(
                "OverriddenLineNotRemoved",
                $"'{name}' was saved in '{store}', but its old line is still in '{runtime.SettingsFile}': {why}");
        }

        // A line in the development file is overridden as before, as the next start says.
        if (route.DevelopmentFile is null)
            _options.OverriddenKeys = [.. _options.OverriddenKeys.Where(item => !item.Equals(name, StringComparison.OrdinalIgnoreCase))];
        _options.NotifyAgain(new SupprocomSecretsNotice(
            "OverriddenLineRemoved",
            $"The old line of '{name}' was removed from '{runtime.SettingsFile}', because the value is saved in '{store}'.") { Keys = [name] });
    }

    /// <summary>Refuses a change that something with a higher place would hide.</summary>
    private void RefuseWithoutEffect(
        SecretFileRuntime runtime, string name, string? value, IReadOnlyList<IConfigurationProvider> later)
    {
        if (value is not null)
        {
            var wanted = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [name] = value };
            if (runtime.EnvironmentRefusal(wanted, [name]) is { } refusal)
                throw refusal;
        }
        else if (!_options.FileOverridesProcessEnvironment && ProcessVariables().TryGetValue(name, out var variable))
        {
            throw new SupprocomSecretsException(
                "KeyComesFromEnvironment",
                $"The environment variable '{variable.Name}' sets '{name}', and the app would still use it. Change or remove the variable.");
        }

        foreach (IConfigurationProvider provider in later)
        {
            if (!provider.TryGet(name, out string? there) || (value is not null && there == value))
                continue;
            // Named by its type only: what a provider says about itself could hold anything.
            string source = provider.GetType().Name;
            throw new SupprocomSecretsException(
                "KeyComesFromLaterSource",
                value is null
                    ? $"'{source}' sets '{name}' too, and the app would still use it. Remove it there."
                    : $"'{source}' has another value for '{name}', and the app uses that one. Change it there.");
        }
    }

    private async Task SaveIntoStoreAsync(
        StoreRoute route, string name, string value, Action inPlace, CancellationToken cancellationToken)
    {
        using var session = new ProviderSession(route.Source, _options, _manualProviders, cancellationToken);
        ProvidedSettings provided = await session.LoadAsync().ConfigureAwait(false);
        // Saving makes a new version, which would switch on again what somebody switched off.
        if (provided.Disabled.FirstOrDefault(item => item.Key.Equals(name, StringComparison.OrdinalIgnoreCase)) is { Value: { } disabled })
        {
            throw new SupprocomSecretsException(
                "ProviderSecretDisabled", $"'{disabled}' is disabled in '{session.Label}'. Enable it there first.");
        }

        // The store's own spelling, or the next start would find the setting twice.
        string stored = StoredName(provided.Values.Keys, name) ?? name;
        try
        {
            await session.SetAsync(stored, value).ConfigureAwait(false);
        }
        catch (SupprocomSecretsException error) when (!ProviderSession.ChangedNothing(error))
        {
            inPlace();
            throw new SupprocomSecretsException(
                error.Code, $"{error.Message} It isn't known whether '{name}' was saved in '{session.Label}'. Look there, or save it again.");
        }

        inPlace();
        if (_options.ProviderKeys is { } known)
            _options.ProviderKeys = known.Append(stored).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Show(name, value);
    }

    private async Task DeleteFromStoreAsync(
        SecretFileRuntime runtime, StoreRoute route, string name, Action inPlace, CancellationToken cancellationToken)
    {
        if (route.DevelopmentFile is { } development)
        {
            throw new SupprocomSecretsException(
                "KeyComesFromDevelopmentFile",
                $"In Development, '{development}' sets '{name}' too, so the app would still get it. Delete it there first.");
        }

        // The store is opened first, so that one that can't be used is noticed before anything changes.
        using var session = new ProviderSession(route.Source, _options, _manualProviders, cancellationToken);
        ProvidedSettings provided = await session.LoadAsync().ConfigureAwait(false);
        string? stored = StoredName(provided.Values.Keys, name) ?? StoredName(provided.Disabled.Keys, name);

        // The file first: its old value would come back at the next start if only the store's one were deleted.
        bool removed = await runtime.RemoveDeletedLineAsync(name, cancellationToken).ConfigureAwait(false);
        if (stored is not null)
        {
            try
            {
                await session.DeleteAsync(stored).ConfigureAwait(false);
            }
            catch (SupprocomSecretsException error) when (removed || !ProviderSession.ChangedNothing(error))
            {
                inPlace();
                throw new SupprocomSecretsException(
                    error.Code, DeletedInPart(error, name, session.Label, removed ? runtime.SettingsFile : null));
            }
        }

        inPlace();
        if (_options.ProviderKeys is { } known)
            _options.ProviderKeys = known.Where(item => !item.Equals(name, StringComparison.OrdinalIgnoreCase)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Show(name, value: null);
    }

    private static string DeletedInPart(SupprocomSecretsException error, string name, string store, string? removedFrom)
    {
        string gone = $"'{name}' is no longer in '{removedFrom}'";
        if (ProviderSession.ChangedNothing(error))
            return $"{gone}, but '{store}' still has it: {error.Message}";
        string unknown = $"{error.Message} It isn't known whether '{name}' was deleted from '{store}'. Look there, or delete it again.";
        return removedFrom is null ? unknown : $"{gone}. {unknown}";
    }

    private static string? StoredName(IEnumerable<string> names, string name) =>
        names.FirstOrDefault(item => item.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Puts a new set of values in place, because readers may be reading the old one.</summary>
    private void Show(string name, string? value)
    {
        var data = new Dictionary<string, string?>(Data, StringComparer.OrdinalIgnoreCase);
        if (value is null)
            data.Remove(name);
        else
            data[name] = value;
        Data = data;
    }

    /// <summary>A process variable replaces a setting of the same name. Other variables aren't copied.</summary>
    private static void ApplyProcessVariables(Dictionary<string, string?> data)
    {
        foreach ((string key, (_, string value)) in ProcessVariables())
        {
            if (data.ContainsKey(key))
                data[key] = value;
        }
    }

    /// <summary>The process variables, by the name of the setting that each one replaces.</summary>
    [GuardBoundary]
    internal static Dictionary<string, (string Name, string Value)> ProcessVariables()
    {
        var variables = new Dictionary<string, (string Name, string Value)>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry item in Environment.GetEnvironmentVariables())
        {
            if (item is { Key: string name, Value: string value })
                variables[SecretDocumentParser.NormalizeConfigurationKey(name)] = (name, value);
        }

        return variables;
    }
}
