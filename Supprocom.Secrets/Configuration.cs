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
