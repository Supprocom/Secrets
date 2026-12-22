using System.Reflection;
using System.Text.Json;
using UnnecessaryGuardGuard;

namespace Supprocom.Secrets;

internal static class ProviderResolver
{
    internal const string InstalledManifestName = "supprocom-secrets.installed.json";
    private const int ManifestVersion = 1;

    public static ISecretStoreProvider Resolve(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders)
    {
        // First what the app registers in code, then its own list, then the list the build wrote for the installed
        // adapter packages, and last the folder for adapters that were added after the build.
        string ownManifest = options.ProviderManifestPath
            ?? Path.Combine(AppContext.BaseDirectory, "supprocom-secrets.providers.json");
        return options.ProviderAdapters.Concat(manualProviders).FirstOrDefault(provider =>
                provider.Scheme.Equals(source.Scheme, StringComparison.OrdinalIgnoreCase))
            ?? LoadFromManifest(ownManifest, source.Scheme, LoadFromApp)
            ?? LoadFromManifest(Path.Combine(AppContext.BaseDirectory, InstalledManifestName), source.Scheme, LoadFromApp)
            ?? InstalledProviders.Load(options.InstalledProvidersDirectory, source.Scheme)
            ?? throw new SupprocomSecretsException(
                "ProviderAdapterMissing",
                $"The app has no adapter for '{source.Scheme}'. It needs the adapter's package in its build.");
    }

    private static Assembly LoadFromApp(string name) => Assembly.Load(new AssemblyName(name));

    public static string SafeLabel(Uri source) =>
        string.IsNullOrEmpty(source.AbsolutePath) || source.AbsolutePath == "/"
            ? source.Host
            : $"{source.Host}{source.AbsolutePath}";

    /// <summary>Creates the adapter that a list names for a scheme; no other adapter in the list is loaded.</summary>
    [GuardBoundary]
    internal static ISecretStoreProvider? LoadFromManifest(string path, string wantedScheme, Func<string, Assembly> load)
    {
        if (!File.Exists(path))
            return null;

        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                SecretFileRuntime.CodeOf("ProviderManifestReadFailed", exception),
                $"Unable to read provider manifest '{path}'.",
                exception);
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                text,
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = true,
                    CommentHandling = JsonCommentHandling.Skip
                });
            if (!document.RootElement.TryGetProperty("version", out JsonElement version) ||
                version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out int number) ||
                number != ManifestVersion ||
                !document.RootElement.TryGetProperty("providers", out JsonElement providerArray) ||
                providerArray.ValueKind != JsonValueKind.Array)
            {
                throw new SupprocomSecretsException(
                    "InvalidProviderManifest",
                    $"Provider manifest '{path}' must declare version 1 and a providers array.");
            }

            ISecretStoreProvider? match = null;
            var schemes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonElement item in providerArray.EnumerateArray())
            {
                if (StringOf(item, "scheme") is not { } scheme ||
                    StringOf(item, "assembly") is not { } assemblyName ||
                    StringOf(item, "providerType") is not { } typeName)
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' contains a provider without an assembly and providerType.");
                }

                if (string.IsNullOrWhiteSpace(scheme) || !schemes.Add(scheme))
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' contains a duplicate or empty provider scheme.");
                }

                if (!scheme.Equals(wantedScheme, StringComparison.OrdinalIgnoreCase))
                    continue;

                Type? providerType;
                try
                {
                    // UGG override: UGG4001
                    // Why: The provider list names its types as text, so they can only be found while the app runs.
                    providerType = load(assemblyName).GetType(typeName, throwOnError: false, ignoreCase: false);
                }
                catch (Exception exception) when (
                    exception is ArgumentException or TypeLoadException or FileLoadException or
                    FileNotFoundException or BadImageFormatException or InvalidOperationException)
                {
                    throw new SupprocomSecretsException(
                        "ProviderAssemblyLoadFailed",
                        $"Provider manifest '{path}' could not load its declared provider assembly.");
                }

                if (providerType is null || !typeof(ISecretStoreProvider).IsAssignableFrom(providerType))
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' names a type that is not an ISecretStoreProvider.");
                }

                ISecretStoreProvider provider;
                try
                {
                    // UGG override: UGG4001
                    // Why: The provider list names its types as text, so they can only be found while the app runs.
                    if (Activator.CreateInstance(providerType) is not ISecretStoreProvider instance)
                    {
                        throw new SupprocomSecretsException(
                            "ProviderInstantiationFailed",
                            $"Provider manifest '{path}' names a provider that cannot be constructed.");
                    }

                    provider = instance;
                }
                catch (SupprocomSecretsException)
                {
                    throw;
                }
                catch (Exception exception) when (
                    exception is MissingMethodException or MemberAccessException or TargetInvocationException or
                    InvalidOperationException or TypeLoadException)
                {
                    throw new SupprocomSecretsException(
                        "ProviderInstantiationFailed",
                        $"Provider manifest '{path}' names a provider that cannot be constructed.");
                }

                if (!provider.Scheme.Equals(scheme, StringComparison.OrdinalIgnoreCase))
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' declares scheme '{scheme}' for a provider with a different stable scheme.");
                }

                match = provider;
            }

            return match;
        }
        catch (SupprocomSecretsException)
        {
            throw;
        }
        catch (JsonException)
        {
            throw new SupprocomSecretsException(
                "InvalidProviderManifest",
                $"Provider manifest '{path}' is not valid JSON.");
        }
        catch (Exception exception) when (
            exception is InvalidOperationException or FormatException or OverflowException or ArgumentException)
        {
            throw new SupprocomSecretsException(
                "InvalidProviderManifest",
                $"Provider manifest '{path}' has an invalid JSON shape or version.");
        }
    }

    /// <summary>The text of a property; <see langword="null"/> when it is missing or not a string.</summary>
    [GuardBoundary]
    private static string? StringOf(JsonElement item, string name) =>
        item.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
