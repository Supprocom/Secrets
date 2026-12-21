using System.Reflection;
using System.Text.Json;

namespace Supprocom.Secrets;

internal static class ProviderResolver
{
    public static ISecretStoreProvider Resolve(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders)
    {
        var providers = new List<ISecretStoreProvider>();
        providers.AddRange(options.ProviderAdapters);
        providers.AddRange(manualProviders);

        // The app's own list comes first, then the one the build wrote for the installed adapter packages.
        string ownManifest = options.ProviderManifestPath
            ?? Path.Combine(AppContext.BaseDirectory, "supprocom-secrets.providers.json");
        string installedManifest = Path.Combine(AppContext.BaseDirectory, "supprocom-secrets.installed.json");
        foreach (string manifest in new[] { ownManifest, installedManifest })
        {
            if (File.Exists(manifest))
                providers.AddRange(LoadManifest(manifest));
        }

        ISecretStoreProvider? match = providers.FirstOrDefault(
            provider => provider.Scheme.Equals(source.Scheme, StringComparison.OrdinalIgnoreCase));
        if (match is null)
        {
            throw new SupprocomSecretsException(
                "ProviderAdapterMissing",
                $"The app has no adapter for '{source.Scheme}'. It needs the adapter's package in its build.");
        }

        return match;
    }

    public static string SafeLabel(Uri source) =>
        string.IsNullOrEmpty(source.AbsolutePath) || source.AbsolutePath == "/"
            ? source.Host
            : $"{source.Host}{source.AbsolutePath}";

    private static IReadOnlyList<ISecretStoreProvider> LoadManifest(string path)
    {
        string text;
        try
        {
            text = File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new SupprocomSecretsException(
                "ProviderManifestReadFailed",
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
                version.GetInt32() != 1 ||
                !document.RootElement.TryGetProperty("providers", out JsonElement providerArray) ||
                providerArray.ValueKind != JsonValueKind.Array)
            {
                throw new SupprocomSecretsException(
                    "InvalidProviderManifest",
                    $"Provider manifest '{path}' must declare version 1 and a providers array.");
            }

            var providers = new List<ISecretStoreProvider>();
            var schemes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonElement item in providerArray.EnumerateArray())
            {
                if (!item.TryGetProperty("scheme", out JsonElement schemeElement) ||
                    !item.TryGetProperty("assembly", out JsonElement assemblyElement) ||
                    !item.TryGetProperty("providerType", out JsonElement typeElement) ||
                    schemeElement.ValueKind != JsonValueKind.String ||
                    assemblyElement.ValueKind != JsonValueKind.String ||
                    typeElement.ValueKind != JsonValueKind.String)
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' contains a provider without an assembly and providerType.");
                }

                string assemblyName = assemblyElement.GetString()!;
                string typeName = typeElement.GetString()!;
                string scheme = schemeElement.GetString()!;
                if (string.IsNullOrWhiteSpace(scheme) || !schemes.Add(scheme))
                {
                    throw new SupprocomSecretsException(
                        "InvalidProviderManifest",
                        $"Provider manifest '{path}' contains a duplicate or empty provider scheme.");
                }

                Type? providerType;
                try
                {
                    providerType = Type.GetType($"{typeName}, {assemblyName}", throwOnError: false);
                }
                catch (Exception exception) when (
                    exception is ArgumentException or TypeLoadException or FileLoadException or
                    FileNotFoundException or BadImageFormatException)
                {
                    throw new SupprocomSecretsException(
                        "ProviderAssemblyLoadFailed",
                        $"Provider manifest '{path}' could not load its declared provider assembly.");
                }
                if (providerType is null)
                {
                    try
                    {
                        providerType = Assembly.Load(new AssemblyName(assemblyName))
                            .GetType(typeName, throwOnError: false, ignoreCase: false);
                    }
                    catch (Exception exception) when (
                        exception is FileLoadException or FileNotFoundException or BadImageFormatException or
                        TypeLoadException)
                    {
                        throw new SupprocomSecretsException(
                            "ProviderAssemblyLoadFailed",
                            $"Provider manifest '{path}' could not load its declared provider assembly.");
                    }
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

                providers.Add(provider);
            }

            return providers;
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
}
