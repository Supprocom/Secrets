using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using UnnecessaryGuardGuard;

namespace Supprocom.Secrets;

internal static class ProviderResolver
{
    internal const string InstalledManifestName = "supprocom-secrets.installed.json";
    internal const string OldManifestName = "supprocom-secrets.providers.json";
    private const int ManifestVersion = 1;

    /// <summary>The app's folder. The tests replace it.</summary>
    internal static Func<string> AppFolder { get; set; } = () => AppContext.BaseDirectory;

    internal static void RejectOldManifest()
    {
        string path = Path.GetFullPath(Path.Combine(AppFolder(), OldManifestName));
        if (File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null)
        {
            throw new SupprocomSecretsException(
                "ProviderManifestUnsupported",
                $"'{path}' is no longer read. Register the adapter in code with AddSupprocomSecretsProvider, or set InstalledProvidersDirectory if it is installed later. Then delete the file.");
        }
    }

    public static ISecretStoreProvider Resolve(
        Uri source,
        SupprocomSecretsOptions options,
        IReadOnlyList<ISecretStoreProvider> manualProviders)
    {
        // First what the app registers in code, then the list the build wrote for the installed adapter packages, and
        // last the folder for adapters that were added after the build.
        return manualProviders.FirstOrDefault(provider =>
                provider.Scheme.Equals(source.Scheme, StringComparison.OrdinalIgnoreCase))
            ?? LoadFromManifest(Path.Combine(AppFolder(), InstalledManifestName), source.Scheme, LoadFromApp)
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

        var entries = new List<(string Scheme, string Assembly, string Type)>();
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
                throw Invalid("must declare version 1 and a providers array.");
            }

            var schemes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (JsonElement item in providerArray.EnumerateArray())
            {
                if (StringOf(item, "scheme") is not { } scheme ||
                    StringOf(item, "assembly") is not { } assemblyName ||
                    StringOf(item, "providerType") is not { } typeName)
                {
                    throw Invalid("contains a provider without an assembly and providerType.");
                }

                if (string.IsNullOrWhiteSpace(scheme) || !schemes.Add(scheme))
                    throw Invalid("contains a duplicate or empty provider scheme.");
                entries.Add((scheme, assemblyName, typeName));
            }
        }
        catch (JsonException)
        {
            throw Invalid("is not valid JSON.");
        }
        // The errors thrown above are InvalidOperationExceptions too, and they pass as they are.
        catch (Exception exception) when (
            exception is (InvalidOperationException and not SupprocomSecretsException) or
            FormatException or OverflowException or ArgumentException)
        {
            throw Invalid("has an invalid JSON shape or version.");
        }

        if (entries.Find(entry => entry.Scheme.Equals(wantedScheme, StringComparison.OrdinalIgnoreCase))
            is not ({ } declaredScheme, { } declaredAssembly, { } declaredType))
        {
            return null;
        }

        Type? providerType;
        try
        {
            // UGG override: UGG4001
            // Why: The provider list names its types as text, so they can only be found while the app runs.
            providerType = load(declaredAssembly).GetType(declaredType, throwOnError: false, ignoreCase: false);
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
            throw Invalid("names a type that is not an ISecretStoreProvider.");

        ISecretStoreProvider provider;
        try
        {
            // UGG override: UGG4001
            // Why: The provider list names its types as text, so they can only be found while the app runs.
            provider = (ISecretStoreProvider)(Activator.CreateInstance(providerType) ??
                throw new UnreachableException("A class that is an ISecretStoreProvider has instances that aren't null."));
        }
        catch (Exception exception) when (
            exception is MissingMethodException or MemberAccessException or TargetInvocationException or
            InvalidOperationException or TypeLoadException)
        {
            throw new SupprocomSecretsException(
                "ProviderInstantiationFailed",
                $"Provider manifest '{path}' names a provider that cannot be constructed.");
        }

        return provider.Scheme.Equals(declaredScheme, StringComparison.OrdinalIgnoreCase)
            ? provider
            : throw Invalid($"declares scheme '{declaredScheme}' for a provider with a different stable scheme.");

        SupprocomSecretsException Invalid(string reason) => new("InvalidProviderManifest", $"Provider manifest '{path}' {reason}");
    }

    /// <summary>The text of a property; <see langword="null"/> when it is missing or not a string.</summary>
    [GuardBoundary]
    private static string? StringOf(JsonElement item, string name) =>
        item.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
