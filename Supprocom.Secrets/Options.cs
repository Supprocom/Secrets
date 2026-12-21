namespace Supprocom.Secrets;

public enum SecretFileImport
{
    None,
    JsonWithCommentsOnce
}

public enum SecretFileComposition
{
    Replace,
    Overlay
}

public enum SecretFileRecovery
{
    None,
    QuarantineAndRestoreTemplate
}

public enum SecretFileProtection
{
    None,
    InstallationBoundAesGcm
}

public sealed class SupprocomSecretsOptions
{
    public SupprocomSecretFileOptions File { get; } = new();

    public string? EnvironmentName { get; set; }

    public bool FileOverridesProcessEnvironment { get; set; }

    public string? ProviderManifestPath { get; set; }

    public TimeSpan ProviderLoadTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public CancellationToken StartupCancellationToken { get; set; }

    /// <summary>
    /// Receives one message for each problem that doesn't stop the app. It writes to the standard error stream unless
    /// you pass your own, for example <c>message => logger.LogWarning("{Message}", message)</c>.
    /// </summary>
    public Action<string> Warning { get; set; } = WriteWarning;

    internal static void WriteWarning(string message) => Console.Error.WriteLine($"Supprocom.Secrets: {message}");

    /// <summary>
    /// The names of settings in the environment files that aren't used, because the selected provider has them too.
    /// Filled when the configuration loads.
    /// </summary>
    public IReadOnlyList<string> OverriddenKeys { get; internal set; } = [];

    /// <summary>The names the selected provider had when the configuration loaded.</summary>
    internal IReadOnlySet<string>? ProviderKeys { get; set; }

    public IList<ISecretStoreProvider> ProviderAdapters { get; } = new List<ISecretStoreProvider>();
}

public sealed class SupprocomSecretFileOptions
{
    public string? Directory { get; set; }

    public string ActiveName { get; set; } = ".env";

    public string? DevelopmentName { get; set; }

    public string TemplateName { get; set; } = ".env.template";

    public string DevelopmentTemplateName { get; set; } = ".dev.env.template";

    public string DevelopmentReplacementTemplateName { get; set; } = ".env.development.template";

    public SecretFileImport Import { get; set; } = SecretFileImport.None;

    public SecretFileComposition DevelopmentComposition { get; set; } = SecretFileComposition.Overlay;

    public SecretFileRecovery Recovery { get; set; } = SecretFileRecovery.None;

    public SecretFileProtection Protection
    {
        get => ChosenProtection ?? SecretFileProtection.None;
        set => ChosenProtection = value;
    }

    /// <summary>The app's own choice, or <see langword="null"/> when it made none.</summary>
    internal SecretFileProtection? ChosenProtection { get; set; }

    /// <summary>
    /// Whether the app may start without any environment file. Otherwise a missing file is an error, unless a
    /// provider is selected.
    /// </summary>
    public bool Optional { get; set; }

    /// <summary>How long to wait for another process that is changing the files.</summary>
    public TimeSpan LockTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The pause between two attempts to enter while another process is changing the files.</summary>
    public TimeSpan LockRetryDelay { get; set; } = TimeSpan.FromMilliseconds(20);

    public string? InstallationKeyPath { get; set; }

    public IInstallationKeyStore? InstallationKeyStore { get; set; }
}
