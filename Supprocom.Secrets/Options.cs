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

    /// <summary>
    /// A folder inside the app's folder, such as <c>SecretProviders</c>, from which an installed app may load an adapter
    /// that it was built without: <c>SecretProviders/azure-keyvault/</c> with the published adapter in it. It's off while
    /// this is <see langword="null"/>. An adapter is code, so whoever can write there controls the app; the folder is
    /// refused when an account other than the app's own or an administrator can.
    /// </summary>
    public string? InstalledProvidersDirectory { get; set; }

    /// <summary>
    /// Whether the app may start although secrets are disabled in the provider's store, as in a vault that keeps old ones.
    /// Each start then names them in <see cref="OnNotice"/>. Without this, one disabled secret stops the start.
    /// </summary>
    public bool AllowDisabledProviderSecrets { get; set; }

    /// <summary>
    /// Whether a successful <c>SaveSecretAsync</c> into a store also removes that setting's line from the settings file.
    /// The default is <see langword="false"/>: the line stays, unused while the store is selected. Without the line there
    /// is no old value to go back to when the store is taken out of use. The setting
    /// <c>SUPPROCOM_REMOVE_OVERRIDDEN_LINE_ON_SAVE</c>, <c>true</c> or <c>false</c>, goes before this.
    /// </summary>
    public bool RemoveOverriddenLineOnSave { get; set; }

    public TimeSpan ProviderLoadTimeout { get; set; } = TimeSpan.FromSeconds(30);

    public CancellationToken StartupCancellationToken { get; set; }

    private readonly List<SupprocomSecretsNotice> _notices = [];

    /// <summary>
    /// Receives each notice once: a file was encrypted, imported or reset, a key was created or couldn't be moved, or the
    /// provider has the same settings as the file. It writes to the standard error stream unless you replace it.
    /// </summary>
    public Action<SupprocomSecretsNotice> OnNotice { get; set; } = SupprocomSecretsNotice.Write;

    /// <summary>Every notice so far, for an app that shows or logs them after it has started.</summary>
    public IReadOnlyList<SupprocomSecretsNotice> Notices
    {
        get
        {
            lock (_notices)
                return [.. _notices];
        }
    }

    internal void Notify(SupprocomSecretsNotice notice) => Say(notice, again: false);

    /// <summary>Says a notice although it was said before, because it happened again.</summary>
    internal void NotifyAgain(SupprocomSecretsNotice notice) => Say(notice, again: true);

    private void Say(SupprocomSecretsNotice notice, bool again)
    {
        lock (_notices)
        {
            if (!again && _notices.Any(known => known.Code == notice.Code && known.Message == notice.Message))
                return;
            _notices.Add(notice);
        }

        OnNotice(notice);
    }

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

    /// <summary>
    /// Whether the values are encrypted. Without a choice they are, except that in the Development environment a plain
    /// file stays plain. <see cref="SecretFileProtection.None"/> keeps, or makes, a plain file in every environment.
    /// </summary>
    public SecretFileProtection? Protection { get; set; }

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
