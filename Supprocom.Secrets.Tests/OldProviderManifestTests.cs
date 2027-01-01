using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

[TestFixture]
public sealed class OldProviderManifestTests : AppFixture
{
    private const string OldListName = "supprocom-secrets.providers.json";
    private const string InstalledListName = "supprocom-secrets.installed.json";

    private string _appFolder = "";

    [SetUp]
    public void PutTheProgramElsewhere()
    {
        _appFolder = Directory.CreateDirectory(Path.Combine(_root, "bin")).FullName;
        ProviderResolver.AppFolder = () => _appFolder;
    }

    [Test]
    public void AnOldListStopsTheStartWithoutAStore()
    {
        File.WriteAllText(Path.Combine(_appFolder, OldListName), ListJson());
        WriteEnv(withStore: false);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderManifestUnsupported"));
    }

    [Test]
    public void AnOldListStopsTheStartWithAStore()
    {
        File.WriteAllText(Path.Combine(_appFolder, OldListName), ListJson());
        WriteEnv(withStore: true);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderManifestUnsupported"));
    }

    [Test]
    public void AnOldListWithAnythingInItStops([Values] bool withStore)
    {
        File.WriteAllText(Path.Combine(_appFolder, OldListName), "[]");
        WriteEnv(withStore);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderManifestUnsupported"));
    }

    [Test]
    public void TheMessageSaysWhatToDo()
    {
        string path = Path.Combine(_appFolder, OldListName);
        File.WriteAllText(path, ListJson());
        WriteEnv(withStore: false);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderManifestUnsupported"));
        Assert.That(
            exception.Message,
            Is.EqualTo(
                $"'{Path.GetFullPath(path)}' is no longer read. Register the adapter in code with AddSupprocomSecretsProvider, or set InstalledProvidersDirectory if it is installed later. Then delete the file."));
    }

    [Test]
    public void ADanglingOldListLinkStopsTheStart()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Creating a link needs extra rights on Windows.");
        File.CreateSymbolicLink(Path.Combine(_appFolder, OldListName), Path.Combine(_appFolder, "missing.json"));
        WriteEnv(withStore: false);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderManifestUnsupported"));
    }

    [Test]
    public void TheCallStillWorks()
    {
        WriteEnv(withStore: true);

        IConfiguration config = Start(new MyVaultProvider());

        Assert.That(config["Api:Key"], Is.EqualTo("from-vault"));
        Assert.That(config["Port"], Is.EqualTo("25"));
    }

    [Test]
    public void TheInstalledListStillWorks()
    {
        File.WriteAllText(Path.Combine(_appFolder, InstalledListName), ListJson());
        WriteEnv(withStore: true);

        IConfiguration config = Start();

        Assert.That(config["Api:Key"], Is.EqualTo("from-vault"));
        Assert.That(config["Port"], Is.EqualTo("25"));
    }

    [Test]
    public void NoAdapterIsStillAnError()
    {
        WriteEnv(withStore: true);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;

        Assert.That(exception.Code, Is.EqualTo("ProviderAdapterMissing"));
    }

    private void WriteEnv(bool withStore) =>
        File.WriteAllText(
            Env,
            withStore
                ? "SUPPROCOM_SECRET_SOURCE=my-vault://my-app\nPort=25\n"
                : "Port=25\n");

    private static string ListJson() =>
        $$"""
        {
          "version": 1,
          "providers": [
            {
              "scheme": "my-vault",
              "assembly": "{{typeof(MyVaultProvider).Assembly.GetName().Name!}}",
              "providerType": "{{typeof(MyVaultProvider).FullName!}}"
            }
          ]
        }
        """;

    private IConfigurationRoot Start(ISecretStoreProvider? provider = null) => Start(Options(SecretFileProtection.None), provider);

    public sealed class MyVaultProvider : ISecretStoreProvider, ISecretStore
    {
        public string Scheme => "my-vault";

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) =>
            Task.FromResult<ISecretStore>(this);

        public Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>
            {
                ["Api:Key"] = "from-vault"
            });

        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
