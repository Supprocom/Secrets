using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>An app's own key store may return the same array each time. It stays the store's.</summary>
[TestFixture]
[NonParallelizable]
public sealed class OwnKeyStoreTests
{
    private const string Secret = "made-up-password";
    private static readonly byte[] ClearedKey = new byte[32];

    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private readonly Dictionary<string, string?> _variables = [];
    private string _app = "";

    private string Env => Path.Combine(_app, ".env");

    [SetUp]
    public void SetUp()
    {
        _app = Directory.CreateTempSubdirectory("supprocom-own-store-").FullName;
        foreach (string name in new[]
                 {
                     "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT", SecretDocumentParser.SourceKey, InstallationKeys.Variable, InstallationKeys.OtherVariable
                 })
        {
            _variables[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, null);
        }
    }

    [TearDown]
    public void TearDown()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        Directory.Delete(_app, recursive: true);
    }

    [TestCase(".env.template", "Mail__Password=\n")]
    [TestCase(".env", "Mail__Host=mail.test\n")]
    [TestCase(".env", "{ \"Mail\": { \"Host\": \"mail.test\" } }")]
    public async Task EverySaveUsesTheStoresKey(string file, string content)
    {
        File.WriteAllText(Path.Combine(_app, file), content);
        var store = new SameArrayStore([.. _key]);
        Start(store);
        await new SupprocomSecretFileStore(Options(store)).SetAsync("Mail:Password", Secret);
        AssertSavedWithTheKey(store);

        await new SupprocomSecretFileStore(Options(store)).ReplaceDocumentAsync($"Mail__Password={Secret}\n");
        AssertSavedWithTheKey(store);
    }

    [Test]
    public void ALineTypedIntoAnEncryptedFileIsEncryptedWithTheStoresKey()
    {
        File.WriteAllText(Env, "Mail__Host=mail.test\n");
        Start(new SameArrayStore([.. _key]));
        File.AppendAllText(Env, $"Mail__Password={Secret}\n");

        // The next process opens the file with the key and then saves the new line.
        var store = new SameArrayStore([.. _key]);
        Start(store);
        AssertSavedWithTheKey(store);
    }

    [Test]
    public void ValuesUnderAClearedKeyAreReadAndEncryptedAgain()
    {
        File.WriteAllText(Env, $"Mail__Password=\"{EnvValueCipher.Encrypt("Mail:Password", Secret, [.. ClearedKey])}\"\n");
        AssertRepaired();
    }

    [Test]
    public void AFileFrom01UnderAClearedKeyIsReadAndEncryptedAgain()
    {
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt($"Mail__Password={Secret}\n", ClearedKey));
        AssertRepaired();
    }

    [Test]
    public async Task AKeptCopyUnderAClearedKeyIsEncryptedAgain()
    {
        File.WriteAllText(Env, $"Mail__Password={Secret}\n");
        string copy = Path.Combine(_app, ".pre-supprocom-import-old");
        File.WriteAllBytes(copy, SecretFileProtectionCodec.Encrypt("the original", ClearedKey));
        AssertRepaired();

        Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(copy), _key, copy), Is.EqualTo("the original"));
        Assert.That(
            await new SupprocomSecretFileStore(Options(new SameArrayStore([.. _key]))).ReadKeptCopyAsync(Path.GetFileName(copy)), Is.EqualTo("the original"));
    }

    private void AssertRepaired()
    {
        var store = new SameArrayStore([.. _key]);
        SupprocomSecretsOptions options = Options(store);
        Assert.That(new ConfigurationBuilder().AddSupprocomSecrets(options).Build()["Mail:Password"], Is.EqualTo(Secret));
        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "KeyWasNotSecret");
        Assert.That(notice.Message, Does.Contain(_app).And.Contain("Change the passwords").And.Not.Contain(Secret));
        AssertSavedWithTheKey(store);

        options = Options(new SameArrayStore([.. _key]));
        new ConfigurationBuilder().AddSupprocomSecrets(options).Build();
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("KeyWasNotSecret"), "said once");
    }

    private void AssertSavedWithTheKey(SameArrayStore store)
    {
        string text = Encoding.UTF8.GetString(File.ReadAllBytes(Env));
        Assert.That(text, Does.Contain($"encrypted:v1:{EnvValueCipher.KeyId(_key)}:").And.Not.Contain(EnvValueCipher.KeyId(ClearedKey)));
        Assert.That(store.Key, Is.EqualTo(_key), "the store's own array");
        // A restart: the store reads its key again.
        Assert.That(Start(new SameArrayStore([.. _key]))["Mail:Password"], Is.EqualTo(Secret));
    }

    private SupprocomSecretsOptions Options(IInstallationKeyStore store)
    {
        var options = new SupprocomSecretsOptions { EnvironmentName = "Production", OnNotice = _ => { } };
        options.File.Directory = _app;
        options.File.InstallationKeyStore = store;
        options.File.Import = SecretFileImport.JsonWithCommentsOnce;
        return options;
    }

    private IConfiguration Start(SameArrayStore store) => new ConfigurationBuilder().AddSupprocomSecrets(Options(store)).Build();

    private sealed class SameArrayStore(byte[] key) : IInstallationKeyStore
    {
        public byte[] Key { get; } = key;

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Key);

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Key);
    }
}
