using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>An app's own key store may return the same array each time. It stays the store's.</summary>
[TestFixture]
public sealed class OwnKeyStoreTests
{
    private const string Secret = "made-up-password";
    private static readonly byte[] ClearedKey = new byte[32];

    private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    private string _app = "";

    private string Env => Path.Combine(_app, ".env");

    [SetUp]
    public void SetUp() => _app = Directory.CreateTempSubdirectory("supprocom-own-store-").FullName;

    [TearDown]
    public void TearDown() => Directory.Delete(_app, recursive: true);

    [TestCase(".env.template", "Mail__Password=\n")]
    [TestCase(".env", "Mail__Host=mail.test\n")]
    [TestCase(".env", "{ \"Mail\": { \"Host\": \"mail.test\" } }")]
    public async Task EverySaveUsesTheStoresKey(string file, string content)
    {
        File.WriteAllText(Path.Combine(_app, file), content);
        var store = new SameArrayStore([.. _key]);
        await Store(store).LoadAsync();
        await Store(store).SetAsync("Mail:Password", Secret);
        await AssertSavedWithTheKeyAsync(store);

        await Store(store).ReplaceDocumentAsync($"Mail__Password={Secret}\n");
        await AssertSavedWithTheKeyAsync(store);
    }

    [Test]
    public async Task ASaveIntoAnEncryptedFileUsesTheStoresKey()
    {
        File.WriteAllText(Env, "Mail__Host=mail.test\n");
        await Store(new SameArrayStore([.. _key])).LoadAsync();

        // The next process opens the file with the key and then saves.
        var store = new SameArrayStore([.. _key]);
        await Store(store).SetAsync("Mail:Password", Secret);
        await AssertSavedWithTheKeyAsync(store);
    }

    [TestCase("Mail__Password=made-up-password\n")]
    [TestCase("{ \"Mail\": { \"Password\": \"made-up-password\" } }")]
    public async Task AFileUnderAClearedKeyIsReadAndEncryptedAgain(string content)
    {
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt(content, ClearedKey));
        string copy = Path.Combine(_app, ".pre-supprocom-import-old");
        File.WriteAllBytes(copy, SecretFileProtectionCodec.Encrypt("the original", ClearedKey));

        var store = new SameArrayStore([.. _key]);
        TextWriter previous = Console.Error;
        var said = new StringWriter();
        Console.SetError(said);
        try
        {
            Assert.That((await Store(store).LoadAsync())["Mail:Password"], Is.EqualTo(Secret));
        }
        finally
        {
            Console.SetError(previous);
        }

        Assert.That(said.ToString(), Does.Contain(_app).And.Contain("Change the passwords").And.Not.Contain(Secret));
        await AssertSavedWithTheKeyAsync(store);
        Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(copy), _key, copy), Is.EqualTo("the original"));
        foreach (string kept in Directory.GetFiles(_app, ".pre-supprocom-*"))
            Assert.That(() => SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(kept), _key, kept), Throws.Nothing);
    }

    [Test]
    public async Task AFileUnderAClearedKeyCanBeUnprotected()
    {
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt($"Mail__Password={Secret}\n", ClearedKey));
        await Store(new SameArrayStore([.. _key])).UnprotectAsync();
        Assert.That(File.ReadAllText(Env), Is.EqualTo($"Mail__Password={Secret}\n"));
    }

    private async Task AssertSavedWithTheKeyAsync(SameArrayStore store)
    {
        Assert.That(store.Key, Is.EqualTo(_key), "the store's own array");
        Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(Env), _key, Env), Does.Contain(Secret));
        // A restart: the store reads its key again.
        Assert.That((await Store(new SameArrayStore([.. _key])).LoadAsync())["Mail:Password"], Is.EqualTo(Secret));
    }

    private SupprocomSecretFileStore Store(IInstallationKeyStore store) => new(new SupprocomSecretFileOptions
    {
        Directory = _app,
        Protection = SecretFileProtection.InstallationBoundAesGcm,
        Import = SecretFileImport.JsonWithCommentsOnce,
        InstallationKeyStore = store
    });

    private sealed class SameArrayStore(byte[] key) : IInstallationKeyStore
    {
        public byte[] Key { get; } = key;

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Key);

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Key);
    }
}
