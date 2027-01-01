using System.Runtime.Versioning;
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

    [TestCase(false)]
    [TestCase(true)]
    public void ThePackagesOwnKeyStoreRefusesAClearedKey(bool setAsStore)
    {
        string path = Path.Combine(_app, "given.key");
        File.WriteAllBytes(path, _key);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        byte[] before = SecretFileProtectionCodec.Encrypt($"Mail__Password={Secret}\n", ClearedKey);
        File.WriteAllBytes(Env, before);

        var store = new SupprocomSecretFileStore(new SupprocomSecretFileOptions
        {
            Directory = _app,
            Protection = SecretFileProtection.InstallationBoundAesGcm,
            InstallationKeyPath = path,
            InstallationKeyStore = setAsStore ? new FileInstallationKeyStore(path) : null
        });
        foreach (Func<Task> open in new Func<Task>[] { () => store.LoadAsync(), () => store.UnprotectAsync() })
        {
            var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => open())!;
            Assert.That(refused.Code, Is.EqualTo("ProtectedDocumentAuthentication"));
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(before));
    }

    [TestCase(false)]
    [TestCase(true)]
    [Platform(Exclude = "Win", Reason = "Rights of a folder are Linux's here.")]
    [UnsupportedOSPlatform("windows")]
    public async Task WherePlainTextIsRefusedAClearedKeyIsToo(bool clearedKey)
    {
        string line = $"Mail__Password={Secret}\n";
        File.WriteAllBytes(Env, clearedKey ? SecretFileProtectionCodec.Encrypt(line, ClearedKey) : Encoding.UTF8.GetBytes(line));
        UnixFileMode mode = File.GetUnixFileMode(_app);
        File.SetUnixFileMode(_app, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var refused = Assert.CatchAsync(() => Store(new SameArrayStore([.. _key])).LoadAsync())!;
            Assert.That(refused.Message, Does.Contain(_app));
            if (clearedKey)
                Assert.That(refused.Message, Does.Contain("Make its folder writable"));
        }
        finally
        {
            File.SetUnixFileMode(_app, mode);
        }

        // After that, the app starts.
        Assert.That((await Store(new SameArrayStore([.. _key])).LoadAsync())["Mail:Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void AStoreWithoutAKeyIsNamedAsTheReason()
    {
        File.WriteAllText(Env, $"Mail__Password={Secret}\n");
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => Store(new SameArrayStore(null!)).LoadAsync())!;
        Assert.That(refused.Code, Is.EqualTo("InvalidInstallationKey"));
    }

    private async Task AssertSavedWithTheKeyAsync(SameArrayStore store)
    {
        Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(Env), _key, Env), Does.Contain(Secret));
        Assert.That(store.Key, Is.EqualTo(_key), "the store's own array");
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
