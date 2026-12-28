using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

[TestFixture]
[NonParallelizable]
public sealed class ChangeKeyCoreTests
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly Regex EncryptedValuePattern = new(@"encrypted:v1:([0-9a-f]{8}):[A-Za-z0-9+/=]+", RegexOptions.Compiled);

    private readonly Dictionary<string, string?> _variables = [];
    private string _root = "";
    private string _app = "";
    private string _data = "";
    private string[] _previousContainerMarkers = [];
    private Func<string>? _previousDataFolder;

    private string Env => Path.Combine(_app, ".env");

    private string DevEnv => Path.Combine(_app, ".dev.env");

    private string KeyDirectory => Path.Combine(_data, "Supprocom.Secrets", "keys");

    [SetUp]
    public void SetUp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-changekey-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _data = Path.Combine(_root, "data");
        _previousContainerMarkers = InstallationKeys.ContainerMarkers;
        InstallationKeys.ContainerMarkers = [];
        Variable("XDG_DATA_HOME", _data);
        if (OperatingSystem.IsWindows())
        {
            _previousDataFolder = InstallationKeys.DataFolder;
            InstallationKeys.DataFolder = () => _data;
        }

        foreach (string name in new[]
                 {
                     "ASPNETCORE_ENVIRONMENT",
                     "DOTNET_ENVIRONMENT",
                     "DOTNET_RUNNING_IN_CONTAINER",
                     "KUBERNETES_SERVICE_HOST",
                     "STATE_DIRECTORY",
                     SecretDocumentParser.SourceKey,
                     InstallationKeys.Variable,
                     InstallationKeys.OtherVariable
                 })
        {
            Variable(name, null);
        }
    }

    [TearDown]
    public void TearDown()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        InstallationKeys.ContainerMarkers = _previousContainerMarkers;
        if (_previousDataFolder is not null)
        {
            InstallationKeys.DataFolder = _previousDataFolder;
            _previousDataFolder = null;
        }

        Directory.Delete(_root, recursive: true);
    }

    [Test]
    public async Task EveryValueReadsAfterAChange()
    {
        (SupprocomSecretsOptions options, string oldId, byte[] oldKey, string envBeforeSkeleton, string bakPath, byte[] bakBefore) =
            SetupEncryptedEnvironment();

        string keptPath = Path.Combine(_app, ".pre-supprocom-import-test");
        File.WriteAllBytes(keptPath, SecretFileProtectionCodec.Encrypt("kept=original-text\n", oldKey));

        var store = new SupprocomSecretFileStore(options);
        await store.ChangeKeyAsync();

        string envAfterText = StrictUtf8.GetString(File.ReadAllBytes(Env));
        string devAfterText = StrictUtf8.GetString(File.ReadAllBytes(DevEnv));
        string[] envIds = KeyIds(envAfterText);
        string[] devIds = KeyIds(devAfterText);
        Assert.That(envIds, Has.Length.EqualTo(4));
        Assert.That(devIds, Has.Length.EqualTo(1));

        string newId = envIds[0];
        Assert.That(newId, Is.Not.EqualTo(oldId));
        Assert.That(envIds.Concat(devIds), Has.All.EqualTo(newId));
        Assert.That(Skeleton(envAfterText), Is.EqualTo(envBeforeSkeleton));

        byte[] newKey = File.ReadAllBytes(Path.Combine(KeyDirectory, $"{newId}.key"));
        Assert.That(EnvValueCipher.Decrypt("OLD", EncryptedValues(envAfterText)[2], newKey), Is.EqualTo("old-secret"));

        IConfiguration after = Start(options);
        Assert.That(after["A"], Is.EqualTo("one"));
        Assert.That(after["B"], Is.EqualTo("two"));
        Assert.That(after["C"], Is.EqualTo("three"));
        Assert.That(after["D"], Is.EqualTo("four"));
        Assert.That(File.ReadAllBytes(bakPath), Is.EqualTo(bakBefore));
        Assert.That(await store.ReadKeptCopyAsync(".pre-supprocom-import-test"), Is.EqualTo("kept=original-text\n"));
    }

    [Test]
    public async Task AfterAChangeNewValuesUseTheNewKey()
    {
        (SupprocomSecretsOptions options, string oldId, _, _, _, _) = SetupEncryptedEnvironment();
        var store = new SupprocomSecretFileStore(options);
        await store.ChangeKeyAsync();

        string newId = KeyIdFor(StrictUtf8.GetString(File.ReadAllBytes(Env)), "A");
        Assert.That(newId, Is.Not.EqualTo(oldId));

        File.AppendAllText(Env, "Typed=typed-val\n");
        IConfiguration afterTyped = Start(options);
        Assert.That(afterTyped["Typed"], Is.EqualTo("typed-val"));

        await store.SetAsync("Saved", "saved-val");

        string envAfterText = StrictUtf8.GetString(File.ReadAllBytes(Env));
        Assert.That(KeyIdFor(envAfterText, "Typed"), Is.EqualTo(newId));
        Assert.That(KeyIdFor(envAfterText, "Saved"), Is.EqualTo(newId));

        IConfiguration afterSaved = Start(options);
        Assert.That(afterSaved["Typed"], Is.EqualTo("typed-val"));
        Assert.That(afterSaved["Saved"], Is.EqualTo("saved-val"));
    }

    [Test]
    public async Task WithoutAnEncryptedValueNoOldKeyIsUsedAgain()
    {
        byte[] firstKey = await FileInstallationKeyStore.CreateInDirectoryAsync(KeyDirectory, CancellationToken.None);
        byte[] secondKey = await FileInstallationKeyStore.CreateInDirectoryAsync(KeyDirectory, CancellationToken.None);
        string firstId = EnvValueCipher.KeyId(firstKey);
        string secondId = EnvValueCipher.KeyId(secondKey);
        Assert.That(Directory.GetFiles(KeyDirectory, "*.key"), Has.Length.EqualTo(2));

        File.WriteAllText(Env, "Port=25\n");
        var options = Options(protection: SecretFileProtection.InstallationBoundAesGcm);
        Assert.That(Start(options)["Port"], Is.EqualTo("25"));

        Assert.That(Directory.GetFiles(KeyDirectory, "*.key"), Has.Length.EqualTo(3));
        string portKeyId = KeyIdFor(StrictUtf8.GetString(File.ReadAllBytes(Env)), "Port");
        Assert.That(portKeyId, Is.Not.EqualTo(firstId).And.Not.EqualTo(secondId));
    }

    [Test]
    public async Task TheOldKeyIsNotNeededAfterwards()
    {
        File.WriteAllText(Env, "A=one\nB=two\n");
        var options = Options(protection: SecretFileProtection.InstallationBoundAesGcm);
        Start(options);

        string oldKeyPath = Directory.GetFiles(KeyDirectory, "*.key").Single();
        byte[] envBefore = File.ReadAllBytes(Env);

        await new SupprocomSecretFileStore(options).ChangeKeyAsync();

        string movedKeyPath = Path.Combine(_root, Path.GetFileName(oldKeyPath));
        File.Move(oldKeyPath, movedKeyPath);

        IConfiguration after = Start(options);
        Assert.That(after["A"], Is.EqualTo("one"));
        Assert.That(after["B"], Is.EqualTo("two"));

        string copyDir = Directory.CreateDirectory(Path.Combine(_root, "old-copy")).FullName;
        File.WriteAllBytes(Path.Combine(copyDir, ".env"), envBefore);
        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(
            () => Start(Options(directory: copyDir, protection: SecretFileProtection.InstallationBoundAesGcm)))!;
        Assert.That(exception.Code, Is.EqualTo("InstallationKeyUnavailable"));
    }

    [Test]
    public async Task APlainFileStaysPlain()
    {
        string dirA = Directory.CreateDirectory(Path.Combine(_root, "plain-none")).FullName;
        string envA = Path.Combine(dirA, ".env");
        byte[] beforeA = StrictUtf8.GetBytes("A=one\n");
        File.WriteAllBytes(envA, beforeA);

        var optionsA = Options(directory: dirA, protection: SecretFileProtection.None);
        await new SupprocomSecretFileStore(optionsA).ChangeKeyAsync();

        Assert.That(File.ReadAllBytes(envA), Is.EqualTo(beforeA));
        Assert.That(KeyFiles(), Is.Empty);
        Assert.That(optionsA.Notices, Is.Empty);

        string dirB = Directory.CreateDirectory(Path.Combine(_root, "plain-dev")).FullName;
        string envB = Path.Combine(dirB, ".env");
        byte[] beforeB = StrictUtf8.GetBytes("A=one\n");
        File.WriteAllBytes(envB, beforeB);

        var optionsB = Options(directory: dirB, environmentName: "Development", protection: null);
        await new SupprocomSecretFileStore(optionsB).ChangeKeyAsync();

        Assert.That(File.ReadAllBytes(envB), Is.EqualTo(beforeB));
        Assert.That(KeyFiles(), Is.Empty);
        Assert.That(optionsB.Notices, Is.Empty);
    }

    [Test]
    public async Task TheNoticeNamesBothKeys()
    {
        (_, string oldId, byte[] oldKey, _, _, _) = SetupEncryptedEnvironment();
        File.WriteAllBytes(
            Path.Combine(_app, ".pre-supprocom-import-good"),
            SecretFileProtectionCodec.Encrypt("kept=good\n", oldKey));

        var firstOptions = Options(environmentName: "Development", protection: SecretFileProtection.InstallationBoundAesGcm);
        await new SupprocomSecretFileStore(firstOptions).ChangeKeyAsync();

        string newId = KeyIdFor(StrictUtf8.GetString(File.ReadAllBytes(Env)), "A");
        string oldPath = Path.Combine(KeyDirectory, $"{oldId}.key");
        string newPath = Path.Combine(KeyDirectory, $"{newId}.key");
        string expectedFirst =
            $"The key is now '{newPath}'. The old one, '{oldPath}', still opens old copies of the settings, so keep it as long as a backup needs it. If it has leaked, change the passwords too.";

        SupprocomSecretsNotice firstNotice = firstOptions.Notices.Single(item => item.Code == "KeyChanged");
        Assert.That(firstNotice.Message, Is.EqualTo(expectedFirst));

        string badPath = Path.Combine(_app, ".pre-supprocom-import-bad");
        byte[] badBefore = SecretFileProtectionCodec.Encrypt("kept=bad\n", RandomNumberGenerator.GetBytes(FileInstallationKeyStore.KeySize));
        File.WriteAllBytes(badPath, badBefore);

        var secondOptions = Options(environmentName: "Development", protection: SecretFileProtection.InstallationBoundAesGcm);
        await new SupprocomSecretFileStore(secondOptions).ChangeKeyAsync();

        string secondNewId = KeyIdFor(StrictUtf8.GetString(File.ReadAllBytes(Env)), "A");
        Assert.That(secondNewId, Is.Not.EqualTo(newId));
        string secondNewPath = Path.Combine(KeyDirectory, $"{secondNewId}.key");
        string expectedSecondBase =
            $"The key is now '{secondNewPath}'. The old one, '{newPath}', still opens old copies of the settings, so keep it as long as a backup needs it. If it has leaked, change the passwords too.";

        SupprocomSecretsNotice secondNotice = secondOptions.Notices.Single(item => item.Code == "KeyChanged");
        Assert.That(secondNotice.Message, Does.Contain(expectedSecondBase).And.Contain($"'{badPath}' couldn't be opened and is unchanged."));
        Assert.That(File.ReadAllBytes(badPath), Is.EqualTo(badBefore));
    }

    [Test]
    public void AValueInUseThatCannotBeOpenedStopsFirst()
    {
        File.WriteAllText(Env, "A=one\nB=two\n");
        var options = Options(protection: SecretFileProtection.InstallationBoundAesGcm);
        Start(options);

        string envText = StrictUtf8.GetString(File.ReadAllBytes(Env));
        string oldId = KeyIdFor(envText, "A");
        string missingId = oldId == "deadbeef" ? "cafebabe" : "deadbeef";
        string tampered = Regex.Replace(
            envText,
            @"^(B=""?encrypted:v1:)[0-9a-f]{8}(:[A-Za-z0-9+/=]+""?)",
            $"${{1}}{missingId}${{2}}",
            RegexOptions.Multiline);
        Assert.That(tampered, Is.Not.EqualTo(envText));
        Assert.That(KeyIdFor(tampered, "B"), Is.EqualTo(missingId));
        File.WriteAllBytes(Env, StrictUtf8.GetBytes(tampered));

        byte[] envBefore = File.ReadAllBytes(Env);
        string[] keysBefore = KeyFiles();

        SupprocomSecretsException exception = Assert.ThrowsAsync<SupprocomSecretsException>(
            () => new SupprocomSecretFileStore(options).ChangeKeyAsync())!;
        Assert.That(exception.Code, Is.AnyOf("InstallationKeyUnavailable", "ValueKeyUnavailable"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(envBefore));
        Assert.That(KeyFiles(), Is.EquivalentTo(keysBefore));
    }

    [Test]
    public void WithoutAFileNothingIsCreated()
    {
        var options = Options(protection: SecretFileProtection.InstallationBoundAesGcm);
        SupprocomSecretsException exception = Assert.ThrowsAsync<SupprocomSecretsException>(
            () => new SupprocomSecretFileStore(options).ChangeKeyAsync())!;

        Assert.That(exception.Code, Is.EqualTo("EnvFileMissing"));
        Assert.That(File.Exists(Env), Is.False);
        Assert.That(File.Exists(Path.Combine(_app, FileLock.Name)), Is.False);
        Assert.That(Directory.GetFileSystemEntries(_app), Is.Empty);
        Assert.That(KeyFiles(), Is.Empty);
    }

    [Test]
    public void ABadSecondVariableStopsTheStart()
    {
        File.WriteAllText(Env, "A=one\n");
        Start(Options(protection: SecretFileProtection.InstallationBoundAesGcm));
        byte[] envBefore = File.ReadAllBytes(Env);

        Variable(InstallationKeys.OtherVariable, "abc");

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(
            () => Start(Options(protection: SecretFileProtection.InstallationBoundAesGcm)))!;
        Assert.That(exception.Code, Is.EqualTo("InvalidInstallationKeyVariable"));
        Assert.That(exception.Message, Does.Contain("SUPPROCOM_SECRETS_OTHER_KEY"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(envBefore));
    }

    private (SupprocomSecretsOptions Options, string OldId, byte[] OldKey, string EnvBeforeSkeleton, string BakPath, byte[] BakBefore)
        SetupEncryptedEnvironment()
    {
        File.WriteAllBytes(Env, StrictUtf8.GetBytes("# kept comment\r\nA=one\r\nB=two\n#OLD=old-secret\r\nC=three\n"));
        var options = Options(environmentName: "Development", protection: SecretFileProtection.InstallationBoundAesGcm);
        Start(options);

        string oldKeyPath = Directory.GetFiles(KeyDirectory, "*.key").Single();
        byte[] oldKey = File.ReadAllBytes(oldKeyPath);
        string oldId = EnvValueCipher.KeyId(oldKey);

        string[] lines = StrictUtf8.GetString(File.ReadAllBytes(Env)).Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        Assert.That(lines, Has.Length.EqualTo(6));
        string mixedEncrypted = $"{lines[0]}\r\n{lines[1]}\r\n{lines[2]}\n{lines[3]}\r\n{lines[4]}\n";
        File.WriteAllBytes(Env, StrictUtf8.GetBytes(mixedEncrypted));

        File.WriteAllBytes(DevEnv, StrictUtf8.GetBytes($"D=\"{EnvValueCipher.Encrypt("D", "four", oldKey)}\"\n"));

        string bakPath = Path.Combine(_app, ".env.bak");
        byte[] bakBefore = StrictUtf8.GetBytes($"A=\"{EnvValueCipher.Encrypt("A", "bak-value", oldKey)}\"\n");
        File.WriteAllBytes(bakPath, bakBefore);

        IConfiguration before = Start(options);
        Assert.That(before["A"], Is.EqualTo("one"));
        Assert.That(before["B"], Is.EqualTo("two"));
        Assert.That(before["C"], Is.EqualTo("three"));
        Assert.That(before["D"], Is.EqualTo("four"));

        string envBeforeSkeleton = Skeleton(StrictUtf8.GetString(File.ReadAllBytes(Env)));
        Assert.That(envBeforeSkeleton, Does.Contain("# kept comment\r\n").And.Contain("#OLD=").And.Contain("\r\n"));
        Assert.That(Regex.IsMatch(envBeforeSkeleton, @"(?<!\r)\n"), Is.True);
        Assert.That(KeyIds(StrictUtf8.GetString(File.ReadAllBytes(Env))), Has.Length.EqualTo(4).And.All.EqualTo(oldId));
        Assert.That(KeyIds(StrictUtf8.GetString(File.ReadAllBytes(DevEnv))), Has.Length.EqualTo(1).And.All.EqualTo(oldId));

        return (options, oldId, oldKey, envBeforeSkeleton, bakPath, bakBefore);
    }

    private string[] KeyFiles() =>
        Directory.Exists(_root) ? Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories) : [];

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private SupprocomSecretsOptions Options(
        string? directory = null,
        string? environmentName = null,
        SecretFileProtection? protection = null)
    {
        var options = new SupprocomSecretsOptions
        {
            EnvironmentName = environmentName,
            OnNotice = _ => { }
        };
        options.File.Directory = directory ?? _app;
        options.File.Protection = protection;
        return options;
    }

    private IConfiguration Start(SupprocomSecretsOptions? options = null) =>
        new ConfigurationBuilder()
            .AddSupprocomSecrets(options ?? Options())
            .Build();

    private static string Skeleton(string text) =>
        EncryptedValuePattern.Replace(text, "encrypted:v1:<id>:<payload>");

    private static string[] EncryptedValues(string text) =>
        [.. EncryptedValuePattern.Matches(text).Select(match => match.Value)];

    private static string[] KeyIds(string text) =>
        [.. EncryptedValuePattern.Matches(text).Select(match => match.Groups[1].Value)];

    private static string KeyIdFor(string text, string name)
    {
        Match match = Regex.Match(
            text,
            $@"^{Regex.Escape(name)}=""?encrypted:v1:([0-9a-f]{{8}}):[A-Za-z0-9+/=]+""?",
            RegexOptions.Multiline);
        Assert.That(match.Success, Is.True, $"Expected an encrypted value for '{name}'.");
        return match.Groups[1].Value;
    }
}
