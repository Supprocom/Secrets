using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>A key change loses no key and isn't stopped halfway.</summary>
[TestFixture]
[NonParallelizable]
public sealed class ChangeKeyDamageTests
{
    private readonly Dictionary<string, string?> _variables = [];
    private string _root = "";
    private string _app = "";

    private string Env => Path.Combine(_app, ".env");

    private string DevEnv => Path.Combine(_app, ".dev.env");

    private string KeyPath => Path.Combine(_root, "mounted", "app.key");

    [SetUp]
    public void SetUp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-changekey-damage-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        Directory.CreateDirectory(Path.Combine(_root, "mounted"));
        InstallationKeys.ContainerMarkers = [];
        Variable("XDG_DATA_HOME", Path.Combine(_root, "data"));
        foreach (string name in new[]
                 {
                     "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT", "DOTNET_RUNNING_IN_CONTAINER", "KUBERNETES_SERVICE_HOST",
                     "STATE_DIRECTORY", SecretDocumentParser.SourceKey, InstallationKeys.Variable, InstallationKeys.OtherVariable
                 })
            Variable(name, null);
    }

    [TearDown]
    public void TearDown()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        InstallationKeys.ContainerMarkers = ["/.dockerenv", "/run/.containerenv"];
        Directory.Delete(_root, recursive: true);
    }

    [TestCase(".env", false)]
    [TestCase(".env", true)]
    [TestCase(".dev.env", false)]
    [TestCase(".dev.env", true)]
    public async Task ADamagedCommentDoesNotStopAKeyChange(string damaged, bool keyPath)
    {
        File.WriteAllText(Env, "A=one\n");
        File.WriteAllText(DevEnv, "B=two\n");
        SupprocomSecretsOptions options = Options(keyPath);
        Start(options);
        string id = EnvValueCipher.KeyIdOf("A", File.ReadAllText(Env).Split('"')[1]);
        byte[] key = File.ReadAllBytes(keyPath ? KeyPath : Directory.GetFiles(Path.Combine(_root, "data"), $"{id}.key", SearchOption.AllDirectories).Single());

        string encrypted = EnvValueCipher.Encrypt("OLD", "old", key);
        string tampered = encrypted[..^6] + (encrypted[^6] == 'A' ? 'B' : 'A') + encrypted[^5..];
        string comment = $"#OLD=\"{tampered}\"\n";
        File.AppendAllText(Path.Combine(_app, damaged), comment);

        string? failure = null;
        try
        {
            await new SupprocomSecretFileStore(options).ChangeKeyAsync();
        }
        catch (SupprocomSecretsException exception)
        {
            failure = exception.Code;
        }

        string oldId = EnvValueCipher.KeyId(key);
        string state =
            $".env under the old key: {File.ReadAllText(Env).Contains($"A=\"encrypted:v1:{oldId}:")}, " +
            $".dev.env under the old key: {File.ReadAllText(DevEnv).Contains($"B=\"encrypted:v1:{oldId}:")}, " +
            $"keys: {Directory.GetFiles(_root, "*.key*", SearchOption.AllDirectories).Length}, start afterwards: {StartOrCode()}";
        Assert.That(failure, Is.Null, state);
        Assert.That(File.ReadAllText(Path.Combine(_app, damaged)), Does.Contain(comment));
        IConfiguration after = Start(Options(keyPath));
        Assert.That(after["A"] + after["B"], Is.EqualTo("onetwo"));

        string StartOrCode()
        {
            try
            {
                IConfiguration values = Start(Options(keyPath));
                return $"{values["A"]},{values["B"]}";
            }
            catch (SupprocomSecretsException exception)
            {
                return exception.Code;
            }
        }
    }

    [Test]
    public async Task AKeyChangeKeepsTheKeyThatItReplaces()
    {
        byte[] first = RandomNumberGenerator.GetBytes(32);
        byte[] second = RandomNumberGenerator.GetBytes(32);
        // The path holds the first key, and the file still uses the second, which lies beside it.
        File.WriteAllBytes(KeyPath, first);
        File.WriteAllBytes($"{KeyPath}.{EnvValueCipher.KeyId(second)}", second);
        File.WriteAllText(Env, $"A=\"{EnvValueCipher.Encrypt("A", "one", second)}\"\n");

        await new SupprocomSecretFileStore(Options(keyPath: true)).ChangeKeyAsync();

        byte[][] keys = [.. Directory.GetFiles(Path.Combine(_root, "mounted")).Select(File.ReadAllBytes)];
        Assert.That(keys, Has.Some.EqualTo(second), "the key that the file used");
        Assert.That(keys, Has.Some.EqualTo(first), "the key that was at the path");
        Assert.That(Start(Options(keyPath: true))["A"], Is.EqualTo("one"));
    }

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private SupprocomSecretsOptions Options(bool keyPath)
    {
        var options = new SupprocomSecretsOptions { EnvironmentName = "Development", OnNotice = _ => { } };
        options.File.Directory = _app;
        options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
        options.File.InstallationKeyPath = keyPath ? KeyPath : null;
        return options;
    }

    private static IConfiguration Start(SupprocomSecretsOptions options) =>
        new ConfigurationBuilder().AddSupprocomSecrets(options).Build();
}
