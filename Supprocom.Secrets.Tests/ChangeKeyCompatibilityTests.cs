using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Files written by the published 0.2.4 package, opened and rotated by this version.</summary>
[TestFixture]
[NonParallelizable]
public sealed class ChangeKeyCompatibilityTests
{
    private string _root = "";
    private string _app = "";
    private string _data = "";
    private string? _previousDataHome;
    private Func<string> _previousDataFolder = InstallationKeys.DataFolder;
    private string[] _previousContainerMarkers = [];

    [SetUp]
    public void SetUp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-changekey-024-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _data = Directory.CreateDirectory(Path.Combine(_root, "data")).FullName;
        _previousDataHome = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        _previousDataFolder = InstallationKeys.DataFolder;
        _previousContainerMarkers = InstallationKeys.ContainerMarkers;

        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _data);
        if (OperatingSystem.IsWindows())
            InstallationKeys.DataFolder = () => _data;
        InstallationKeys.ContainerMarkers = [];
    }

    [TearDown]
    public void TearDown()
    {
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _previousDataHome);
        if (OperatingSystem.IsWindows())
            InstallationKeys.DataFolder = _previousDataFolder;
        InstallationKeys.ContainerMarkers = _previousContainerMarkers;
        Directory.Delete(_root, recursive: true);
    }

    [Test]
    public async Task AFileOf024ReadsAndChanges()
    {
        string source = Path.Combine(TestContext.CurrentContext.TestDirectory, "Files", "0.2.4");
        File.Copy(Path.Combine(source, ".env"), Path.Combine(_app, ".env"));

        string keyFile = Directory.GetFiles(source, "*.key").Single();
        string oldId = Path.GetFileNameWithoutExtension(keyFile);
        string keysDirectory = Directory.CreateDirectory(Path.Combine(_data, "Supprocom.Secrets", "keys")).FullName;
        File.Copy(keyFile, Path.Combine(keysDirectory, Path.GetFileName(keyFile)));

        Dictionary<string, string> expected =
            JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(source, "expected.json")))!;

        var options = new SupprocomSecretsOptions
        {
            File =
            {
                Directory = _app,
                Protection = SecretFileProtection.InstallationBoundAesGcm
            },
            OnNotice = _ => { }
        };

        AssertExpected(options, expected, "before ChangeKeyAsync");

        await new SupprocomSecretFileStore(options).ChangeKeyAsync();

        string updated = File.ReadAllText(Path.Combine(_app, ".env"));
        string[] keyIds = [.. Regex.Matches(updated, @"encrypted:v1:([0-9a-f]{8}):").Select(match => match.Groups[1].Value)];
        Assert.That(keyIds, Is.Not.Empty);
        string[] distinctIds = [.. keyIds.Distinct(StringComparer.Ordinal)];
        Assert.That(distinctIds, Has.Length.EqualTo(1), $"Expected one key ID, found: {string.Join(", ", distinctIds)}");
        string newId = distinctIds[0];
        Assert.That(newId, Is.Not.EqualTo(oldId));

        AssertExpected(options, expected, "after ChangeKeyAsync");
    }

    private static void AssertExpected(SupprocomSecretsOptions options, Dictionary<string, string> expected, string phase)
    {
        IConfigurationRoot configuration = new ConfigurationBuilder().AddSupprocomSecrets(options).Build();
        foreach ((string key, string value) in expected)
            Assert.That(configuration[key], Is.EqualTo(value), $"{phase}: {key}");
    }
}
