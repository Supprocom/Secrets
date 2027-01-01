using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Files written by the published 0.2.4 package, opened and rotated by this version.</summary>
[TestFixture]
public sealed class ChangeKeyCompatibilityTests : AppFixture
{
    [Test]
    public async Task AFileOf024ReadsAndChanges()
    {
        string source = Path.Combine(TestContext.CurrentContext.TestDirectory, "Files", "0.2.4");
        File.Copy(Path.Combine(source, ".env"), Env);

        string keyFile = Directory.GetFiles(source, "*.key").Single();
        string oldId = Path.GetFileNameWithoutExtension(keyFile);
        string keysDirectory = Directory.CreateDirectory(KeyFolder).FullName;
        File.Copy(keyFile, Path.Combine(keysDirectory, Path.GetFileName(keyFile)));

        Dictionary<string, string> expected =
            JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(source, "expected.json")))!;

        SupprocomSecretsOptions options = Options(SecretFileProtection.InstallationBoundAesGcm);

        AssertExpected(options, expected, "before ChangeKeyAsync");

        await new SupprocomSecretFileStore(options).ChangeKeyAsync();

        string updated = File.ReadAllText(Env);
        string[] keyIds = [.. Regex.Matches(updated, @"encrypted:v1:([0-9a-f]{8}):").Select(match => match.Groups[1].Value)];
        Assert.That(keyIds, Is.Not.Empty);
        string[] distinctIds = [.. keyIds.Distinct(StringComparer.Ordinal)];
        Assert.That(distinctIds, Has.Length.EqualTo(1), $"Expected one key ID, found: {string.Join(", ", distinctIds)}");
        string newId = distinctIds[0];
        Assert.That(newId, Is.Not.EqualTo(oldId));

        AssertExpected(options, expected, "after ChangeKeyAsync");
    }

    private void AssertExpected(SupprocomSecretsOptions options, Dictionary<string, string> expected, string phase)
    {
        IConfigurationRoot configuration = Start(options);
        foreach ((string key, string value) in expected)
            Assert.That(configuration[key], Is.EqualTo(value), $"{phase}: {key}");
    }
}
