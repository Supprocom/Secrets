using System.Text.Json;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Files written by the published 0.1.4 and 0.1.7 packages, opened by this version.</summary>
[TestFixture]
public sealed class UpgradeTests : AppFixture
{
    private static readonly byte[] KeyOf01 = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];

    private static IEnumerable<string> Folders() => Directory
        .GetDirectories(Path.Combine(TestContext.CurrentContext.TestDirectory, "Files"))
        .SelectMany(Directory.GetDirectories)
        .Select(path => Path.GetRelativePath(Path.Combine(TestContext.CurrentContext.TestDirectory, "Files"), path));

    [TestCaseSource(nameof(Folders))]
    public void AnOldFileKeepsItsMeaningAndACopyOfTheFolderStopsOpening(string name)
    {
        string source = Path.Combine(TestContext.CurrentContext.TestDirectory, "Files", name);
        File.Copy(Path.Combine(source, ".env"), Env);
        File.WriteAllBytes(OldKey, KeyOf01);
        var expected = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(source, "expected.json")))!;

        Assert.That(Read(_app), Is.EquivalentTo(expected), "first start");
        string[] secrets = [.. expected.Values.Where(value => value.Length > 5)];
        foreach (string file in Directory.GetFiles(_app))
        {
            string text = File.ReadAllText(file);
            Assert.That(secrets.Where(text.Contains), Is.Empty, file);
        }

        Assert.That(File.Exists(OldKey), Is.False);
        byte[] afterFirst = File.ReadAllBytes(Env);
        Assert.That(Read(_app), Is.EquivalentTo(expected), "second start");
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(afterFirst), "the second start changes nothing");

        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        string? code = Assert.Throws<SupprocomSecretsException>(() => Read(_app))?.Code;
        Assert.That(code, Is.EqualTo("InstallationKeyUnavailable"));
    }

    private Dictionary<string, string> Read(string directory)
    {
        SupprocomSecretsOptions options = OptionsFor(directory);
        options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
        options.FileOverridesProcessEnvironment = true; // The files have a key named Path.
        IConfigurationRoot configuration = Start(options);
        return configuration.AsEnumerable().Where(item => item.Value is not null).ToDictionary(item => item.Key, item => item.Value!);
    }
}
