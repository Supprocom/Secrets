using System.Text.Json;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Files written by the published 0.1.4 and 0.1.7 packages, opened by this version.</summary>
[TestFixture]
public sealed class UpgradeTests
{
    private static readonly byte[] OldKey = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];

    private static IEnumerable<string> Folders() => Directory
        .GetDirectories(Path.Combine(TestContext.CurrentContext.TestDirectory, "Files"))
        .SelectMany(Directory.GetDirectories)
        .Select(path => Path.GetRelativePath(Path.Combine(TestContext.CurrentContext.TestDirectory, "Files"), path));

    [TestCaseSource(nameof(Folders))]
    public void AnOldFileKeepsItsMeaningAndACopyOfTheFolderStopsOpening(string name)
    {
        string source = Path.Combine(TestContext.CurrentContext.TestDirectory, "Files", name);
        string root = Directory.CreateTempSubdirectory("supprocom-upgrade-").FullName;
        string? data = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        try
        {
            string app = Directory.CreateDirectory(Path.Combine(root, "app")).FullName;
            File.Copy(Path.Combine(source, ".env"), Path.Combine(app, ".env"));
            File.WriteAllBytes(Path.Combine(app, ".installation.key"), OldKey);
            var expected = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(source, "expected.json")))!;

            Assert.That(Read(app), Is.EquivalentTo(expected), "first start");
            string[] secrets = [.. expected.Values.Where(value => value.Length > 5)];
            foreach (string file in Directory.GetFiles(app))
            {
                string text = File.ReadAllText(file);
                Assert.That(secrets.Where(text.Contains), Is.Empty, file);
            }

            Assert.That(File.Exists(Path.Combine(app, ".installation.key")), Is.False);
            byte[] afterFirst = File.ReadAllBytes(Path.Combine(app, ".env"));
            Assert.That(Read(app), Is.EquivalentTo(expected), "second start");
            Assert.That(File.ReadAllBytes(Path.Combine(app, ".env")), Is.EqualTo(afterFirst), "the second start changes nothing");

            Environment.SetEnvironmentVariable("XDG_DATA_HOME", Path.Combine(root, "another-machine"));
            string? code = Assert.Throws<SupprocomSecretsException>(() => Read(app))?.Code;
            Assert.That(code, Is.EqualTo("InstallationKeyUnavailable"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("XDG_DATA_HOME", data);
            Directory.Delete(root, recursive: true);
        }
    }

    private static Dictionary<string, string> Read(string directory)
    {
        var configuration = new ConfigurationBuilder().AddSupprocomSecrets(new()
        {
            File =
            {
                Directory = directory,
                Protection = SecretFileProtection.InstallationBoundAesGcm
            },
            FileOverridesProcessEnvironment = true // The files have a key named Path.
        }).Build();
        return configuration.AsEnumerable().Where(item => item.Value is not null).ToDictionary(item => item.Key, item => item.Value!);
    }
}
