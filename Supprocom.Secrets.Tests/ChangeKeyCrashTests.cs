using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

[TestFixture]
[NonParallelizable]
public sealed class ChangeKeyCrashTests
{
    private readonly Dictionary<string, string?> _variables = [];
    private Func<string> _previousDataFolder = null!;
    private string _root = "";
    private string _app = "";
    private string _data = "";

    [SetUp]
    public void SetUp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-changekey-crash-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _data = Directory.CreateDirectory(Path.Combine(_root, "data")).FullName;
        InstallationKeys.ContainerMarkers = [];
        _previousDataFolder = InstallationKeys.DataFolder;
        InstallationKeys.DataFolder = () => _data;
        Variable("XDG_DATA_HOME", _data);
        foreach (string name in new[] { "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT", "DOTNET_RUNNING_IN_CONTAINER", "KUBERNETES_SERVICE_HOST", "STATE_DIRECTORY", SecretDocumentParser.SourceKey, InstallationKeys.Variable })
            Variable(name, null);
    }

    [TearDown]
    public void TearDown()
    {
        SecretFileRuntime.BeforeChangeKeyStepHook = null;
        Disk.FlushedHook = null;
        Disk.ErrorHook = null;
        InstallationKeys.DataFolder = _previousDataFolder;
        InstallationKeys.ContainerMarkers = ["/.dockerenv", "/run/.containerenv"];
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }

    // Row 4: crash between rewriting .env and rewriting .dev.env.
    [Test]
    public async Task ACrashBetweenTwoFilesLosesNothing()
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        string env = Path.Combine(_app, ".env");
        string devEnv = Path.Combine(_app, ".dev.env");
        string oldId = SetupSharedKeyFiles(_app, _data, keyPath: null, env, devEnv);

        KeyChangeProcess.ProcessOutcome outcome;
        using (Process child = KeyChangeProcess.StartKillAt(_app, _data, keyPath: null, step: "write-file:.dev.env"))
            outcome = await WaitAndEnsureStoppedAsync(child, TimeSpan.FromSeconds(60));
        Assert.That(outcome.ExitCode, Is.Not.Zero, $"Expected killed process. stdout={outcome.StandardOutput} stderr={outcome.StandardError}");

        Assert.That(SingleKeyId(env), Is.Not.EqualTo(oldId), ".env should already use the new key.");
        Assert.That(SingleKeyId(devEnv), Is.EqualTo(oldId), ".dev.env should still use the old key.");

        IConfiguration recovered = Start(Options());
        Assert.That(recovered["A"], Is.EqualTo("one"));
        Assert.That(recovered["B"], Is.EqualTo("two"));

        await new SupprocomSecretFileStore(Options()).ChangeKeyAsync();

        string finalEnvId = SingleKeyId(env);
        string finalDevId = SingleKeyId(devEnv);
        Assert.That(finalEnvId, Is.EqualTo(finalDevId));
        Assert.That(finalEnvId, Is.Not.EqualTo(oldId));

        IConfiguration afterSecond = Start(Options());
        Assert.That(afterSecond["A"], Is.EqualTo("one"));
        Assert.That(afterSecond["B"], Is.EqualTo("two"));
    }

    // Row 5: kill at every step across data-folder and key-path, for 1 or 2 files.
    [Test]
    public async Task AKillAtAnyStepLosesNothing(
        [Values("data-folder", "key-path")] string place,
        [Values(1, 2)] int fileCount)
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        string[] steps = place switch
        {
            "data-folder" when fileCount == 1 => ["write-key", "write-file:.env"],
            "data-folder" => ["write-key", "write-file:.env", "write-file:.dev.env"],
            "key-path" when fileCount == 1 => ["write-key", "replace-key", "write-file:.env"],
            "key-path" => ["write-key", "replace-key", "write-file:.env", "write-file:.dev.env"],
            _ => throw new ArgumentOutOfRangeException(nameof(place), place, null)
        };

        foreach (string step in steps)
        {
            string caseRoot = Directory.CreateDirectory(Path.Combine(_root, $"{place}-{fileCount}-{step.Replace(':', '-')}")).FullName;
            string app = Directory.CreateDirectory(Path.Combine(caseRoot, "app")).FullName;
            string data = Directory.CreateDirectory(Path.Combine(caseRoot, "data")).FullName;
            string? keyPath = place == "key-path"
                ? Path.Combine(Directory.CreateDirectory(Path.Combine(caseRoot, "keys")).FullName, "app.key")
                : null;
            InstallationKeys.DataFolder = () => data;
            Environment.SetEnvironmentVariable("XDG_DATA_HOME", data);

            string env = Path.Combine(app, ".env");
            string devEnv = Path.Combine(app, ".dev.env");
            string oldId;
            if (fileCount == 2)
            {
                oldId = SetupSharedKeyFiles(app, data, keyPath, env, devEnv);
            }
            else
            {
                File.WriteAllText(env, "A=one\n");
                IConfiguration initial = Start(Options(app, keyPath));
                Assert.That(initial["A"], Is.EqualTo("one"), step);
                oldId = SingleKeyId(env);
            }

            KeyChangeProcess.ProcessOutcome outcome;
            using (Process child = KeyChangeProcess.StartKillAt(app, data, keyPath, step))
                outcome = await WaitAndEnsureStoppedAsync(child, TimeSpan.FromSeconds(60));
            Assert.That(outcome.ExitCode, Is.Not.Zero, $"step={step}: stdout={outcome.StandardOutput} stderr={outcome.StandardError}");

            IConfiguration recovered = Start(Options(app, keyPath));
            Assert.That(recovered["A"], Is.EqualTo("one"), step);
            if (fileCount == 2)
                Assert.That(recovered["B"], Is.EqualTo("two"), step);

            await new SupprocomSecretFileStore(Options(app, keyPath)).ChangeKeyAsync();

            string finalEnvId = SingleKeyId(env);
            Assert.That(finalEnvId, Is.Not.EqualTo(oldId), $"step={step}: expected second key change to move past the pre-kill key.");
            if (fileCount == 2)
                Assert.That(SingleKeyId(devEnv), Is.EqualTo(finalEnvId), $"step={step}: expected both files to share one key ID.");

            IConfiguration afterSecond = Start(Options(app, keyPath));
            Assert.That(afterSecond["A"], Is.EqualTo("one"), step);
            if (fileCount == 2)
                Assert.That(afterSecond["B"], Is.EqualTo("two"), step);
        }
    }

    // Row 7: another process saves 100 settings while this process rotates keys 10 times.
    [Test]
    public async Task AnotherProcessSavesDuringTheChange()
    {
        string env = Path.Combine(_app, ".env");
        File.WriteAllText(env, "Initial=yes\n");
        SupprocomSecretsOptions options = Options(environmentName: "Production");
        IConfiguration first = Start(options);
        Assert.That(first["Initial"], Is.EqualTo("yes"));
        string oldId = SingleKeyId(env);

        string goFile = Path.Combine(_root, "go");
        string lastKeyId = oldId;
        KeyChangeProcess.ProcessOutcome outcome;
        using (Process child = KeyChangeProcess.StartSaveLoop(_app, _data, goFile, count: 100, prefix: "S"))
        {
            try
            {
                File.WriteAllText(goFile, "");
                var store = new SupprocomSecretFileStore(options);
                for (int i = 0; i < 10; i++)
                {
                    await store.ChangeKeyAsync();
                    lastKeyId = SingleKeyId(env);
                }

                outcome = await KeyChangeProcess.WaitAsync(child, TimeSpan.FromMinutes(3));
            }
            finally
            {
                StopIfRunning(child);
            }
        }

        Assert.That(outcome.ExitCode, Is.Zero, $"stdout={outcome.StandardOutput} stderr={outcome.StandardError}");
        Assert.That(lastKeyId, Is.Not.EqualTo(oldId));

        IConfiguration final = Start(Options(environmentName: "Production"));
        Assert.That(final["Initial"], Is.EqualTo("yes"));
        for (int i = 0; i < 100; i++)
            Assert.That(final[$"S{i}"], Is.EqualTo($"val-{i}"), $"Missing or wrong value for S{i}.");

        string[] encryptedLines = [.. File.ReadAllLines(env).Where(line => line.Contains("encrypted:v1:", StringComparison.Ordinal))];
        Assert.That(encryptedLines.Length, Is.GreaterThanOrEqualTo(101));
        foreach (string line in encryptedLines)
        {
            Match match = Regex.Match(line, @"encrypted:v1:([0-9a-f]{8}):");
            Assert.That(match.Success, Is.True, $"Malformed encrypted line: {line}");
            Assert.That(match.Groups[1].Value, Is.EqualTo(lastKeyId), $"Expected last key ID '{lastKeyId}' on line: {line}");
        }
    }

    // Row 8: disk failures leave every value readable and no temporary files behind.
    [Test]
    public void AFullDiskOrAClosedFolderChangesNothing()
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        string env = Path.Combine(_app, ".env");
        string devEnv = Path.Combine(_app, ".dev.env");
        string oldId = SetupSharedKeyFiles(_app, _data, keyPath: null, env, devEnv);

        if (!OperatingSystem.IsWindows())
        {
            Disk.ErrorHook = _ => 5;
            try
            {
                Exception? exception = Assert.CatchAsync(async () => await new SupprocomSecretFileStore(Options()).ChangeKeyAsync());
                Assert.That(exception, Is.InstanceOf<SupprocomSecretsException>().Or.InstanceOf<IOException>(), "Disk.ErrorHook");
            }
            finally
            {
                Disk.ErrorHook = null;
            }

            AssertReadableAndClean("Disk.ErrorHook");
            Assert.That(SingleKeyId(env), Is.EqualTo(oldId));
            Assert.That(SingleKeyId(devEnv), Is.EqualTo(oldId));
        }

        string[] failureSteps = ["write-key", "write-file:.env", "write-file:.dev.env"];
        foreach (string failingStep in failureSteps)
        {
            SecretFileRuntime.BeforeChangeKeyStepHook = step =>
            {
                if (step == failingStep)
                    throw new IOException("disk full");
            };
            try
            {
                Exception? exception = Assert.CatchAsync(async () => await new SupprocomSecretFileStore(Options()).ChangeKeyAsync());
                Assert.That(exception, Is.InstanceOf<SupprocomSecretsException>().Or.InstanceOf<IOException>(), failingStep);
            }
            finally
            {
                SecretFileRuntime.BeforeChangeKeyStepHook = null;
            }

            AssertReadableAndClean(failingStep);
            if (failingStep is "write-key" or "write-file:.env")
            {
                Assert.That(SingleKeyId(env), Is.EqualTo(oldId), failingStep);
                Assert.That(SingleKeyId(devEnv), Is.EqualTo(oldId), failingStep);
            }
        }
    }

    // Row 20: the new key's folder is flushed while .env still holds the old key, before .env's folder is flushed with the new key.
    [Test]
    public async Task TheNewKeyIsOnTheDiskFirst([Values("data-folder", "key-path")] string place)
    {
        string env = Path.Combine(_app, ".env");
        File.WriteAllText(env, "A=one\n");
        string? keyPath = place == "key-path"
            ? Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "app.key")
            : null;
        string keyDir = keyPath is not null
            ? Path.GetDirectoryName(keyPath)!
            : Path.Combine(_data, "Supprocom.Secrets", "keys");

        IConfiguration initial = Start(Options(keyPath: keyPath));
        Assert.That(initial["A"], Is.EqualTo("one"));
        string oldId = SingleKeyId(env);

        string normalizedKeyDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(keyDir));
        string normalizedAppDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_app));
        StringComparison pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var events = new List<string>();
        Disk.FlushedHook = folder =>
        {
            string normalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
            string envState = SingleKeyId(env) == oldId ? "old" : "new";
            if (string.Equals(normalized, normalizedKeyDir, pathComparison))
                events.Add($"key:{envState}");
            else if (string.Equals(normalized, normalizedAppDir, pathComparison))
                events.Add($"app:{envState}");
        };

        try
        {
            await new SupprocomSecretFileStore(Options(keyPath: keyPath)).ChangeKeyAsync();
        }
        finally
        {
            Disk.FlushedHook = null;
        }

        int keyBeforeEnv = events.IndexOf("key:old");
        int envWithNewKey = events.IndexOf("app:new");
        Assert.That(keyBeforeEnv, Is.GreaterThanOrEqualTo(0), $"Expected key folder flush while .env still held the old key. Events: [{string.Join(", ", events)}]");
        Assert.That(envWithNewKey, Is.GreaterThanOrEqualTo(0), $"Expected app folder flush after .env held the new key. Events: [{string.Join(", ", events)}]");
        Assert.That(keyBeforeEnv, Is.LessThan(envWithNewKey), $"Key folder must be flushed before .env is flushed with the new key. Events: [{string.Join(", ", events)}]");
        Assert.That(SingleKeyId(env), Is.Not.EqualTo(oldId));
        Assert.That(Start(Options(keyPath: keyPath))["A"], Is.EqualTo("one"));
    }

    private string SetupSharedKeyFiles(string app, string data, string? keyPath, string env, string devEnv)
    {
        File.WriteAllText(env, "A=one\n");
        IConfiguration first = Start(Options(app, keyPath));
        Assert.That(first["A"], Is.EqualTo("one"));
        string oldId = SingleKeyId(env);

        string keyFile = keyPath ?? Path.Combine(data, "Supprocom.Secrets", "keys", $"{oldId}.key");
        byte[] oldKey = File.ReadAllBytes(keyFile);
        File.WriteAllText(devEnv, $"B=\"{EnvValueCipher.Encrypt("B", "two", oldKey)}\"\n");

        IConfiguration both = Start(Options(app, keyPath));
        Assert.That(both["A"], Is.EqualTo("one"));
        Assert.That(both["B"], Is.EqualTo("two"));
        Assert.That(SingleKeyId(env), Is.EqualTo(oldId));
        Assert.That(SingleKeyId(devEnv), Is.EqualTo(oldId));
        return oldId;
    }

    private void AssertReadableAndClean(string context)
    {
        IConfiguration readable = Start(Options());
        Assert.That(readable["A"], Is.EqualTo("one"), context);
        Assert.That(readable["B"], Is.EqualTo("two"), context);
        Assert.That(Directory.GetFiles(_app, "*.tmp", SearchOption.AllDirectories), Is.Empty, context);
        Assert.That(Directory.GetFiles(_data, "*.tmp", SearchOption.AllDirectories), Is.Empty, context);
    }

    private SupprocomSecretsOptions Options(string? directory = null, string? keyPath = null, string? environmentName = "Development")
    {
        var options = new SupprocomSecretsOptions
        {
            OnNotice = _ => { },
            EnvironmentName = environmentName
        };
        options.File.Directory = directory ?? _app;
        options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
        options.File.InstallationKeyPath = keyPath;
        return options;
    }

    private static IConfiguration Start(SupprocomSecretsOptions options) =>
        new ConfigurationBuilder()
            .AddSupprocomSecrets(options)
            .Build();

    private static string SingleKeyId(string path)
    {
        string text = File.ReadAllText(path);
        string[] ids = [.. Regex.Matches(text, @"encrypted:v1:([0-9a-f]{8}):").Select(match => match.Groups[1].Value)];
        Assert.That(ids, Is.Not.Empty, $"Expected encrypted values in '{path}'.");
        string[] distinct = [.. ids.Distinct(StringComparer.Ordinal)];
        Assert.That(distinct, Has.Length.EqualTo(1), $"Expected one key ID in '{path}', found: {string.Join(", ", distinct)}.");
        return distinct[0];
    }

    private static async Task<KeyChangeProcess.ProcessOutcome> WaitAndEnsureStoppedAsync(Process process, TimeSpan timeout)
    {
        try
        {
            return await KeyChangeProcess.WaitAsync(process, timeout);
        }
        finally
        {
            StopIfRunning(process);
        }
    }

    private static void StopIfRunning(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // The process exited between the check and Kill.
        }
    }

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }
}
