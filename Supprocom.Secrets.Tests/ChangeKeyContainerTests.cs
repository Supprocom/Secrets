using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

#pragma warning disable CA1416 // The Unix file modes and Windows ACL APIs are guarded by OperatingSystem checks.

namespace Supprocom.Secrets.Tests;

[TestFixture]
public sealed class ChangeKeyContainerTests : AppFixture
{
    private const UnixFileMode ReadOnlyFolderMode = UnixFileMode.UserRead | UnixFileMode.UserExecute;
    private const UnixFileMode WritableFolderMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    [Test]
    public async Task AKeyPathThatCannotBeWrittenStopsFirst()
    {
        if (!OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess)
            Assert.Ignore("Root can write to a read-only folder.");

        string keyDir = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string keyPath = Path.Combine(keyDir, "app.key");
        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");

        Start(Options(keyPath: keyPath));
        byte[] oldKeyBytes = await File.ReadAllBytesAsync(keyPath);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        byte[] envBefore = await File.ReadAllBytesAsync(envPath);
        Assert.That(Encoding.UTF8.GetString(envBefore), Does.Contain($"encrypted:v1:{oldId}:"));

        using (CloseForWriting(keyDir))
        {
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(
                () => new SupprocomSecretFileStore(Options(keyPath: keyPath)).ChangeKeyAsync())!;
            Assert.That(exception.Code, Is.EqualTo("KeyPathNotWritable"));
            Assert.That(exception.Message, Is.EqualTo(
                $"The key at '{keyPath}' can't be replaced by this account. Mount a new key there and the old one as '{keyPath}.{oldId}', then start the app again."));
            Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envBefore));
        }

        string previousKeyPath = $"{keyPath}.{oldId}";
        byte[] newKeyBytes = RandomNumberGenerator.GetBytes(32);
        string newId = EnvValueCipher.KeyId(newKeyBytes);
        await File.WriteAllBytesAsync(previousKeyPath, oldKeyBytes);
        await File.WriteAllBytesAsync(keyPath, newKeyBytes);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(previousKeyPath, PrivateFileMode);
            File.SetUnixFileMode(keyPath, PrivateFileMode);
        }

        using (CloseForWriting(keyDir))
        {
            IConfigurationRoot restarted = Start(Options(keyPath: keyPath));
            Assert.That(restarted["A"], Is.EqualTo("one"));
            string envAfter = await File.ReadAllTextAsync(envPath);
            Assert.That(envAfter, Does.Contain($"encrypted:v1:{newId}:"));
            Assert.That(envAfter, Does.Not.Contain($"encrypted:v1:{oldId}:"));
        }
    }

    [Test]
    public async Task TheVariableCannotBeChanged()
    {
        byte[] keyBytes = RandomNumberGenerator.GetBytes(32);
        string keyId = EnvValueCipher.KeyId(keyBytes);
        Variable(InstallationKeys.Variable, Convert.ToBase64String(keyBytes));

        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");
        Start(Options());
        byte[] envBefore = await File.ReadAllBytesAsync(envPath);
        Assert.That(Encoding.UTF8.GetString(envBefore), Does.Contain($"encrypted:v1:{keyId}:"));

        var exception = Assert.ThrowsAsync<SupprocomSecretsException>(
            () => new SupprocomSecretFileStore(Options()).ChangeKeyAsync())!;
        Assert.That(exception.Code, Is.EqualTo("KeyComesFromVariable"));
        Assert.That(exception.Message, Is.EqualTo(
            "The key comes from SUPPROCOM_SECRETS_KEY, which the app can't change. Set SUPPROCOM_SECRETS_OTHER_KEY to the new key and restart. Then swap the two variables and restart again."));
        Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envBefore));
    }

    [Test]
    public async Task TheAppsOwnKeyStoreIsLeftAlone()
    {
        (string Name, IInstallationKeyStore Store)[] stores =
        [
            ("custom", new StaticKeyStore(RandomNumberGenerator.GetBytes(32))),
            ("file", new FileInstallationKeyStore(Path.Combine(_root, "store.key")))
        ];

        foreach ((string name, IInstallationKeyStore keyStore) in stores)
        {
            string app = Directory.CreateDirectory(Path.Combine(_root, $"app-{name}")).FullName;
            string envPath = Path.Combine(app, ".env");
            await File.WriteAllTextAsync(envPath, "A=one\n");

            Start(Options(directory: app, keyStore: keyStore));
            byte[] envBefore = await File.ReadAllBytesAsync(envPath);
            Assert.That(Encoding.UTF8.GetString(envBefore), Does.Contain("encrypted:v1:"), name);

            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(
                () => new SupprocomSecretFileStore(Options(directory: app, keyStore: keyStore)).ChangeKeyAsync(),
                name)!;
            Assert.That(exception.Code, Is.EqualTo("KeyManagedByApp"), name);
            Assert.That(exception.Message, Is.EqualTo(
                "This app keeps its key in a key store of its own, so the app has to change it there."), name);
            Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envBefore), name);
        }
    }

    [Test]
    public async Task TwoRoundsOfRestartsNeverStopAnInstance()
    {
        (string oldKey, string newKey, string oldId, string newId) = await StartWithTheOldKeyAsync();

        // 1. Round 1 (KEY=old, OTHER=new) sees that the new key is not needed yet.
        KeyChangeProcess.ProcessOutcome round1 = await StartInProcessAsync(oldKey, newKey);
        Assert.That(round1.ExitCode, Is.EqualTo(0), round1.StandardOutput + round1.StandardError);
        string[] round1Lines = Lines(round1.StandardOutput);
        Assert.That(round1Lines, Does.Contain("VALUE|A=one"));
        Assert.That(round1Lines, Does.Contain("NOTICE|OtherKeyNotNeeded"));

        string readyFile = Path.Combine(_root, "round1.ready");
        string goFile = Path.Combine(_root, "round1.go");
        using Process heldRound1 = KeyChangeProcess.StartHoldSave(
            _app, Machine, readyFile, goFile, "FromRound1", "r1-val", extraEnv: KeyEnv(oldKey, newKey));
        try
        {
            await WaitForAsync(heldRound1, readyFile);

            // 2. Round 2 first (KEY=new, OTHER=old) re-encrypts the file under newId.
            KeyChangeProcess.ProcessOutcome round2First = await StartInProcessAsync(newKey, oldKey);
            Assert.That(round2First.ExitCode, Is.EqualTo(0), round2First.StandardOutput + round2First.StandardError);
            string[] round2FirstLines = Lines(round2First.StandardOutput);
            Assert.That(round2FirstLines, Does.Contain("VALUE|A=one"));
            Assert.That(round2FirstLines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
            string afterRound2First = await File.ReadAllTextAsync(Env);
            Assert.That(afterRound2First, Does.Contain($"encrypted:v1:{newId}:"));
            Assert.That(afterRound2First, Does.Not.Contain($"encrypted:v1:{oldId}:"));

            // 3. The held Round 1 save arrives and writes under oldId.
            await File.WriteAllTextAsync(goFile, "go");
            KeyChangeProcess.ProcessOutcome saved = await KeyChangeProcess.WaitAsync(heldRound1);
            Assert.That(saved.ExitCode, Is.EqualTo(0), saved.StandardOutput + saved.StandardError);
            Assert.That(Lines(saved.StandardOutput), Does.Contain("SAVED"));
            Assert.That(await File.ReadAllTextAsync(Env), Does.Contain($"encrypted:v1:{oldId}:"));
        }
        finally
        {
            Stop(heldRound1);
        }

        // 4. Round 2 second (KEY=new, OTHER=old) reads the Round 1 save and re-encrypts under newId.
        KeyChangeProcess.ProcessOutcome round2Second = await StartInProcessAsync(newKey, oldKey);
        Assert.That(round2Second.ExitCode, Is.EqualTo(0), round2Second.StandardOutput + round2Second.StandardError);
        string[] round2SecondLines = Lines(round2Second.StandardOutput);
        Assert.That(round2SecondLines, Does.Contain("VALUE|A=one"));
        Assert.That(round2SecondLines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round2SecondLines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
        string afterRound2Second = await File.ReadAllTextAsync(Env);
        Assert.That(afterRound2Second, Does.Contain($"encrypted:v1:{newId}:"));
        Assert.That(afterRound2Second, Does.Not.Contain($"encrypted:v1:{oldId}:"));

        // 5. Round 2 third (KEY=new, OTHER=old) sees that the old key is no longer needed.
        KeyChangeProcess.ProcessOutcome round2Third = await StartInProcessAsync(newKey, oldKey);
        Assert.That(round2Third.ExitCode, Is.EqualTo(0), round2Third.StandardOutput + round2Third.StandardError);
        string[] round2ThirdLines = Lines(round2Third.StandardOutput);
        Assert.That(round2ThirdLines, Does.Contain("VALUE|A=one"));
        Assert.That(round2ThirdLines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round2ThirdLines, Does.Contain("NOTICE|OtherKeyNotNeeded"));

        // 6. Round 3 (KEY=new, OTHER unset) starts cleanly with no OtherKeyNotNeeded notice.
        KeyChangeProcess.ProcessOutcome round3 = await StartInProcessAsync(newKey, null);
        Assert.That(round3.ExitCode, Is.EqualTo(0), round3.StandardOutput + round3.StandardError);
        string[] round3Lines = Lines(round3.StandardOutput);
        Assert.That(round3Lines, Does.Contain("VALUE|A=one"));
        Assert.That(round3Lines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round3Lines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
    }

    [Test]
    public async Task InOneStepTheOldInstanceStopsAndChangesNothing()
    {
        (string oldKey, string newKey, string oldId, string newId) = await StartWithTheOldKeyAsync();

        byte[] envAfter = await ChangeTheKeyAsync(oldKey, newKey, oldId, newId);

        KeyChangeProcess.ProcessOutcome oldInstance = await StartInProcessAsync(oldKey, null);
        Assert.That(oldInstance.ExitCode, Is.EqualTo(2), oldInstance.StandardOutput + oldInstance.StandardError);
        Assert.That(oldInstance.StandardOutput, Does.Contain("ERROR|InstallationKeyUnavailable|"));
        Assert.That(await File.ReadAllBytesAsync(Env), Is.EqualTo(envAfter));
    }

    [Test]
    public async Task ASaveWithTheOldVariableChangesNothing()
    {
        (string oldKey, string newKey, string oldId, string newId) = await StartWithTheOldKeyAsync();

        string readyFile = Path.Combine(_root, "old.ready");
        string goFile = Path.Combine(_root, "old.go");
        using Process oldProcess = KeyChangeProcess.StartHoldSave(
            _app, Machine, readyFile, goFile, "B", "must-fail", extraEnv: KeyEnv(oldKey, null));
        try
        {
            await WaitForAsync(oldProcess, readyFile);

            byte[] envAfter = await ChangeTheKeyAsync(oldKey, newKey, oldId, newId);

            await File.WriteAllTextAsync(goFile, "go");
            KeyChangeProcess.ProcessOutcome oldOutcome = await KeyChangeProcess.WaitAsync(oldProcess);
            Assert.That(oldOutcome.ExitCode, Is.EqualTo(2), oldOutcome.StandardOutput + oldOutcome.StandardError);
            Assert.That(oldOutcome.StandardOutput, Does.Contain("ERROR|InstallationKeyUnavailable|"));
            Assert.That(await File.ReadAllBytesAsync(Env), Is.EqualTo(envAfter));
        }
        finally
        {
            Stop(oldProcess);
        }
    }

    private Task<KeyChangeProcess.ProcessOutcome> StartInProcessAsync(string key, string? other) =>
        KeyChangeProcess.RunStartReportAsync(_app, Machine, envName: "Production", extraEnv: KeyEnv(key, other));

    /// <summary>Two keys for the variables, and a file that a first start has encrypted with the old one.</summary>
    private async Task<(string OldKey, string NewKey, string OldId, string NewId)> StartWithTheOldKeyAsync()
    {
        byte[] oldKeyBytes = RandomNumberGenerator.GetBytes(32);
        byte[] newKeyBytes = RandomNumberGenerator.GetBytes(32);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        string oldKey = Convert.ToBase64String(oldKeyBytes);
        await File.WriteAllTextAsync(Env, "A=one\n");
        KeyChangeProcess.ProcessOutcome initial = await StartInProcessAsync(oldKey, null);
        Assert.That(initial.ExitCode, Is.EqualTo(0), initial.StandardOutput + initial.StandardError);
        Assert.That(await File.ReadAllTextAsync(Env), Does.Contain($"encrypted:v1:{oldId}:"));
        return (oldKey, Convert.ToBase64String(newKeyBytes), oldId, EnvValueCipher.KeyId(newKeyBytes));
    }

    /// <summary>A start that has both keys moves the file from the old one to the new one. Returns the new file.</summary>
    private async Task<byte[]> ChangeTheKeyAsync(string oldKey, string newKey, string oldId, string newId)
    {
        KeyChangeProcess.ProcessOutcome rotated = await StartInProcessAsync(newKey, oldKey);
        Assert.That(rotated.ExitCode, Is.EqualTo(0), rotated.StandardOutput + rotated.StandardError);
        Assert.That(Lines(rotated.StandardOutput), Does.Contain("VALUE|A=one"));
        byte[] envAfter = await File.ReadAllBytesAsync(Env);
        string envAfterText = Encoding.UTF8.GetString(envAfter);
        Assert.That(envAfterText, Does.Contain($"encrypted:v1:{newId}:"));
        Assert.That(envAfterText, Does.Not.Contain($"encrypted:v1:{oldId}:"));
        return envAfter;
    }

    /// <summary>Keeps this account from writing in the folder until the result is disposed.</summary>
    private static IDisposable CloseForWriting(string folder)
    {
        if (OperatingSystem.IsWindows())
        {
            var directory = new DirectoryInfo(folder);
            FileSystemAccessRule rule = DenyOnWindows(directory, FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories);
            return new Undo(() => RemoveRuleOnWindows(directory, rule));
        }

        File.SetUnixFileMode(folder, ReadOnlyFolderMode);
        return new Undo(() => File.SetUnixFileMode(folder, WritableFolderMode));
    }

    private SupprocomSecretsOptions Options(
        string? directory = null,
        string? keyPath = null,
        IInstallationKeyStore? keyStore = null)
    {
        SupprocomSecretsOptions options = OptionsFor(directory ?? _app);
        options.EnvironmentName = "Production";
        options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
        options.File.InstallationKeyPath = keyPath;
        options.File.InstallationKeyStore = keyStore;
        return options;
    }

    private static Dictionary<string, string?> KeyEnv(string key, string? other) => new()
    {
        [InstallationKeys.Variable] = key,
        [InstallationKeys.OtherVariable] = other
    };

    private static string[] Lines(string text) =>
        text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

    private sealed class Undo(Action undo) : IDisposable
    {
        public void Dispose() => undo();
    }

    private sealed class StaticKeyStore(byte[] key) : IInstallationKeyStore
    {
        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(key.ToArray());

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(key.ToArray());
    }
}
