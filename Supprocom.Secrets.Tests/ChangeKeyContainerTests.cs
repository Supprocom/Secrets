using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

#pragma warning disable CA1416 // The Unix file modes and Windows ACL APIs are guarded by OperatingSystem checks.

namespace Supprocom.Secrets.Tests;

[TestFixture]
[NonParallelizable]
public sealed class ChangeKeyContainerTests
{
    private const UnixFileMode ReadOnlyFolderMode = UnixFileMode.UserRead | UnixFileMode.UserExecute;
    private const UnixFileMode WritableFolderMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private static readonly string[] ClearedVariables =
    [
        "ASPNETCORE_ENVIRONMENT",
        "DOTNET_ENVIRONMENT",
        "DOTNET_RUNNING_IN_CONTAINER",
        "KUBERNETES_SERVICE_HOST",
        "STATE_DIRECTORY",
        SecretDocumentParser.SourceKey,
        InstallationKeys.Variable,
        InstallationKeys.OtherVariable
    ];

    private readonly Dictionary<string, string?> _variables = [];
    private Func<string> _previousDataFolder = InstallationKeys.DataFolder;
    private string _root = "";
    private string _app = "";
    private string _data = "";

    [SetUp]
    public void SetUp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-changekey-container-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _data = Directory.CreateDirectory(Path.Combine(_root, "data")).FullName;
        _previousDataFolder = InstallationKeys.DataFolder;
        InstallationKeys.DataFolder = () => _data;
        InstallationKeys.ContainerMarkers = [];
        Variable("XDG_DATA_HOME", _data);
        foreach (string name in ClearedVariables)
            Variable(name, null);
    }

    [TearDown]
    public void TearDown()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        InstallationKeys.DataFolder = _previousDataFolder;
        InstallationKeys.ContainerMarkers = ["/.dockerenv", "/run/.containerenv"];
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }

    [Test]
    public async Task AKeyPathThatCannotBeWrittenStopsFirst()
    {
        if (!OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess)
            Assert.Ignore("Root can write to a read-only folder.");

        string keyDir = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string keyPath = Path.Combine(keyDir, "app.key");
        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");

        BuildConfiguration(Options(keyPath: keyPath));
        byte[] oldKeyBytes = await File.ReadAllBytesAsync(keyPath);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        byte[] envBefore = await File.ReadAllBytesAsync(envPath);
        Assert.That(Encoding.UTF8.GetString(envBefore), Does.Contain($"encrypted:v1:{oldId}:"));

        FileSystemAccessRule? readOnlyRule = null;
        try
        {
            if (OperatingSystem.IsWindows())
                readOnlyRule = DenyOnWindows(new DirectoryInfo(keyDir), FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories);
            else
                File.SetUnixFileMode(keyDir, ReadOnlyFolderMode);

            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(
                () => new SupprocomSecretFileStore(Options(keyPath: keyPath)).ChangeKeyAsync())!;
            Assert.That(exception.Code, Is.EqualTo("KeyPathNotWritable"));
            Assert.That(exception.Message, Is.EqualTo(
                $"The key at '{keyPath}' can't be replaced by this account. Mount a new key there and the old one as '{keyPath}.{oldId}', then start the app again."));
            Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envBefore));
        }
        finally
        {
            if (OperatingSystem.IsWindows() && readOnlyRule is not null)
                RemoveRuleOnWindows(new DirectoryInfo(keyDir), readOnlyRule);
            else if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(keyDir, WritableFolderMode);
        }

        readOnlyRule = null;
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

        try
        {
            if (OperatingSystem.IsWindows())
                readOnlyRule = DenyOnWindows(new DirectoryInfo(keyDir), FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories);
            else
                File.SetUnixFileMode(keyDir, ReadOnlyFolderMode);

            IConfigurationRoot restarted = BuildConfiguration(Options(keyPath: keyPath));
            Assert.That(restarted["A"], Is.EqualTo("one"));
            string envAfter = await File.ReadAllTextAsync(envPath);
            Assert.That(envAfter, Does.Contain($"encrypted:v1:{newId}:"));
            Assert.That(envAfter, Does.Not.Contain($"encrypted:v1:{oldId}:"));
        }
        finally
        {
            if (OperatingSystem.IsWindows() && readOnlyRule is not null)
                RemoveRuleOnWindows(new DirectoryInfo(keyDir), readOnlyRule);
            else if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(keyDir, WritableFolderMode);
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
        BuildConfiguration(Options());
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

            BuildConfiguration(Options(directory: app, keyStore: keyStore));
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
        byte[] oldKeyBytes = RandomNumberGenerator.GetBytes(32);
        byte[] newKeyBytes = RandomNumberGenerator.GetBytes(32);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        string newId = EnvValueCipher.KeyId(newKeyBytes);
        string oldKey = Convert.ToBase64String(oldKeyBytes);
        string newKey = Convert.ToBase64String(newKeyBytes);

        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");
        KeyChangeProcess.ProcessOutcome initial = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(oldKey, null));
        Assert.That(initial.ExitCode, Is.EqualTo(0), initial.StandardOutput + initial.StandardError);
        Assert.That(await File.ReadAllTextAsync(envPath), Does.Contain($"encrypted:v1:{oldId}:"));

        // 1. Round 1 (KEY=old, OTHER=new) sees that the new key is not needed yet.
        KeyChangeProcess.ProcessOutcome round1 = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(oldKey, newKey));
        Assert.That(round1.ExitCode, Is.EqualTo(0), round1.StandardOutput + round1.StandardError);
        string[] round1Lines = Lines(round1.StandardOutput);
        Assert.That(round1Lines, Does.Contain("VALUE|A=one"));
        Assert.That(round1Lines, Does.Contain("NOTICE|OtherKeyNotNeeded"));

        string readyFile = Path.Combine(_root, "round1.ready");
        string goFile = Path.Combine(_root, "round1.go");
        using Process heldRound1 = KeyChangeProcess.StartHoldSave(
            _app, _data, readyFile, goFile, "FromRound1", "r1-val", extraEnv: KeyEnv(oldKey, newKey));
        try
        {
            await WaitForReadyAsync(heldRound1, readyFile);

            // 2. Round 2 first (KEY=new, OTHER=old) re-encrypts the file under newId.
            KeyChangeProcess.ProcessOutcome round2First = await KeyChangeProcess.RunStartReportAsync(
                _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, oldKey));
            Assert.That(round2First.ExitCode, Is.EqualTo(0), round2First.StandardOutput + round2First.StandardError);
            string[] round2FirstLines = Lines(round2First.StandardOutput);
            Assert.That(round2FirstLines, Does.Contain("VALUE|A=one"));
            Assert.That(round2FirstLines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
            string afterRound2First = await File.ReadAllTextAsync(envPath);
            Assert.That(afterRound2First, Does.Contain($"encrypted:v1:{newId}:"));
            Assert.That(afterRound2First, Does.Not.Contain($"encrypted:v1:{oldId}:"));

            // 3. The held Round 1 save arrives and writes under oldId.
            await File.WriteAllTextAsync(goFile, "go");
            KeyChangeProcess.ProcessOutcome saved = await KeyChangeProcess.WaitAsync(heldRound1);
            Assert.That(saved.ExitCode, Is.EqualTo(0), saved.StandardOutput + saved.StandardError);
            Assert.That(Lines(saved.StandardOutput), Does.Contain("SAVED"));
            Assert.That(await File.ReadAllTextAsync(envPath), Does.Contain($"encrypted:v1:{oldId}:"));
        }
        finally
        {
            KillIfRunning(heldRound1);
        }

        // 4. Round 2 second (KEY=new, OTHER=old) reads the Round 1 save and re-encrypts under newId.
        KeyChangeProcess.ProcessOutcome round2Second = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, oldKey));
        Assert.That(round2Second.ExitCode, Is.EqualTo(0), round2Second.StandardOutput + round2Second.StandardError);
        string[] round2SecondLines = Lines(round2Second.StandardOutput);
        Assert.That(round2SecondLines, Does.Contain("VALUE|A=one"));
        Assert.That(round2SecondLines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round2SecondLines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
        string afterRound2Second = await File.ReadAllTextAsync(envPath);
        Assert.That(afterRound2Second, Does.Contain($"encrypted:v1:{newId}:"));
        Assert.That(afterRound2Second, Does.Not.Contain($"encrypted:v1:{oldId}:"));

        // 5. Round 2 third (KEY=new, OTHER=old) sees that the old key is no longer needed.
        KeyChangeProcess.ProcessOutcome round2Third = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, oldKey));
        Assert.That(round2Third.ExitCode, Is.EqualTo(0), round2Third.StandardOutput + round2Third.StandardError);
        string[] round2ThirdLines = Lines(round2Third.StandardOutput);
        Assert.That(round2ThirdLines, Does.Contain("VALUE|A=one"));
        Assert.That(round2ThirdLines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round2ThirdLines, Does.Contain("NOTICE|OtherKeyNotNeeded"));

        // 6. Round 3 (KEY=new, OTHER unset) starts cleanly with no OtherKeyNotNeeded notice.
        KeyChangeProcess.ProcessOutcome round3 = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, null));
        Assert.That(round3.ExitCode, Is.EqualTo(0), round3.StandardOutput + round3.StandardError);
        string[] round3Lines = Lines(round3.StandardOutput);
        Assert.That(round3Lines, Does.Contain("VALUE|A=one"));
        Assert.That(round3Lines, Does.Contain("VALUE|FromRound1=r1-val"));
        Assert.That(round3Lines, Does.Not.Contain("NOTICE|OtherKeyNotNeeded"));
    }

    [Test]
    public async Task InOneStepTheOldInstanceStopsAndChangesNothing()
    {
        byte[] oldKeyBytes = RandomNumberGenerator.GetBytes(32);
        byte[] newKeyBytes = RandomNumberGenerator.GetBytes(32);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        string newId = EnvValueCipher.KeyId(newKeyBytes);
        string oldKey = Convert.ToBase64String(oldKeyBytes);
        string newKey = Convert.ToBase64String(newKeyBytes);

        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");
        KeyChangeProcess.ProcessOutcome initial = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(oldKey, null));
        Assert.That(initial.ExitCode, Is.EqualTo(0), initial.StandardOutput + initial.StandardError);
        Assert.That(await File.ReadAllTextAsync(envPath), Does.Contain($"encrypted:v1:{oldId}:"));

        KeyChangeProcess.ProcessOutcome rotated = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, oldKey));
        Assert.That(rotated.ExitCode, Is.EqualTo(0), rotated.StandardOutput + rotated.StandardError);
        Assert.That(Lines(rotated.StandardOutput), Does.Contain("VALUE|A=one"));
        byte[] envAfter = await File.ReadAllBytesAsync(envPath);
        string envAfterText = Encoding.UTF8.GetString(envAfter);
        Assert.That(envAfterText, Does.Contain($"encrypted:v1:{newId}:"));
        Assert.That(envAfterText, Does.Not.Contain($"encrypted:v1:{oldId}:"));

        KeyChangeProcess.ProcessOutcome oldInstance = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(oldKey, null));
        Assert.That(oldInstance.ExitCode, Is.EqualTo(2), oldInstance.StandardOutput + oldInstance.StandardError);
        Assert.That(oldInstance.StandardOutput, Does.Contain("ERROR|InstallationKeyUnavailable|"));
        Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envAfter));
    }

    [Test]
    public async Task ASaveWithTheOldVariableChangesNothing()
    {
        byte[] oldKeyBytes = RandomNumberGenerator.GetBytes(32);
        byte[] newKeyBytes = RandomNumberGenerator.GetBytes(32);
        string oldId = EnvValueCipher.KeyId(oldKeyBytes);
        string newId = EnvValueCipher.KeyId(newKeyBytes);
        string oldKey = Convert.ToBase64String(oldKeyBytes);
        string newKey = Convert.ToBase64String(newKeyBytes);

        string envPath = Path.Combine(_app, ".env");
        await File.WriteAllTextAsync(envPath, "A=one\n");
        KeyChangeProcess.ProcessOutcome initial = await KeyChangeProcess.RunStartReportAsync(
            _app, _data, envName: "Production", extraEnv: KeyEnv(oldKey, null));
        Assert.That(initial.ExitCode, Is.EqualTo(0), initial.StandardOutput + initial.StandardError);
        Assert.That(await File.ReadAllTextAsync(envPath), Does.Contain($"encrypted:v1:{oldId}:"));

        string readyFile = Path.Combine(_root, "old.ready");
        string goFile = Path.Combine(_root, "old.go");
        using Process oldProcess = KeyChangeProcess.StartHoldSave(
            _app, _data, readyFile, goFile, "B", "must-fail", extraEnv: KeyEnv(oldKey, null));
        try
        {
            await WaitForReadyAsync(oldProcess, readyFile);

            KeyChangeProcess.ProcessOutcome rotated = await KeyChangeProcess.RunStartReportAsync(
                _app, _data, envName: "Production", extraEnv: KeyEnv(newKey, oldKey));
            Assert.That(rotated.ExitCode, Is.EqualTo(0), rotated.StandardOutput + rotated.StandardError);
            Assert.That(Lines(rotated.StandardOutput), Does.Contain("VALUE|A=one"));
            byte[] envAfter = await File.ReadAllBytesAsync(envPath);
            string envAfterText = Encoding.UTF8.GetString(envAfter);
            Assert.That(envAfterText, Does.Contain($"encrypted:v1:{newId}:"));
            Assert.That(envAfterText, Does.Not.Contain($"encrypted:v1:{oldId}:"));

            await File.WriteAllTextAsync(goFile, "go");
            KeyChangeProcess.ProcessOutcome oldOutcome = await KeyChangeProcess.WaitAsync(oldProcess);
            Assert.That(oldOutcome.ExitCode, Is.EqualTo(2), oldOutcome.StandardOutput + oldOutcome.StandardError);
            Assert.That(oldOutcome.StandardOutput, Does.Contain("ERROR|InstallationKeyUnavailable|"));
            Assert.That(await File.ReadAllBytesAsync(envPath), Is.EqualTo(envAfter));
        }
        finally
        {
            KillIfRunning(oldProcess);
        }
    }

    private SupprocomSecretsOptions Options(
        string? directory = null,
        string? keyPath = null,
        IInstallationKeyStore? keyStore = null)
    {
        var options = new SupprocomSecretsOptions
        {
            EnvironmentName = "Production",
            OnNotice = _ => { }
        };
        options.File.Directory = directory ?? _app;
        options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
        options.File.InstallationKeyPath = keyPath;
        options.File.InstallationKeyStore = keyStore;
        return options;
    }

    private static IConfigurationRoot BuildConfiguration(SupprocomSecretsOptions options) =>
        new ConfigurationBuilder().AddSupprocomSecrets(options).Build();

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private static Dictionary<string, string?> KeyEnv(string key, string? other) => new()
    {
        [InstallationKeys.Variable] = key,
        [InstallationKeys.OtherVariable] = other
    };

    private static string[] Lines(string text) =>
        text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);

    private static async Task WaitForReadyAsync(Process process, string readyFile)
    {
        var waited = Stopwatch.StartNew();
        while (!File.Exists(readyFile))
        {
            if (process.HasExited && !File.Exists(readyFile))
            {
                KeyChangeProcess.ProcessOutcome outcome = await KeyChangeProcess.WaitAsync(process);
                Assert.Fail($"Held process exited before writing '{readyFile}' (exit {outcome.ExitCode}).\n{outcome.StandardOutput}\n{outcome.StandardError}");
            }

            if (waited.Elapsed > TimeSpan.FromSeconds(30))
                Assert.Fail($"Timed out waiting for '{readyFile}'.");

            await Task.Delay(10);
        }
    }

    private static void KillIfRunning(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // The process exited between the check and the kill.
        }
    }

    private static FileSystemAccessRule DenyOnWindows(DirectoryInfo folder, FileSystemRights right)
    {
        var rule = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, right, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny);
        DirectorySecurity rules = folder.GetAccessControl();
        rules.AddAccessRule(rule);
        folder.SetAccessControl(rules);
        return rule;
    }

    private static void RemoveRuleOnWindows(DirectoryInfo folder, FileSystemAccessRule rule)
    {
        DirectorySecurity rules = folder.GetAccessControl();
        rules.RemoveAccessRule(rule);
        folder.SetAccessControl(rules);
    }

    private sealed class StaticKeyStore(byte[] key) : IInstallationKeyStore
    {
        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(key.ToArray());

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(key.ToArray());
    }
}
