using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Configuration;
using Microsoft.Win32.SafeHandles;
using NUnit.Framework;

#pragma warning disable CA1416 // The Unix file modes and Windows ACL APIs are guarded by OperatingSystem checks.

namespace Supprocom.Secrets.Tests;

/// <summary>An installed app in a folder of its own, on a machine that has no key yet and sets none of our variables.</summary>
[NonParallelizable]
public abstract class AppFixture
{
    private readonly Dictionary<string, string?> _variables = [];
    private string[] _containerMarkers = [];
    private Func<string> _dataFolder = InstallationKeys.DataFolder;
    private Func<string> _appFolder = ProviderResolver.AppFolder;
    private Func<string, uint?, uint?> _linkOwnerOf = SecretFolder.LinkOwnerOf;
    private Func<SecretFile, uint?> _keyOwnerOf = InstallationKeys.KeyOwnerOf;
    private Func<SafeFileHandle, uint, uint, bool> _changeOwner = FilePermissionSnapshot.ChangeOwner;

    protected string _root = "", _app = "";

    /// <summary>XDG_DATA_HOME of this machine.</summary>
    protected string Machine => Path.Combine(_root, "this-machine");

    protected string KeyFolder => Path.Combine(Machine, "Supprocom.Secrets", "keys");

    protected string Env => Path.Combine(_app, ".env");

    protected string DevEnv => Path.Combine(_app, ".dev.env");

    protected string OldKey => Path.Combine(_app, ".installation.key");

    [SetUp]
    public void CreateInstalledApp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-app-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _containerMarkers = InstallationKeys.ContainerMarkers;
        _dataFolder = InstallationKeys.DataFolder;
        _appFolder = ProviderResolver.AppFolder;
        _linkOwnerOf = SecretFolder.LinkOwnerOf;
        _keyOwnerOf = InstallationKeys.KeyOwnerOf;
        _changeOwner = FilePermissionSnapshot.ChangeOwner;
        InstallationKeys.ContainerMarkers = [];
        Variable("XDG_DATA_HOME", Machine);
        if (OperatingSystem.IsWindows())
            InstallationKeys.DataFolder = () => Environment.GetEnvironmentVariable("XDG_DATA_HOME")!;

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
    public void DeleteInstalledApp()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        InstallationKeys.ContainerMarkers = _containerMarkers;
        InstallationKeys.DataFolder = _dataFolder;
        ProviderResolver.AppFolder = _appFolder;
        SecretFolder.LinkOwnerOf = _linkOwnerOf;
        InstallationKeys.KeyOwnerOf = _keyOwnerOf;
        FilePermissionSnapshot.ChangeOwner = _changeOwner;
        Disk.FlushedHook = null;
        Disk.ErrorHook = null;
        Disk.SyncedHook = null;
        Disk.BeforeNewNameHook = null;
        Disk.BeforeRenameHook = null;
        Disk.CreatedHook = null;
        Disk.BeforeRightsHook = null;
        SecretFolder.StatxIsMissing = false;
        SecretFolder.HardLinksAreMissing = false;
        SecretFolder.RenameAlwaysReplaces = false;
        SecretFileRuntime.ImportPreservationBeforeInstallHook = null;
        SecretFileRuntime.UnprotectBeforeInstallHook = null;
        SecretFileRuntime.BeforeChangeKeyStepHook = null;
        FileInstallationKeyStore.LegacyKeyMigrationBeforeInstallHook = null;
        if (!OperatingSystem.IsWindows())
            MakeWritable(_root);
        Directory.Delete(_root, recursive: true);
    }

    protected void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    protected void Write(string text) => File.WriteAllText(Env, text);

    protected static SupprocomSecretsOptions OptionsFor(string folder)
    {
        var options = new SupprocomSecretsOptions { OnNotice = _ => { } };
        options.File.Directory = folder;
        return options;
    }

    protected SupprocomSecretsOptions Options(SecretFileProtection? protection = null, string? environment = null)
    {
        SupprocomSecretsOptions options = OptionsFor(_app);
        options.File.Protection = protection;
        options.EnvironmentName = environment;
        return options;
    }

    protected IConfigurationRoot Start(SupprocomSecretsOptions? options = null, ISecretStoreProvider? provider = null)
    {
        IConfigurationBuilder builder = new ConfigurationBuilder();
        if (provider is not null)
            builder.AddSupprocomSecretsProvider(provider);
        return builder.AddSupprocomSecrets(options ?? Options()).Build();
    }

    protected static string Code(Action action) =>
        Assert.Throws<SupprocomSecretsException>(() => action())!.Code;

    protected static string CodeOf(Func<Task> action) =>
        Assert.ThrowsAsync<SupprocomSecretsException>(() => action())!.Code;

    /// <summary>Takes a right from this account, which stops an administrator as well.</summary>
    protected static FileSystemAccessRule DenyOnWindows(FileSystemInfo item, FileSystemRights right, InheritanceFlags inheritance = InheritanceFlags.None)
    {
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        var rule = new FileSystemAccessRule(current.User!, right, inheritance, PropagationFlags.None, AccessControlType.Deny);
        if (item is DirectoryInfo folder)
        {
            DirectorySecurity rules = folder.GetAccessControl();
            rules.AddAccessRule(rule);
            folder.SetAccessControl(rules);
        }
        else
        {
            FileSecurity rules = ((FileInfo)item).GetAccessControl();
            rules.AddAccessRule(rule);
            ((FileInfo)item).SetAccessControl(rules);
        }

        return rule;
    }

    protected static void RemoveRuleOnWindows(FileSystemInfo item, FileSystemAccessRule rule)
    {
        if (item is DirectoryInfo folder)
        {
            DirectorySecurity rules = folder.GetAccessControl();
            rules.RemoveAccessRule(rule);
            folder.SetAccessControl(rules);
        }
        else
        {
            FileSecurity rules = ((FileInfo)item).GetAccessControl();
            rules.RemoveAccessRule(rule);
            ((FileInfo)item).SetAccessControl(rules);
        }
    }

    /// <summary>Kills the process if it still runs.</summary>
    protected static void Stop(Process process)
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

    protected static async Task WaitForAsync(Process process, string file)
    {
        var waited = Stopwatch.StartNew();
        while (!File.Exists(file))
        {
            if (process.HasExited && !File.Exists(file))
            {
                KeyChangeProcess.ProcessOutcome outcome = await KeyChangeProcess.WaitAsync(process);
                Assert.Fail($"Held process exited before writing '{file}' (exit {outcome.ExitCode}).\n{outcome.StandardOutput}\n{outcome.StandardError}");
            }

            if (waited.Elapsed > TimeSpan.FromSeconds(30))
                Assert.Fail($"Timed out waiting for '{file}'.");

            await Task.Delay(10);
        }
    }

    /// <summary>A test may have closed a folder to this account, which would keep it from being deleted.</summary>
    private static void MakeWritable(string folder)
    {
        const UnixFileMode all = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        UnixFileMode mode = File.GetUnixFileMode(folder);
        if ((mode & all) != all)
            File.SetUnixFileMode(folder, mode | all);
        foreach (string child in Directory.GetDirectories(folder))
        {
            if (new DirectoryInfo(child).LinkTarget is null)
                MakeWritable(child);
        }
    }
}
