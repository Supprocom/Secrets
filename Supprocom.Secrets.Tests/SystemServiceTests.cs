using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

#pragma warning disable CA1416
/// <summary>
/// Starts a published probe app under real systemd service accounts on Linux and under LocalService on Windows.
/// </summary>
[TestFixture]
[NonParallelizable]
public sealed class SystemServiceTests
{
    private const string Prefix = "supprocom-test-";
    private const string PlainEnv = "Mail__Host=mail.test\n";

    private static readonly Lazy<(string Root, string PublishDirectory)> ProbeApp = new(() =>
    {
        string root = Directory.CreateTempSubdirectory("supprocom-service-probe-").FullName;
        string source = Path.Combine(root, "src");
        string publish = Path.Combine(root, "publish");
        string projectPath = Path.Combine(source, "ServiceProbe.csproj");
        string supprocomProject = Path.Combine(
            PackageAcceptanceTests.FindRepositoryRoot(),
            "Supprocom.Secrets",
            "Supprocom.Secrets.csproj");

        PackageAcceptanceTests.Write(
            projectPath,
            $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <Nullable>enable</Nullable>
                <ImplicitUsings>enable</ImplicitUsings>
                <UseAppHost>false</UseAppHost>
              </PropertyGroup>
              <ItemGroup>
                <ProjectReference Include="{SecurityElement.Escape(supprocomProject)}" />
              </ItemGroup>
            </Project>
            """);

        PackageAcceptanceTests.Write(
            Path.Combine(source, "Program.cs"),
            """
            using System.Text;
            using Microsoft.Extensions.Configuration;
            using Supprocom.Secrets;

            string settingsDir = args[0];
            string? outPath = args is [_, "--out", var path] ? path : null;
            if (args.Contains("--seed"))
            {
                Directory.CreateDirectory(settingsDir);
                string envPath = Path.Combine(settingsDir, ".env");
                if (!File.Exists(envPath))
                    File.WriteAllText(envPath, "Mail__Host=mail.test\n");
            }

            var notices = new List<SupprocomSecretsNotice>();
            var output = new StringBuilder();
            int exitCode = 0;
            try
            {
                IConfigurationRoot cfg = new ConfigurationBuilder()
                    .AddSupprocomSecrets(new()
                    {
                        File = { Directory = settingsDir },
                        OnNotice = notices.Add
                    })
                    .Build();
                output.AppendLine($"VALUE={cfg["Mail:Host"]}");
                foreach (SupprocomSecretsNotice notice in notices)
                    output.AppendLine($"NOTICE={notice.Code}");
            }
            catch (SupprocomSecretsException ex)
            {
                output.AppendLine($"ERROR={ex.Code}|{ex.Message}");
                exitCode = 2;
            }

            string text = output.ToString();
            Console.Write(text);
            if (outPath is not null)
            {
                File.WriteAllText(outPath + ".tmp", text);
                File.Move(outPath + ".tmp", outPath, overwrite: true);
            }

            return exitCode;
            """);

        TestProcess.Run(
            "dotnet",
            $"publish \"{projectPath}\" -c Release --nologo -o \"{publish}\" -p:UseAppHost=false",
            root,
            expectedExitCode: 0);
        return (root, publish);
    });

    [OneTimeTearDown]
    public void DeleteProbeApp()
    {
        if (ProbeApp.IsValueCreated)
            TryDeleteDirectory(ProbeApp.Value.Root);
    }

    [Test]
    public void AServiceWithItsOwnAccount()
    {
        using var service = new LinuxService();
        service.CreateAccount(service.State);

        TestProcess.ProcessResult first = service.Start(expectedExitCode: 0);
        Assert.That(first.StandardOutput, Does.Contain("VALUE=mail.test"), first.CombinedOutput);

        string keysDir = $"{service.Home}/.local/share/Supprocom.Secrets/keys";
        HashSet<string> keys = LinuxService.Keys(keysDir);
        Assert.That(keys, Has.Count.EqualTo(1), $"Expected one key in '{keysDir}'.");
        string keyFile = keys.Single();
        string modeText = Sudo("stat", "-c", "%a", keyFile).StandardOutput.Trim();
        Assert.That(
            (UnixFileMode)Convert.ToInt32(modeText, 8),
            Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite),
            keyFile);

        TestProcess.ProcessResult second = service.Start(expectedExitCode: 0);
        Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);
        Assert.That(second.StandardOutput, Does.Not.Contain("NOTICE=KeyCreated"), second.CombinedOutput);
    }

    [Test]
    public void AServiceWithoutALastingAccount()
    {
        using var service = new LinuxService();
        service.Install(worldReadable: true);

        string[] properties = ["DynamicUser=yes", $"StateDirectory={service.Name}", $"WorkingDirectory={service.App}"];
        string[] command =
        [
            "/bin/sh",
            "-c",
            "mkdir -p \"$STATE_DIRECTORY/settings\" && exec \"$1\" \"$2/ServiceProbe.dll\" \"$STATE_DIRECTORY/settings\" --seed",
            "_",
            service.Dotnet,
            service.App
        ];

        TestProcess.ProcessResult first = RunSystemd(properties, command, expectedExitCode: 0);
        Assert.That(first.StandardOutput, Does.Contain("VALUE=mail.test"), first.CombinedOutput);

        TestProcess.ProcessResult second = RunSystemd(properties, command, expectedExitCode: 0);
        Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);

        string keysDir = $"{service.State}/Supprocom.Secrets/keys";
        Assert.That(LinuxService.Keys(keysDir), Has.Count.EqualTo(1), $"Expected one key in '{keysDir}'.");
    }

    [Test]
    public void AHomeInsideTheAppsFolder()
    {
        using var service = new LinuxService();
        service.CreateAccount(service.App);

        TestProcess.ProcessResult first = service.Start(expectedExitCode: null);
        Assert.That(first.ExitCode, Is.EqualTo(2), first.CombinedOutput);
        Assert.That(first.StandardOutput, Does.Contain("ERROR=KeyLocationInAppFolder|"), first.CombinedOutput);

        string envAfterFailure = Sudo("cat", $"{service.App}/.env").StandardOutput;
        Assert.That(envAfterFailure, Is.EqualTo(PlainEnv));

        TestProcess.ProcessResult second = service.Start(0, $"StateDirectory={service.Name}");
        Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);
    }

    [Test]
    public void AnAdministratorWasFirst()
    {
        using var service = new LinuxService();
        service.CreateAccount(service.State);

        string rootKeysDir = Sudo("-H", "/bin/sh", "-c", "printf '%s' \"${XDG_DATA_HOME:-$HOME/.local/share}/Supprocom.Secrets/keys\"")
            .StandardOutput.Trim();
        HashSet<string> existingRootKeys = LinuxService.Keys(rootKeysDir);

        TestProcess.ProcessResult asRoot = Sudo("-H", service.Dotnet, $"{service.App}/ServiceProbe.dll", service.App);
        Assert.That(asRoot.StandardOutput, Does.Contain("VALUE=mail.test"), asRoot.CombinedOutput);
        Sudo("chown", $"{service.Name}:{service.Name}", $"{service.App}/.env");

        string envText = Sudo("cat", $"{service.App}/.env").StandardOutput;
        Match match = Regex.Match(envText, @"encrypted:v1:([0-9a-f]{8}):");
        Assert.That(match.Success, Is.True, $"Expected encrypted value in .env, got:{Environment.NewLine}{envText}");
        string keyId = match.Groups[1].Value;
        string rootKeyPath = $"{rootKeysDir}/{keyId}.key";
        if (!existingRootKeys.Contains(rootKeyPath))
            service.CreatedRootKey = rootKeyPath;

        string userKeysDir = $"{service.Home}/.local/share/Supprocom.Secrets/keys";
        TestProcess.ProcessResult denied = service.Start(expectedExitCode: null);
        Assert.That(denied.ExitCode, Is.EqualTo(2), denied.CombinedOutput);
        Assert.That(denied.StandardOutput, Does.Contain("ERROR=InstallationKeyUnavailable|"), denied.CombinedOutput);
        Assert.That(denied.StandardOutput, Does.Contain($"{keyId}.key"), denied.CombinedOutput);
        Assert.That(denied.StandardOutput, Does.Contain(userKeysDir), denied.CombinedOutput);

        string userKeyPath = $"{userKeysDir}/{keyId}.key";
        Sudo("mkdir", "-p", userKeysDir);
        Sudo("cp", rootKeyPath, userKeyPath);
        Sudo("chown", "-R", $"{service.Name}:{service.Name}", $"{service.Home}/.local");
        Sudo("chmod", "700", userKeysDir);
        Sudo("chmod", "600", userKeyPath);

        TestProcess.ProcessResult recovered = service.Start(expectedExitCode: 0);
        Assert.That(recovered.StandardOutput, Does.Contain("VALUE=mail.test"), recovered.CombinedOutput);
    }

    [Test]
    public void AWindowsServiceAccount()
    {
        if (!OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess)
            Assert.Ignore("Requires Windows administrator rights.");

        string publishDir = ProbeApp.Value.PublishDirectory;
        string dotnet = ResolveDotnet();
        string id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
        string name = $"{Prefix}{id}";
        // Windows account names are limited to 20 characters.
        string ordinaryUser = $"{Prefix}u{id[..4]}";
        string password = $"aA1!{Convert.ToHexString(RandomNumberGenerator.GetBytes(5))}";
        string app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), name);
        string resultFile = Path.Combine(app, "result.txt");
        string localServiceKeysDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "ServiceProfiles",
            "LocalService",
            "AppData",
            "Local",
            "Supprocom.Secrets",
            "keys");
        HashSet<string> existingKeys = Directory.Exists(localServiceKeysDir)
            ? Directory.GetFiles(localServiceKeysDir, "*.key").ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool taskCreated = false;
        bool userCreated = false;
        try
        {
            Directory.CreateDirectory(app);
            var folder = new DirectoryInfo(app);
            DirectorySecurity rules = folder.GetAccessControl();
            rules.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null),
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            folder.SetAccessControl(rules);

            CopyDirectory(publishDir, app);
            File.WriteAllText(Path.Combine(app, ".env"), PlainEnv, new UTF8Encoding(false));

            string taskCommand = $"\"{dotnet}\" \"{Path.Combine(app, "ServiceProbe.dll")}\" \"{app}\" --out \"{resultFile}\"";
            taskCreated = true;
            Run("schtasks", "/Create", "/TN", name, "/TR", taskCommand, "/SC", "ONCE", "/ST", "00:00", "/RU", @"NT AUTHORITY\LocalService", "/F");

            string first = RunScheduledTask(name, resultFile);
            Assert.That(first, Does.Contain("VALUE=mail.test"), first);

            Thread.Sleep(500);

            string second = RunScheduledTask(name, resultFile);
            Assert.That(second, Does.Contain("VALUE=mail.test"), second);

            Assert.That(Directory.Exists(localServiceKeysDir), Is.True, localServiceKeysDir);
            string[] createdKeys = [.. Directory.GetFiles(localServiceKeysDir, "*.key").Where(k => !existingKeys.Contains(k))];
            Assert.That(createdKeys, Has.Length.EqualTo(1), localServiceKeysDir);

            userCreated = true;
            Run("net", "user", ordinaryUser, password, "/add");
            Assert.That(LogonUser(ordinaryUser, ".", password, 3, 0, out SafeAccessTokenHandle token), Is.True, new Win32Exception().Message);
            using (token)
            {
                WindowsIdentity.RunImpersonated(token, () =>
                {
                    Assert.That(WindowsIdentity.GetCurrent().Name, Does.EndWith(ordinaryUser).IgnoreCase);
                    foreach (string key in createdKeys)
                        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllBytes(key), key);
                });
            }
        }
        finally
        {
            if (taskCreated)
                TryRun("schtasks", "/Delete", "/TN", name, "/F");
            if (userCreated)
                TryRun("net", "user", ordinaryUser, "/delete");
            TryDeleteDirectory(app);
            if (Directory.Exists(localServiceKeysDir))
            {
                foreach (string key in Directory.GetFiles(localServiceKeysDir, "*.key"))
                {
                    if (!existingKeys.Contains(key))
                        TryDeleteWindowsProtectedFile(key);
                }
            }
        }
    }

    private static void RequireSystemdAndSudo()
    {
        if (!OperatingSystem.IsLinux() || !Directory.Exists("/run/systemd/system") || !CanSudo())
            Assert.Ignore("Requires Linux systemd and passwordless sudo.");
    }

    private static bool CanSudo()
    {
        try
        {
            return TestProcess.Run("sudo", ["-n", "true"], Path.GetTempPath(), limit: TimeSpan.FromSeconds(5)).ExitCode == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static string NewName() => $"{Prefix}{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}";

    private static string ResolveDotnet()
    {
        string name = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet";
        if (Environment.GetEnvironmentVariable("DOTNET_ROOT") is { Length: > 0 } root)
        {
            string candidate = Path.Combine(root, name);
            if (File.Exists(candidate))
                return candidate;
        }

        foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = Path.Combine(dir, name);
            if (File.Exists(candidate))
                return candidate;
        }

        return name;
    }

    private static TestProcess.ProcessResult Run(string fileName, params string[] arguments) =>
        TestProcess.Run(fileName, arguments, Path.GetTempPath(), expectedExitCode: 0, limit: TimeSpan.FromMinutes(1));

    private static TestProcess.ProcessResult Sudo(params string[] arguments) => Run("sudo", ["-n", .. arguments]);

    private static TestProcess.ProcessResult RunSystemd(string[] properties, string[] command, int? expectedExitCode)
    {
        string[] arguments = ["-n", "systemd-run", "--wait", "--pipe", "--collect", .. properties.SelectMany(p => new[] { "-p", p }), .. command];
        return TestProcess.Run("sudo", arguments, Path.GetTempPath(), expectedExitCode, limit: TimeSpan.FromMinutes(1));
    }

    private static string RunScheduledTask(string name, string resultFile)
    {
        if (File.Exists(resultFile))
            File.Delete(resultFile);
        Run("schtasks", "/Run", "/TN", name);
        var elapsed = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromMinutes(1);
        while (elapsed.Elapsed < timeout)
        {
            if (File.Exists(resultFile))
                return File.ReadAllText(resultFile);
            Thread.Sleep(250);
        }

        TestProcess.ProcessResult query = TestProcess.Run("schtasks", ["/Query", "/TN", name, "/V", "/FO", "LIST"], Path.GetTempPath());
        Assert.Fail($"Scheduled task '{name}' did not write '{resultFile}' within {timeout.TotalSeconds:0} seconds.{Environment.NewLine}{query.CombinedOutput}");
        return string.Empty;
    }

    private static void CopyDirectory(string sourceDir, string destinationDir)
    {
        foreach (string file in Directory.GetFiles(sourceDir, "*", SearchOption.AllDirectories))
        {
            string copy = Path.Combine(destinationDir, Path.GetRelativePath(sourceDir, file));
            Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
            File.Copy(file, copy, overwrite: true);
        }
    }

    private static void TryRun(string fileName, params string[] arguments)
    {
        try
        {
            TestProcess.Run(fileName, arguments, Path.GetTempPath(), limit: TimeSpan.FromSeconds(15));
        }
        catch (Exception)
        {
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (Exception)
        {
        }
    }

    private static void TryDeleteWindowsProtectedFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (UnauthorizedAccessException)
        {
            TryRun("takeown", "/F", path, "/A");
            TryRun("icacls", path, "/grant", "*S-1-5-32-544:F");
            try
            {
                File.Delete(path);
            }
            catch (Exception)
            {
            }
        }
        catch (Exception)
        {
        }
    }

    /// <summary>
    /// A published app and perhaps an account for one test on this machine. Disposing removes all that the test made.
    /// </summary>
    private sealed class LinuxService : IDisposable
    {
        private readonly string _published;
        private string[]? _removeAccount;

        public LinuxService()
        {
            RequireSystemdAndSudo();
            _published = ProbeApp.Value.PublishDirectory;
            Dotnet = ResolveDotnet();
            Name = NewName();
            Home = State;
        }

        public string Dotnet { get; }

        public string Name { get; }

        public string App => $"/opt/{Name}";

        public string State => $"/var/lib/{Name}";

        public string Home { get; private set; }

        public string? CreatedRootKey { get; set; }

        public void Install(bool worldReadable)
        {
            Sudo("mkdir", "-p", App);
            Sudo("cp", "-r", $"{_published}/.", App);
            if (worldReadable)
                Sudo("chmod", "-R", "a+rX", App);
        }

        /// <summary>Installs the app with a plain .env for a new account, whose home may be the app's folder.</summary>
        public void CreateAccount(string home)
        {
            Install(worldReadable: false);
            Home = home;
            bool inApp = home == App;
            // Set before the account is made, so that a useradd that failed halfway is cleaned up too.
            _removeAccount = inApp ? ["userdel", Name] : ["userdel", "-r", Name];
            Sudo("useradd", "--system", "--home-dir", home, inApp ? "--no-create-home" : "--create-home", "--shell", "/usr/sbin/nologin", Name);
            Sudo("/bin/sh", "-c", "printf 'Mail__Host=mail.test\\n' > \"$1/.env\"", "_", App);
            Sudo(["chown", "-R", $"{Name}:{Name}", .. inApp ? [App] : new[] { App, home }]);
        }

        /// <summary>Starts the app under the account, with these properties as well.</summary>
        public TestProcess.ProcessResult Start(int? expectedExitCode, params string[] properties) =>
            RunSystemd(
                [$"User={Name}", $"WorkingDirectory={App}", $"Environment=HOME={Home}", .. properties],
                [Dotnet, $"{App}/ServiceProbe.dll", App],
                expectedExitCode);

        public static HashSet<string> Keys(string folder)
        {
            TestProcess.ProcessResult result = TestProcess.Run(
                "sudo", ["-n", "find", "-L", folder, "-maxdepth", "1", "-name", "*.key"], Path.GetTempPath(), limit: TimeSpan.FromMinutes(1));
            if (result.ExitCode != 0)
                return [];
            return result.StandardOutput
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToHashSet(StringComparer.Ordinal);
        }

        public void Dispose()
        {
            if (CreatedRootKey is not null)
                TryRun("sudo", "-n", "rm", "-f", CreatedRootKey);
            if (_removeAccount is not null)
                TryRun("sudo", ["-n", .. _removeAccount]);
            TryRun("sudo", "-n", "rm", "-rf", App, State, $"/var/lib/private/{Name}");
        }
    }

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out SafeAccessTokenHandle token);
}
#pragma warning restore CA1416
