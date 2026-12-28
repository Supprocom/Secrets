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

            string? settingsDir = null;
            string? outPath = null;
            bool seed = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--seed")
                    seed = true;
                else if (args[i] == "--out" && i + 1 < args.Length)
                    outPath = args[++i];
                else if (settingsDir is null)
                    settingsDir = args[i];
            }

            settingsDir ??= Environment.GetEnvironmentVariable("SETTINGS_DIR");
            if (string.IsNullOrWhiteSpace(settingsDir))
            {
                Console.Error.WriteLine("Missing settings directory.");
                return 1;
            }

            if (seed)
            {
                Directory.CreateDirectory(settingsDir);
                string envPath = Path.Combine(settingsDir, ".env");
                if (!File.Exists(envPath))
                    File.WriteAllText(envPath, "Mail__Host=mail.test\n", new UTF8Encoding(false));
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
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
                string temp = outPath + ".tmp";
                File.WriteAllText(temp, text, new UTF8Encoding(false));
                File.Move(temp, outPath, overwrite: true);
            }

            return exitCode;
            """);

        PackageAcceptanceTests.RunProcess(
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
        RequireSystemdAndSudo();
        string publishDir = ProbeApp.Value.PublishDirectory;
        string dotnet = ResolveDotnet();
        string name = NewName();
        string app = $"/opt/{name}";
        string home = $"/var/lib/{name}";
        try
        {
            CopyAppToLinux(publishDir, app, worldReadable: false);
            RunArgs("sudo", ["-n", "useradd", "--system", "--home-dir", home, "--create-home", "--shell", "/usr/sbin/nologin", name], expectedExitCode: 0);
            WritePlainEnvLinux(app);
            RunArgs("sudo", ["-n", "chown", "-R", $"{name}:{name}", app, home], expectedExitCode: 0);

            string[] properties = [$"User={name}", $"WorkingDirectory={app}", $"Environment=HOME={home}"];
            string[] command = [dotnet, $"{app}/ServiceProbe.dll", app];

            PackageAcceptanceTests.ProcessResult first = RunSystemd(properties, command, expectedExitCode: 0);
            Assert.That(first.StandardOutput, Does.Contain("VALUE=mail.test"), first.CombinedOutput);

            string keysDir = $"{home}/.local/share/Supprocom.Secrets/keys";
            HashSet<string> keys = ListKeysLinux(keysDir);
            Assert.That(keys, Has.Count.EqualTo(1), $"Expected one key in '{keysDir}'.");
            string keyFile = keys.Single();
            string modeText = RunArgs("sudo", ["-n", "stat", "-c", "%a", keyFile], expectedExitCode: 0).StandardOutput.Trim();
            Assert.That(
                (UnixFileMode)Convert.ToInt32(modeText, 8),
                Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite),
                keyFile);

            PackageAcceptanceTests.ProcessResult second = RunSystemd(properties, command, expectedExitCode: 0);
            Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);
            Assert.That(second.StandardOutput, Does.Not.Contain("NOTICE=KeyCreated"), second.CombinedOutput);
        }
        finally
        {
            TryRunArgs("sudo", ["-n", "userdel", "-r", name]);
            TryRunArgs("sudo", ["-n", "rm", "-rf", app, home]);
        }
    }

    [Test]
    public void AServiceWithoutALastingAccount()
    {
        RequireSystemdAndSudo();
        string publishDir = ProbeApp.Value.PublishDirectory;
        string dotnet = ResolveDotnet();
        string name = NewName();
        string app = $"/opt/{name}";
        string stateDir = $"/var/lib/{name}";
        string privateStateDir = $"/var/lib/private/{name}";
        try
        {
            CopyAppToLinux(publishDir, app, worldReadable: true);

            string[] properties = ["DynamicUser=yes", $"StateDirectory={name}", $"WorkingDirectory={app}"];
            string[] command =
            [
                "/bin/sh",
                "-c",
                "mkdir -p \"$STATE_DIRECTORY/settings\" && exec \"$1\" \"$2/ServiceProbe.dll\" \"$STATE_DIRECTORY/settings\" --seed",
                "_",
                dotnet,
                app
            ];

            PackageAcceptanceTests.ProcessResult first = RunSystemd(properties, command, expectedExitCode: 0);
            Assert.That(first.StandardOutput, Does.Contain("VALUE=mail.test"), first.CombinedOutput);

            PackageAcceptanceTests.ProcessResult second = RunSystemd(properties, command, expectedExitCode: 0);
            Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);

            string keysDir = $"{stateDir}/Supprocom.Secrets/keys";
            HashSet<string> keys = ListKeysLinux(keysDir);
            Assert.That(keys, Has.Count.EqualTo(1), $"Expected one key in '{keysDir}'.");
        }
        finally
        {
            TryRunArgs("sudo", ["-n", "rm", "-rf", app, stateDir, privateStateDir]);
        }
    }

    [Test]
    public void AHomeInsideTheAppsFolder()
    {
        RequireSystemdAndSudo();
        string publishDir = ProbeApp.Value.PublishDirectory;
        string dotnet = ResolveDotnet();
        string name = NewName();
        string app = $"/opt/{name}";
        string stateDir = $"/var/lib/{name}";
        string privateStateDir = $"/var/lib/private/{name}";
        try
        {
            CopyAppToLinux(publishDir, app, worldReadable: false);
            RunArgs("sudo", ["-n", "useradd", "--system", "--home-dir", app, "--no-create-home", "--shell", "/usr/sbin/nologin", name], expectedExitCode: 0);
            WritePlainEnvLinux(app);
            RunArgs("sudo", ["-n", "chown", "-R", $"{name}:{name}", app], expectedExitCode: 0);

            string[] command = [dotnet, $"{app}/ServiceProbe.dll", app];
            string[] withoutState = [$"User={name}", $"WorkingDirectory={app}", $"Environment=HOME={app}"];

            PackageAcceptanceTests.ProcessResult first = RunSystemd(withoutState, command);
            Assert.That(first.ExitCode, Is.EqualTo(2), first.CombinedOutput);
            Assert.That(first.StandardOutput, Does.Contain("ERROR=KeyLocationInAppFolder|"), first.CombinedOutput);

            string envAfterFailure = RunArgs("sudo", ["-n", "cat", $"{app}/.env"], expectedExitCode: 0).StandardOutput;
            Assert.That(envAfterFailure, Is.EqualTo(PlainEnv));

            string[] withState = [$"User={name}", $"WorkingDirectory={app}", $"Environment=HOME={app}", $"StateDirectory={name}"];
            PackageAcceptanceTests.ProcessResult second = RunSystemd(withState, command, expectedExitCode: 0);
            Assert.That(second.StandardOutput, Does.Contain("VALUE=mail.test"), second.CombinedOutput);
        }
        finally
        {
            TryRunArgs("sudo", ["-n", "userdel", name]);
            TryRunArgs("sudo", ["-n", "rm", "-rf", app, stateDir, privateStateDir]);
        }
    }

    [Test]
    public void AnAdministratorWasFirst()
    {
        RequireSystemdAndSudo();
        string publishDir = ProbeApp.Value.PublishDirectory;
        string dotnet = ResolveDotnet();
        string name = NewName();
        string app = $"/opt/{name}";
        string home = $"/var/lib/{name}";
        string? createdRootKey = null;
        try
        {
            CopyAppToLinux(publishDir, app, worldReadable: false);
            RunArgs("sudo", ["-n", "useradd", "--system", "--home-dir", home, "--create-home", "--shell", "/usr/sbin/nologin", name], expectedExitCode: 0);
            WritePlainEnvLinux(app);
            RunArgs("sudo", ["-n", "chown", "-R", $"{name}:{name}", app, home], expectedExitCode: 0);

            string rootKeysDir = RunArgs(
                "sudo",
                ["-n", "-H", "/bin/sh", "-c", "printf '%s' \"${XDG_DATA_HOME:-$HOME/.local/share}/Supprocom.Secrets/keys\""],
                expectedExitCode: 0).StandardOutput.Trim();
            HashSet<string> existingRootKeys = ListKeysLinux(rootKeysDir);

            PackageAcceptanceTests.ProcessResult asRoot = RunArgs(
                "sudo",
                ["-n", "-H", dotnet, $"{app}/ServiceProbe.dll", app],
                expectedExitCode: 0);
            Assert.That(asRoot.StandardOutput, Does.Contain("VALUE=mail.test"), asRoot.CombinedOutput);
            RunArgs("sudo", ["-n", "chown", $"{name}:{name}", $"{app}/.env"], expectedExitCode: 0);

            string envText = RunArgs("sudo", ["-n", "cat", $"{app}/.env"], expectedExitCode: 0).StandardOutput;
            Match match = Regex.Match(envText, @"encrypted:v1:([0-9a-f]{8}):");
            Assert.That(match.Success, Is.True, $"Expected encrypted value in .env, got:{Environment.NewLine}{envText}");
            string keyId = match.Groups[1].Value;
            string rootKeyPath = $"{rootKeysDir}/{keyId}.key";
            if (!existingRootKeys.Contains(rootKeyPath))
                createdRootKey = rootKeyPath;

            string[] properties = [$"User={name}", $"WorkingDirectory={app}", $"Environment=HOME={home}"];
            string[] command = [dotnet, $"{app}/ServiceProbe.dll", app];

            string userKeysDir = $"{home}/.local/share/Supprocom.Secrets/keys";
            PackageAcceptanceTests.ProcessResult denied = RunSystemd(properties, command);
            Assert.That(denied.ExitCode, Is.EqualTo(2), denied.CombinedOutput);
            Assert.That(denied.StandardOutput, Does.Contain("ERROR=InstallationKeyUnavailable|"), denied.CombinedOutput);
            Assert.That(denied.StandardOutput, Does.Contain($"{keyId}.key"), denied.CombinedOutput);
            Assert.That(denied.StandardOutput, Does.Contain(userKeysDir), denied.CombinedOutput);

            string userKeyPath = $"{userKeysDir}/{keyId}.key";
            RunArgs("sudo", ["-n", "mkdir", "-p", userKeysDir], expectedExitCode: 0);
            RunArgs("sudo", ["-n", "cp", rootKeyPath, userKeyPath], expectedExitCode: 0);
            RunArgs("sudo", ["-n", "chown", "-R", $"{name}:{name}", $"{home}/.local"], expectedExitCode: 0);
            RunArgs("sudo", ["-n", "chmod", "700", userKeysDir], expectedExitCode: 0);
            RunArgs("sudo", ["-n", "chmod", "600", userKeyPath], expectedExitCode: 0);

            PackageAcceptanceTests.ProcessResult recovered = RunSystemd(properties, command, expectedExitCode: 0);
            Assert.That(recovered.StandardOutput, Does.Contain("VALUE=mail.test"), recovered.CombinedOutput);
        }
        finally
        {
            if (createdRootKey is not null)
                TryRunArgs("sudo", ["-n", "rm", "-f", createdRootKey]);
            TryRunArgs("sudo", ["-n", "userdel", "-r", name]);
            TryRunArgs("sudo", ["-n", "rm", "-rf", app, home]);
        }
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
            RunArgs(
                "schtasks",
                ["/Create", "/TN", name, "/TR", taskCommand, "/SC", "ONCE", "/ST", "00:00", "/RU", @"NT AUTHORITY\LocalService", "/F"],
                expectedExitCode: 0);

            string first = RunScheduledTask(name, resultFile);
            Assert.That(first, Does.Contain("VALUE=mail.test"), first);

            Thread.Sleep(500);

            string second = RunScheduledTask(name, resultFile);
            Assert.That(second, Does.Contain("VALUE=mail.test"), second);

            Assert.That(Directory.Exists(localServiceKeysDir), Is.True, localServiceKeysDir);
            string[] createdKeys = [.. Directory.GetFiles(localServiceKeysDir, "*.key").Where(k => !existingKeys.Contains(k))];
            Assert.That(createdKeys, Has.Length.EqualTo(1), localServiceKeysDir);

            userCreated = true;
            RunArgs("net", ["user", ordinaryUser, password, "/add"], expectedExitCode: 0);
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
                TryRunArgs("schtasks", ["/Delete", "/TN", name, "/F"]);
            if (userCreated)
                TryRunArgs("net", ["user", ordinaryUser, "/delete"]);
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
            var startInfo = new ProcessStartInfo
            {
                FileName = "sudo",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            startInfo.ArgumentList.Add("-n");
            startInfo.ArgumentList.Add("true");
            using var process = new Process { StartInfo = startInfo };
            if (!process.Start())
                return false;
            _ = process.StandardOutput.ReadToEndAsync();
            _ = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(TimeSpan.FromSeconds(5)))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }

                return false;
            }

            return process.ExitCode == 0;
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

    private static void CopyAppToLinux(string publishDir, string app, bool worldReadable)
    {
        RunArgs("sudo", ["-n", "mkdir", "-p", app], expectedExitCode: 0);
        RunArgs("sudo", ["-n", "cp", "-r", $"{publishDir}/.", app], expectedExitCode: 0);
        if (worldReadable)
            RunArgs("sudo", ["-n", "chmod", "-R", "a+rX", app], expectedExitCode: 0);
    }

    private static void WritePlainEnvLinux(string app) =>
        RunArgs("sudo", ["-n", "/bin/sh", "-c", "printf 'Mail__Host=mail.test\\n' > \"$1/.env\"", "_", app], expectedExitCode: 0);

    private static PackageAcceptanceTests.ProcessResult RunSystemd(
        string[] properties,
        string[] command,
        int? expectedExitCode = null)
    {
        List<string> args = ["-n", "systemd-run", "--wait", "--pipe", "--collect"];
        foreach (string property in properties)
        {
            args.Add("-p");
            args.Add(property);
        }

        args.AddRange(command);
        return RunArgs("sudo", args, expectedExitCode: expectedExitCode);
    }

    private static HashSet<string> ListKeysLinux(string directory)
    {
        PackageAcceptanceTests.ProcessResult result = RunArgs(
            "sudo",
            ["-n", "find", "-L", directory, "-maxdepth", "1", "-name", "*.key"]);
        if (result.ExitCode != 0)
            return [];
        return result.StandardOutput
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static string RunScheduledTask(string name, string resultFile)
    {
        if (File.Exists(resultFile))
            File.Delete(resultFile);
        RunArgs("schtasks", ["/Run", "/TN", name], expectedExitCode: 0);
        var elapsed = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromMinutes(1);
        while (elapsed.Elapsed < timeout)
        {
            if (File.Exists(resultFile))
                return File.ReadAllText(resultFile);
            Thread.Sleep(250);
        }

        PackageAcceptanceTests.ProcessResult query = RunArgs("schtasks", ["/Query", "/TN", name, "/V", "/FO", "LIST"]);
        Assert.Fail($"Scheduled task '{name}' did not write '{resultFile}' within {timeout.TotalSeconds:0} seconds.{Environment.NewLine}{query.CombinedOutput}");
        return string.Empty;
    }

    private static void CopyDirectory(string sourceDir, string destinationDir)
    {
        Directory.CreateDirectory(destinationDir);
        foreach (string file in Directory.GetFiles(sourceDir))
            File.Copy(file, Path.Combine(destinationDir, Path.GetFileName(file)), overwrite: true);
        foreach (string directory in Directory.GetDirectories(sourceDir))
            CopyDirectory(directory, Path.Combine(destinationDir, Path.GetFileName(directory)));
    }

    private static PackageAcceptanceTests.ProcessResult RunArgs(
        string fileName,
        IReadOnlyList<string> arguments,
        string? workingDirectory = null,
        int? expectedExitCode = null,
        TimeSpan? limit = null)
    {
        TimeSpan allowed = limit ?? TimeSpan.FromMinutes(1);
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            WorkingDirectory = workingDirectory ?? Path.GetTempPath(),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (string argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        Assert.That(process.Start(), Is.True, $"Unable to start {fileName}.");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(allowed))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }

            Assert.Fail($"Process '{fileName} {string.Join(' ', arguments)}' didn't finish within {allowed.TotalSeconds:0.###} seconds.");
        }

        if (!Task.WaitAll([output, error], allowed))
        {
            throw new TimeoutException(
                $"'{fileName} {string.Join(' ', arguments)}' ended, but its output is still open after {allowed.TotalSeconds:0.###} seconds.");
        }

        var result = new PackageAcceptanceTests.ProcessResult(process.ExitCode, output.Result, error.Result);
        if (expectedExitCode.HasValue)
            Assert.That(result.ExitCode, Is.EqualTo(expectedExitCode.Value), result.CombinedOutput);
        return result;
    }

    private static void TryRunArgs(string fileName, IReadOnlyList<string> arguments)
    {
        try
        {
            RunArgs(fileName, arguments, limit: TimeSpan.FromSeconds(15));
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
            TryRunArgs("takeown", ["/F", path, "/A"]);
            TryRunArgs("icacls", [path, "/grant", "*S-1-5-32-544:F"]);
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

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out SafeAccessTokenHandle token);
}
#pragma warning restore CA1416
