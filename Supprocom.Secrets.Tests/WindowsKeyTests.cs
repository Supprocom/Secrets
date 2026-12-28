using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Configuration;
using Microsoft.Win32.SafeHandles;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>
/// A second, ordinary account tries to read the installation key. The test creates that account, so it runs only on
/// GitHub's throwaway Windows machine.
/// </summary>
[TestFixture]
public sealed class WindowsKeyTests
{
    [Test]
    public void AnotherOrdinaryAccountCannotReadTheKey()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
            Assert.Ignore("Creates a Windows account, so it runs only on GitHub's Windows machine.");
        else
            Check();
    }

    [Test]
    public void TheFoldersAboveAPathAreNotFlushedOnWindows()
    {
        if (!OperatingSystem.IsWindows())
            Assert.Ignore("Folders are flushed on Unix.");
        var flushed = new List<string>();
        Disk.FlushedHook = flushed.Add;
        try
        {
            SecretFolder.FlushAbove(Path.GetTempPath());
        }
        finally
        {
            Disk.FlushedHook = null;
        }

        Assert.That(flushed, Is.Empty);
    }

    [SupportedOSPlatform("windows")]
    private static void Check()
    {
        const string account = "supprocom-other";
        string password = $"aA1!{Convert.ToHexString(RandomNumberGenerator.GetBytes(5))}";
        string root = Directory.CreateDirectory(Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, $"supprocom-{Guid.NewGuid():N}")).FullName;
        PackageAcceptanceTests.RunProcess("net", $"user {account} {password} /add", root, expectedExitCode: 0);
        try
        {
            // Everyone may read this folder and whatever inherits from it, so only the key's own rules can stop the other account.
            var folder = new DirectoryInfo(root);
            DirectorySecurity rules = folder.GetAccessControl();
            rules.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            folder.SetAccessControl(rules);

            string configured = Path.Combine(root, "configured.key");
            Start(Path.Combine(root, "app1"), configured);
            Func<string> dataFolder = InstallationKeys.DataFolder;
            InstallationKeys.DataFolder = () => Path.Combine(root, "data");
            try
            {
                Start(Path.Combine(root, "app2"), null);
            }
            finally
            {
                InstallationKeys.DataFolder = dataFolder;
            }

            string created = Directory.GetFiles(Path.Combine(root, "data"), "*.key", SearchOption.AllDirectories).Single();
            string readable = Path.Combine(root, "readable.txt");
            File.WriteAllText(readable, "control");

            Assert.That(LogonUser(account, ".", password, 3, 0, out SafeAccessTokenHandle token), Is.True, new Win32Exception().Message);
            using (token)
            {
                WindowsIdentity.RunImpersonated(token, () =>
                {
                    Assert.That(WindowsIdentity.GetCurrent().Name, Does.EndWith(account));
                    Assert.That(File.ReadAllText(readable), Is.EqualTo("control"), "the other account can read ordinary files here");
                    foreach (string key in new[] { configured, created })
                        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllBytes(key), key);
                });
            }

            Assert.That(File.ReadAllBytes(created), Has.Length.EqualTo(32), "the app's own account still can");
        }
        finally
        {
            PackageAcceptanceTests.RunProcess("net", $"user {account} /delete", root);
            Directory.Delete(root, recursive: true);
        }
    }

    private static void Start(string directory, string? keyPath)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, ".env"), "Password=made-up\n");
        new ConfigurationBuilder().AddSupprocomSecrets(new()
        {
            File =
            {
                Directory = directory,
                InstallationKeyPath = keyPath,
                Protection = SecretFileProtection.InstallationBoundAesGcm
            }
        }).Build();
    }

    [DllImport("advapi32.dll", EntryPoint = "LogonUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out SafeAccessTokenHandle token);
}
