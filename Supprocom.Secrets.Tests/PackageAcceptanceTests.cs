using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Xml.Linq;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

[TestFixture]
public sealed class PackageAcceptanceTests
{
    internal static string PackageVersion { get; } = typeof(SupprocomSecretsOptions).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];

    /// <summary>The packages of the current sources, packed once for the whole run.</summary>
    internal static Lazy<string> Feed { get; } = new(() =>
    {
        string feed = Directory.CreateTempSubdirectory("supprocom-feed-").FullName;
        foreach (string project in new[] { "Supprocom.Secrets", "Supprocom.Secrets.AzureKeyVault" })
            RunProcess("dotnet", $"pack {project} -c Release --nologo -o \"{feed}\"", FindRepositoryRoot(), expectedExitCode: 0);
        return feed;
    });

    [Test]
    public void PackedArtifactIsSourceMappedAndContainsOnlyPortableBuildAssets()
    {
        string repository = FindRepositoryRoot();
        string packagePath = GetPackagePath();

        using FileStream stream = File.OpenRead(packagePath);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        string[] entryNames = archive.Entries.Select(entry => entry.FullName).ToArray();
        Assert.That(entryNames, Does.Contain("lib/net10.0/Supprocom.Secrets.dll"));
        Assert.That(entryNames, Does.Contain("buildTransitive/net10.0/Supprocom.Secrets.props"));
        Assert.That(entryNames, Does.Contain("buildTransitive/net10.0/Supprocom.Secrets.targets"));
        Assert.That(
            entryNames.Any(name => Path.GetFileName(name).Equals(".env", StringComparison.OrdinalIgnoreCase)),
            Is.False);
        Assert.That(
            entryNames.Any(name => Path.GetFileName(name).Equals(".dev.env", StringComparison.OrdinalIgnoreCase)),
            Is.False);
        Assert.That(
            entryNames.Any(name => Path.GetFileName(name).Equals(".env.development", StringComparison.OrdinalIgnoreCase)),
            Is.False);

        ZipArchiveEntry nuspec = archive.Entries.Single(
            entry => entry.FullName.Equals("Supprocom.Secrets.nuspec", StringComparison.OrdinalIgnoreCase));
        XDocument metadata;
        using (Stream nuspecStream = nuspec.Open())
            metadata = XDocument.Load(nuspecStream);

        string expectedCommit = RunProcess("git", "rev-parse HEAD", repository).StandardOutput.Trim();
        string? packageCommit = metadata
            .Descendants()
            .Single(element => element.Name.LocalName.Equals("repository", StringComparison.OrdinalIgnoreCase))
            .Attribute("commit")?
            .Value;
        Assert.That(packageCommit, Is.EqualTo(expectedCommit));
    }

    [TestCase("Supprocom.Secrets")]
    [TestCase("Supprocom.Secrets.AzureKeyVault")]
    public void AnAppForAnOlderDotNetIsToldSoAtRestore(string package)
    {
        string packagePath = GetPackagePath();
        using var root = new TemporaryDirectory();
        string consumer = Path.Combine(root.Path, "older-consumer");
        CreateConsumer(consumer, packagePath);
        string project = Path.Combine(consumer, "Consumer.csproj");
        Write(project, File.ReadAllText(project)
            .Replace("<TargetFramework>net10.0<", "<TargetFramework>net8.0<")
            .Replace("Include=\"Supprocom.Secrets\"", $"Include=\"{package}\""));
        ProcessResult restore = RunProcess(
            "dotnet",
            "restore Consumer.csproj --configfile NuGet.config --nologo",
            consumer,
            environment: NuGetEnvironment(consumer));
        Assert.That(restore.ExitCode, Is.Not.EqualTo(0));
        Assert.That(restore.CombinedOutput, Does.Contain($"NU1202: Package {package} {PackageVersion} is not compatible with net8.0").And.Contain("supports: net10.0"));
    }

    [Test]
    public void FreshPackageReferenceConsumerBuildsPublishesAndCreatesTemplates()
    {
        string packagePath = GetPackagePath();

        using var root = new TemporaryDirectory();
        string consumer = Path.Combine(root.Path, "overlay-consumer");
        CreateConsumer(consumer, packagePath);
        Write(Path.Combine(consumer, "Environment", ".env.template"), "Smoke__Base=base\n");
        Write(Path.Combine(consumer, "Environment", ".dev.env.template"), "Smoke__Overlay=overlay\n");

        RestoreAndBuild(consumer);
        string debugEnvironment = Path.Combine(consumer, "bin", "Debug", "net10.0", "Environment");
        Assert.That(File.ReadAllText(Path.Combine(debugEnvironment, ".env.template")), Is.EqualTo("Smoke__Base=base\n"));
        Assert.That(File.ReadAllText(Path.Combine(debugEnvironment, ".dev.env.template")), Is.EqualTo("Smoke__Overlay=overlay\n"));
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".env")), Is.False);
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".dev.env")), Is.False);
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".env.development")), Is.False);

        string publishDirectory = Path.Combine(root.Path, "overlay-publish");
        RunProcess(
            "dotnet",
            $"publish Consumer.csproj -c Release --no-restore --nologo -p:UseAppHost=false -o \"{publishDirectory}\"",
            consumer,
            expectedExitCode: 0,
            environment: NuGetEnvironment(consumer));
        string publishEnvironment = Path.Combine(publishDirectory, "Environment");
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".env.template")), Is.True);
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".dev.env.template")), Is.True);
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".env")), Is.False);
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".dev.env")), Is.False);
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".env.development")), Is.False);

        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            publishDirectory,
            environment: new Dictionary<string, string> { ["DOTNET_ENVIRONMENT"] = "Development" });
        Assert.That(run.StandardOutput, Does.Contain("base|overlay"));
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".env")), Is.True);
        Assert.That(File.Exists(Path.Combine(publishEnvironment, ".dev.env")), Is.True);

        string activeBeforeTemplateUpdate = File.ReadAllText(Path.Combine(publishEnvironment, ".env"));
        string baseTemplate = Path.Combine(consumer, "Environment", ".env.template");
        Write(baseTemplate, "Smoke__Base=changed\n");
        File.SetLastWriteTimeUtc(baseTemplate, DateTime.UtcNow.AddSeconds(2));
        RunProcess(
            "dotnet",
            $"publish Consumer.csproj -c Release --no-restore --nologo -p:UseAppHost=false -o \"{publishDirectory}\"",
            consumer,
            expectedExitCode: 0,
            environment: NuGetEnvironment(consumer));
        Assert.That(File.ReadAllText(Path.Combine(publishEnvironment, ".env.template")), Is.EqualTo("Smoke__Base=changed\n"));
        Assert.That(File.ReadAllText(Path.Combine(publishEnvironment, ".env")), Is.EqualTo(activeBeforeTemplateUpdate));

        string replacement = Path.Combine(root.Path, "replacement-consumer");
        CreateConsumer(replacement, packagePath);
        Write(Path.Combine(replacement, "Environment", ".env.development.template"), "Smoke__Mode=replacement\n");
        RestoreAndBuild(replacement);
        string replacementPublish = Path.Combine(root.Path, "replacement-publish");
        RunProcess(
            "dotnet",
            $"publish Consumer.csproj -c Release --no-restore --nologo -p:UseAppHost=false -o \"{replacementPublish}\"",
            replacement,
            expectedExitCode: 0,
            environment: NuGetEnvironment(replacement));
        ProcessResult replacementRun = RunProcess(
            "dotnet",
            "Consumer.dll",
            replacementPublish,
            environment: new Dictionary<string, string> { ["DOTNET_ENVIRONMENT"] = "Development" });
        Assert.That(replacementRun.StandardOutput, Does.Contain("replacement"));
        Assert.That(File.Exists(Path.Combine(replacementPublish, "Environment", ".env.development")), Is.True);
        Assert.That(File.Exists(Path.Combine(replacementPublish, "Environment", ".dev.env.template")), Is.False);

        string ambiguous = Path.Combine(root.Path, "ambiguous-consumer");
        CreateConsumer(ambiguous, packagePath);
        Write(Path.Combine(ambiguous, "Environment", ".dev.env.template"), "Smoke__Overlay=overlay\n");
        Write(Path.Combine(ambiguous, "Environment", ".env.development.template"), "Smoke__Mode=replacement\n");
        RunProcess(
            "dotnet",
            "restore Consumer.csproj --configfile NuGet.config --nologo",
            ambiguous,
            expectedExitCode: 0,
            environment: NuGetEnvironment(ambiguous));
        ProcessResult failedBuild = RunProcess(
            "dotnet",
            "build Consumer.csproj --no-restore --nologo",
            ambiguous,
            environment: NuGetEnvironment(ambiguous));
        Assert.That(failedBuild.ExitCode, Is.Not.EqualTo(0));
        Assert.That(failedBuild.CombinedOutput, Does.Contain(".dev.env.template"));
        Assert.That(failedBuild.CombinedOutput, Does.Contain(".env.development.template"));
    }

    [Test]
    public void FreshPackageReferenceProtectionManagementRunsWithoutProjectReferences()
    {
        string packagePath = GetPackagePath();

        using var root = new TemporaryDirectory();
        string consumer = Path.Combine(root.Path, "protection-consumer");
        CreateProtectionConsumer(consumer, packagePath);
        RestoreAndBuild(consumer);

        string output = Path.Combine(consumer, "bin", "Debug", "net10.0");
        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            output,
            expectedExitCode: 0,
            environment: NuGetEnvironment(consumer));
        Assert.That(
            run.StandardOutput,
            Does.Contain("Protected|Plaintext|Protected|https://sharpclaw.example.test"));

        string environment = Path.Combine(output, "Environment");
        Assert.That(File.ReadAllBytes(Path.Combine(environment, ".installation.key")), Has.Length.EqualTo(32));
        Assert.That(File.ReadAllText(Path.Combine(environment, ".env")), Does.Contain("encrypted:v1:"));
        Assert.That(Directory.GetFiles(environment, ".pre-supprocom-import-*"), Has.Length.EqualTo(1));
    }

    [Test]
    public void FreshPackageReferenceDetachedDocumentConsumerUsesPublicCodec()
    {
        string packagePath = GetPackagePath();

        using var root = new TemporaryDirectory();
        string consumer = Path.Combine(root.Path, "detached-consumer");
        Directory.CreateDirectory(consumer);
        Write(
            Path.Combine(consumer, "Consumer.csproj"),
            $$"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets" Version="{{PackageVersion}}" />
              </ItemGroup>
            </Project>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(consumer, "NuGet.config"),
            $$"""
            <configuration>
              <packageSources>
                <clear />
                <add key="verification" value="{{Path.GetDirectoryName(packagePath)!}}" />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
              </packageSources>
            </configuration>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(consumer, "Program.cs"),
            """
            using Supprocom.Secrets;

            SupprocomSecretDocument document = SupprocomSecretDocument.Parse(
                "Simple=one=two\nNested__Value=\"quoted # value\"\n");
            var edited = document.Settings
                .Select(setting => setting.Key == "Nested:Value"
                    ? setting with { Value = "edited" }
                    : setting)
                .ToArray();
            string serialized = SupprocomSecretDocument.Serialize(edited);
            SupprocomSecretDocument reparsed = SupprocomSecretDocument.Parse(serialized);
            string simple = reparsed.Settings.Single(setting => setting.Key == "Simple").Value;
            string nested = reparsed.Settings.Single(setting => setting.Key == "Nested:Value").Value;
            Console.WriteLine($"{simple}|{nested}");
            """,
            encoding: new UTF8Encoding(false));

        RestoreAndBuild(consumer);
        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            Path.Combine(consumer, "bin", "Debug", "net10.0"),
            expectedExitCode: 0,
            environment: NuGetEnvironment(consumer));
        Assert.That(run.StandardOutput, Does.Contain("one=two|edited"));
    }

    [Test]
    public void FreshPackageReferenceAtomicDocumentUpdateRunsWithoutProjectReferences()
    {
        string packagePath = GetPackagePath();

        using var root = new TemporaryDirectory();
        string consumer = Path.Combine(root.Path, "atomic-update-consumer");
        CreateAtomicUpdateConsumer(consumer, packagePath);
        RestoreAndBuild(consumer);

        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            Path.Combine(consumer, "bin", "Debug", "net10.0"),
            expectedExitCode: 0,
            environment: NuGetEnvironment(consumer));
        Assert.That(
            run.StandardOutput,
            Does.Contain("keep|/canonical/module|false|Protected|/canonical/module|false"));
    }

    private static void CreateProtectionConsumer(string directory, string packagePath)
    {
        Directory.CreateDirectory(directory);
        Write(
            Path.Combine(directory, "Consumer.csproj"),
            $$"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets" Version="{{PackageVersion}}" />
                <PackageReference Include="Microsoft.Extensions.Configuration" Version="10.0.0" />
                <PackageReference Include="Microsoft.Extensions.DependencyInjection" Version="10.0.0" />
              </ItemGroup>
            </Project>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "NuGet.config"),
            $$"""
            <configuration>
              <packageSources>
                <clear />
                <add key="verification" value="{{Path.GetDirectoryName(packagePath)!}}" />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
              </packageSources>
            </configuration>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "Program.cs"),
            """
            using System.Text;
            using Microsoft.Extensions.Configuration;
            using Microsoft.Extensions.DependencyInjection;
            using Supprocom.Secrets;

            const string legacyKey = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
            const string legacyEnvelope =
                "ARAREhMUFRYXGBkaG8nhmjikVDzDIijr7hSv9gz/5XS5o1eQ+TG8Efv6IeAFiIpSyUUM6ZlS45n65Ww2" +
                "J6zUx68lpN40HqYnSjTAlyGT1ldkAXEvbf/Y4oMROV5wUqM4Zqttke5hpCUqCJ2zND0sjyEC+avcj03g" +
                "H8le/IRXYcCoQwVaXlqIaKCzCVeuKuajVYT9xZAXDbnZHr3Mh1IBa/pBddierwNxXMkl+0IJCBELrYSl" +
                "OHPfJGav2WKyRlct8P3KPWa3C9RfBPMos59jfE+hRxCeSw==";

            string environment = Path.Combine(AppContext.BaseDirectory, "Environment");
            Directory.CreateDirectory(environment);
            string keyPath = Path.Combine(environment, ".installation.key");
            string activePath = Path.Combine(environment, ".env");
            File.WriteAllText(keyPath, $" \t{legacyKey}\r\n", new UTF8Encoding(false));
            File.WriteAllBytes(activePath, Convert.FromBase64String(legacyEnvelope));

            var options = new SupprocomSecretsOptions();
            options.File.Directory = environment;
            options.File.Import = SecretFileImport.JsonWithCommentsOnce;
            options.File.Protection = SecretFileProtection.InstallationBoundAesGcm;
            options.File.InstallationKeyPath = keyPath;

            using ServiceProvider services = new ServiceCollection()
                .AddSupprocomSecretsFileProtectionManagement(options)
                .BuildServiceProvider();
            ISecretFileProtectionManager manager = services.GetRequiredService<ISecretFileProtectionManager>();
            SecretFileProtectionState before = await manager.GetStateAsync();
            await manager.UnprotectAsync();
            SecretFileProtectionState unlocked = await manager.GetStateAsync();
            IConfiguration configuration = new ConfigurationBuilder()
                .AddSupprocomSecrets(options)
                .Build();
            SecretFileProtectionState after = await manager.GetStateAsync();
            Console.WriteLine($"{before}|{unlocked}|{after}|{configuration["Api:Endpoint"]}");
            """,
            encoding: new UTF8Encoding(false));
    }

    private static void CreateAtomicUpdateConsumer(string directory, string packagePath)
    {
        Directory.CreateDirectory(directory);
        Write(
            Path.Combine(directory, "Consumer.csproj"),
            $$"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets" Version="{{PackageVersion}}" />
              </ItemGroup>
            </Project>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "NuGet.config"),
            $$"""
            <configuration>
              <packageSources>
                <clear />
                <add key="verification" value="{{Path.GetDirectoryName(packagePath)!}}" />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
              </packageSources>
            </configuration>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "Program.cs"),
            """
            using Supprocom.Secrets;

            string environment = Path.Combine(AppContext.BaseDirectory, "Environment");
            Directory.CreateDirectory(environment);
            File.WriteAllText(
                Path.Combine(environment, ".env"),
                "Unrelated=keep\nExternalModules__0__Path=/existing/module\nExternalModules__0__Enabled=true\n");

            var options = new SupprocomSecretFileOptions
            {
                Directory = environment,
                Protection = SecretFileProtection.InstallationBoundAesGcm,
                InstallationKeyPath = Path.Combine(environment, "installation.key")
            };
            ISecretDocumentUpdater updater = new SupprocomSecretFileStore(options);
            await updater.UpdateDocumentAsync(snapshot =>
            {
                int index = 0;
                while (snapshot.Any(setting =>
                           setting.Key.Equals(
                               $"ExternalModules:{index}:Path",
                               StringComparison.OrdinalIgnoreCase)))
                {
                    index++;
                }

                return snapshot
                    .Concat(new[]
                    {
                        new SupprocomSecretSetting(
                            $"ExternalModules:{index}:Path",
                            "/canonical/module"),
                        new SupprocomSecretSetting(
                            $"ExternalModules:{index}:Enabled",
                            "false")
                    })
                    .ToArray();
            });

            var values = await new SupprocomSecretFileStore(options).LoadAsync();
            var restarted = new SupprocomSecretFileStore(options);
            var restartedValues = await restarted.LoadAsync();
            Console.WriteLine(
                $"{values["Unrelated"]}|{values["ExternalModules:1:Path"]}|{values["ExternalModules:1:Enabled"]}|" +
                $"{await restarted.GetStateAsync()}|{restartedValues["ExternalModules:1:Path"]}|" +
                $"{restartedValues["ExternalModules:1:Enabled"]}");
            """,
            encoding: new UTF8Encoding(false));
    }

    private static void CreateConsumer(string directory, string packagePath)
    {
        Directory.CreateDirectory(directory);
        Directory.CreateDirectory(Path.Combine(directory, "Environment"));
        Write(
            Path.Combine(directory, "Consumer.csproj"),
            $$"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets" Version="{{PackageVersion}}" />
              </ItemGroup>
            </Project>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "NuGet.config"),
            $$"""
            <configuration>
              <packageSources>
                <clear />
                <add key="verification" value="{{Path.GetDirectoryName(packagePath)!}}" />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
              </packageSources>
            </configuration>
            """,
            encoding: new UTF8Encoding(false));
        Write(
            Path.Combine(directory, "Program.cs"),
            """
            using Microsoft.Extensions.Configuration;

            IConfiguration configuration = new ConfigurationBuilder()
                .AddSupprocomSecrets()
                .Build();
            Console.WriteLine($"{configuration["Smoke:Base"]}|{configuration["Smoke:Overlay"]}|{configuration["Smoke:Mode"]}");
            """,
            encoding: new UTF8Encoding(false));
    }

    private static void RestoreAndBuild(string directory)
    {
        IReadOnlyDictionary<string, string> environment = NuGetEnvironment(directory);
        RunProcess(
            "dotnet",
            "restore Consumer.csproj --configfile NuGet.config --nologo",
            directory,
            expectedExitCode: 0,
            environment: environment);
        RunProcess(
            "dotnet",
            "build Consumer.csproj --no-restore --nologo",
            directory,
            expectedExitCode: 0,
            environment: environment);
    }

    internal static IReadOnlyDictionary<string, string> NuGetEnvironment(string directory) =>
        new Dictionary<string, string>
        {
            ["NUGET_PACKAGES"] = Path.Combine(directory, ".packages"),
            // Packages that are already on this machine aren't downloaded again.
            ["NUGET_FALLBACK_PACKAGES"] = Environment.GetEnvironmentVariable("NUGET_PACKAGES") ??
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages")
        };

    private static string GetPackagePath() =>
        Path.Combine(Feed.Value, $"Supprocom.Secrets.{PackageVersion}.nupkg");

    internal static string FindRepositoryRoot()
    {
        DirectoryInfo? current = new(TestContext.CurrentContext.TestDirectory);
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "Supprocom.Secrets.slnx")))
                return current.FullName;
            current = current.Parent;
        }

        Assert.Fail("Unable to locate the Supprocom.Secrets repository root.");
        return string.Empty;
    }

    private static readonly TimeSpan ProcessLimit = TimeSpan.FromMinutes(5);

    internal static ProcessResult RunProcess(
        string fileName,
        string arguments,
        string workingDirectory,
        int? expectedExitCode = null,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> item in environment)
                startInfo.Environment[item.Key] = item.Value;
        }

        using var process = new Process { StartInfo = startInfo };
        Assert.That(process.Start(), Is.True, $"Unable to start {fileName}.");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(ProcessLimit))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }

            Assert.Fail($"Process '{fileName} {arguments}' didn't finish within {ProcessLimit.TotalMinutes} minutes.");
        }

        Task.WaitAll(output, error);
        var result = new ProcessResult(process.ExitCode, output.Result, error.Result);
        if (expectedExitCode.HasValue)
            Assert.That(result.ExitCode, Is.EqualTo(expectedExitCode.Value), result.CombinedOutput);
        return result;
    }

    internal static void Write(string path, string contents, Encoding? encoding = null)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, contents, encoding ?? new UTF8Encoding(false));
    }

    internal sealed record ProcessResult(int ExitCode, string StandardOutput, string StandardError)
    {
        public string CombinedOutput => StandardOutput + Environment.NewLine + StandardError;
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public TemporaryDirectory()
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "Supprocom.Secrets.PackageTests",
                Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            if (Directory.Exists(Path))
                Directory.Delete(Path, recursive: true);
        }
    }
}
