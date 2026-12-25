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
        // One start packs both. The repository's own solution would also build the running tests.
        using var work = new TemporaryDirectory();
        string solution = Path.Combine(work.Path, "Packages.slnx");
        WriteSolution(solution, [.. new[] { "Supprocom.Secrets", "Supprocom.Secrets.AzureKeyVault" }
            .Select(project => Path.Combine(FindRepositoryRoot(), project, $"{project}.csproj"))]);
        RunProcess("dotnet", $"pack \"{solution}\" -c Release --nologo -o \"{feed}\"", FindRepositoryRoot(), expectedExitCode: 0);
        return feed;
    });

    private const string Overlay = "overlay", Replacement = "replacement", Protection = "protection", Detached = "detached",
        Atomic = "atomic-update", Ambiguous = "ambiguous";

    // The apps lie side by side, so that one restore and one build serve them all.
    private static readonly Lazy<(TemporaryDirectory Root, ProcessResult Restore, ProcessResult Build)> Apps = new(() =>
    {
        var root = new TemporaryDirectory();
        WriteNuGetConfig(root.Path);
        CreateConsumer(root.Path, Overlay, publish: true);
        Write(Path.Combine(root.Path, "overlay-consumer", "Environment", ".env.template"), "Smoke__Base=base\n");
        Write(Path.Combine(root.Path, "overlay-consumer", "Environment", ".dev.env.template"), "Smoke__Overlay=overlay\n");
        CreateConsumer(root.Path, Replacement, publish: true);
        Write(Path.Combine(root.Path, "replacement-consumer", "Environment", ".env.development.template"), "Smoke__Mode=replacement\n");
        CreateConsumer(root.Path, Ambiguous);
        Write(Path.Combine(root.Path, "ambiguous-consumer", "Environment", ".dev.env.template"), "Smoke__Overlay=overlay\n");
        Write(Path.Combine(root.Path, "ambiguous-consumer", "Environment", ".env.development.template"), "Smoke__Mode=replacement\n");
        CreateProtectionConsumer(root.Path);
        CreateDetachedConsumer(root.Path);
        CreateAtomicUpdateConsumer(root.Path);

        string[] built = [Project(Overlay), Project(Replacement), Project(Protection), Project(Detached), Project(Atomic)];
        WriteSolution(Path.Combine(root.Path, "Restore.slnx"), [.. built, Project(Ambiguous)]);
        WriteSolution(Path.Combine(root.Path, "Build.slnx"), built);
        WriteSolution(Path.Combine(root.Path, "Publish.slnx"), [Project(Overlay), Project(Replacement)]);
        ProcessResult restore = Dotnet(root.Path, "restore Restore.slnx --configfile NuGet.config --nologo");
        return (root, restore, Dotnet(root.Path, "build Build.slnx --no-restore --nologo"));
    });

    private static readonly Lazy<(TemporaryDirectory Root, ProcessResult Restore)> OlderApps = new(() =>
    {
        var root = new TemporaryDirectory();
        WriteNuGetConfig(root.Path);
        string[] packages = ["Supprocom.Secrets", "Supprocom.Secrets.AzureKeyVault"];
        foreach (string package in packages)
        {
            string project = Path.Combine(root.Path, package, $"Older.{package}.csproj");
            WriteProject(project, package);
            // Restore is all that runs here, so the app needs none of .NET 8's own packs, which only nuget.org has.
            Write(project, File.ReadAllText(project).Replace(
                "<TargetFramework>net10.0<",
                "<DisableImplicitFrameworkReferences>true</DisableImplicitFrameworkReferences>" +
                "<DisableTransitiveFrameworkReferenceDownloads>true</DisableTransitiveFrameworkReferenceDownloads>" +
                "<UseAppHost>false</UseAppHost><TargetFramework>net8.0<"));
        }

        WriteSolution(Path.Combine(root.Path, "Older.slnx"), [.. packages.Select(package => $"{package}/Older.{package}.csproj")]);
        return (root, Dotnet(root.Path, "restore Older.slnx --configfile NuGet.config --nologo"));
    });

    [OneTimeTearDown]
    public void DeleteApps()
    {
        if (Apps.IsValueCreated)
            Apps.Value.Root.Dispose();
        if (OlderApps.IsValueCreated)
            OlderApps.Value.Root.Dispose();
    }

    [Test]
    public void AProgramThatLeavesItsOutputOpenFailsTheTestInTime()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Needs a shell that leaves a program behind.");
        var exception = Assert.Throws<TimeoutException>(() =>
            RunProcess("sh", "-c \"sleep 20 & echo started\"", Path.GetTempPath(), limit: TimeSpan.FromSeconds(5)));
        Assert.That(exception!.Message, Does.Contain("its output is still open"));
    }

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
        ProcessResult restore = OlderApps.Value.Restore;
        Assert.That(restore.ExitCode, Is.Not.EqualTo(0));
        // Only this app's lines count: the adapter's app also hears about the core package.
        string own = string.Join('\n', restore.CombinedOutput.Split('\n').Where(line => line.Contains($"Older.{package}.csproj", StringComparison.Ordinal)));
        Assert.That(own, Does.Contain($"NU1202: Package {package} {PackageVersion} is not compatible with net8.0").And.Contain("supports: net10.0"),
            restore.CombinedOutput);
    }

    [Test]
    public void FreshPackageReferenceConsumerBuildsPublishesAndCreatesTemplates()
    {
        string root = BuiltApps();
        string consumer = Path.Combine(root, "overlay-consumer");
        string debugEnvironment = Path.Combine(consumer, "bin", "Debug", "net10.0", "Environment");
        Assert.That(File.ReadAllText(Path.Combine(debugEnvironment, ".env.template")), Is.EqualTo("Smoke__Base=base\n"));
        Assert.That(File.ReadAllText(Path.Combine(debugEnvironment, ".dev.env.template")), Is.EqualTo("Smoke__Overlay=overlay\n"));
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".env")), Is.False);
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".dev.env")), Is.False);
        Assert.That(File.Exists(Path.Combine(debugEnvironment, ".env.development")), Is.False);

        ProcessResult publish = Dotnet(root, "publish Publish.slnx -c Debug --no-build --nologo -p:UseAppHost=false");
        Assert.That(publish.ExitCode, Is.EqualTo(0), publish.CombinedOutput);
        string publishDirectory = Path.Combine(root, "overlay-publish");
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
        ProcessResult again = Dotnet(consumer, $"publish overlay.csproj -c Debug --no-restore --nologo -p:UseAppHost=false", root);
        Assert.That(again.ExitCode, Is.EqualTo(0), again.CombinedOutput);
        Assert.That(File.ReadAllText(Path.Combine(publishEnvironment, ".env.template")), Is.EqualTo("Smoke__Base=changed\n"));
        Assert.That(File.ReadAllText(Path.Combine(publishEnvironment, ".env")), Is.EqualTo(activeBeforeTemplateUpdate));

        string replacementPublish = Path.Combine(root, "replacement-publish");
        ProcessResult replacementRun = RunProcess(
            "dotnet",
            "Consumer.dll",
            replacementPublish,
            environment: new Dictionary<string, string> { ["DOTNET_ENVIRONMENT"] = "Development" });
        Assert.That(replacementRun.StandardOutput, Does.Contain("replacement"));
        Assert.That(File.Exists(Path.Combine(replacementPublish, "Environment", ".env.development")), Is.True);
        Assert.That(File.Exists(Path.Combine(replacementPublish, "Environment", ".dev.env.template")), Is.False);

        ProcessResult failedBuild = Dotnet(Path.Combine(root, "ambiguous-consumer"), "build ambiguous.csproj --no-restore --nologo", root);
        Assert.That(failedBuild.ExitCode, Is.Not.EqualTo(0));
        Assert.That(failedBuild.CombinedOutput, Does.Contain(".dev.env.template"));
        Assert.That(failedBuild.CombinedOutput, Does.Contain(".env.development.template"));
    }

    [Test]
    public void FreshPackageReferenceProtectionManagementRunsWithoutProjectReferences()
    {
        string consumer = Path.Combine(BuiltApps(), "protection-consumer");

        string output = Path.Combine(consumer, "bin", "Debug", "net10.0");
        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            output,
            expectedExitCode: 0,
            environment: NuGetEnvironment(Path.GetDirectoryName(consumer)!));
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
        string consumer = Path.Combine(BuiltApps(), "detached-consumer");

        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            Path.Combine(consumer, "bin", "Debug", "net10.0"),
            expectedExitCode: 0,
            environment: NuGetEnvironment(Path.GetDirectoryName(consumer)!));
        Assert.That(run.StandardOutput, Does.Contain("one=two|edited"));
    }

    [Test]
    public void FreshPackageReferenceAtomicDocumentUpdateRunsWithoutProjectReferences()
    {
        string consumer = Path.Combine(BuiltApps(), "atomic-update-consumer");

        ProcessResult run = RunProcess(
            "dotnet",
            "Consumer.dll",
            Path.Combine(consumer, "bin", "Debug", "net10.0"),
            expectedExitCode: 0,
            environment: NuGetEnvironment(Path.GetDirectoryName(consumer)!));
        Assert.That(
            run.StandardOutput,
            Does.Contain("keep|/canonical/module|false|Protected|/canonical/module|false"));
    }

    private static void CreateProtectionConsumer(string root)
    {
        string directory = Path.Combine(root, "protection-consumer");
        WriteProject(Path.Combine(directory, "protection.csproj"), "Supprocom.Secrets", "Microsoft.Extensions.Configuration", "Microsoft.Extensions.DependencyInjection");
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

    private static void CreateAtomicUpdateConsumer(string root)
    {
        string directory = Path.Combine(root, "atomic-update-consumer");
        WriteProject(Path.Combine(directory, "atomic-update.csproj"), "Supprocom.Secrets");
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

    private static void CreateDetachedConsumer(string root)
    {
        string directory = Path.Combine(root, "detached-consumer");
        WriteProject(Path.Combine(directory, "detached.csproj"), "Supprocom.Secrets");
        Write(
            Path.Combine(directory, "Program.cs"),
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

    }

    private static void CreateConsumer(string root, string name, bool publish = false)
    {
        string directory = Path.Combine(root, $"{name}-consumer");
        string project = Path.Combine(directory, $"{name}.csproj");
        Directory.CreateDirectory(Path.Combine(directory, "Environment"));
        WriteProject(project, "Supprocom.Secrets");
        if (publish)
        {
            Write(project, File.ReadAllText(project).Replace(
                "</PropertyGroup>", $"<PublishDir>{Path.Combine(root, $"{name}-publish")}/</PublishDir></PropertyGroup>"));
        }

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

    private static string Project(string name) => $"{name}-consumer/{name}.csproj";

    /// <summary>An app with these packages. Its program is Consumer.dll, whatever the project is called.</summary>
    private static void WriteProject(string path, params string[] packages) =>
        Write(path, $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
                <AssemblyName>Consumer</AssemblyName>
              </PropertyGroup>
              <ItemGroup>
            {string.Concat(packages.Select(package =>
                $"    <PackageReference Include=\"{package}\" Version=\"{(package.StartsWith("Supprocom.", StringComparison.Ordinal) ? PackageVersion : "10.0.0")}\" />\n"))}  </ItemGroup>
            </Project>
            """);

    private static void WriteNuGetConfig(string directory) =>
        Write(Path.Combine(directory, "NuGet.config"), $"""
            <configuration>
              <packageSources>
                <clear />
                <add key="verification" value="{Feed.Value}" />
              </packageSources>
            </configuration>
            """);

    internal static void WriteSolution(string path, string[] projects) =>
        Write(path, $"<Solution>{string.Concat(projects.Select(project => $"<Project Path=\"{project}\" />"))}</Solution>");

    private static ProcessResult Dotnet(string directory, string arguments, string? packagesRoot = null) =>
        RunProcess("dotnet", arguments, directory, environment: NuGetEnvironment(packagesRoot ?? directory));

    // Each test that needs the apps shows the output when the restore or the build failed.
    private static string BuiltApps()
    {
        (TemporaryDirectory root, ProcessResult restore, ProcessResult build) = Apps.Value;
        Assert.That(restore.ExitCode, Is.EqualTo(0), restore.CombinedOutput);
        Assert.That(build.ExitCode, Is.EqualTo(0), build.CombinedOutput);
        return root.Path;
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

    private static readonly TimeSpan ProcessLimit = TimeSpan.FromMinutes(10);

    internal static ProcessResult RunProcess(
        string fileName,
        string arguments,
        string workingDirectory,
        int? expectedExitCode = null,
        IReadOnlyDictionary<string, string>? environment = null,
        TimeSpan? limit = null)
    {
        TimeSpan allowed = limit ?? ProcessLimit;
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
        // A build's helper processes must end with it: what stays behind keeps the redirected output open.
        startInfo.Environment["MSBUILDDISABLENODEREUSE"] = "1";
        startInfo.Environment["UseSharedCompilation"] = "false";
        if (environment is not null)
        {
            foreach (KeyValuePair<string, string> item in environment)
                startInfo.Environment[item.Key] = item.Value;
        }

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

            Assert.Fail($"Process '{fileName} {arguments}' didn't finish within {allowed.TotalMinutes} minutes.");
        }

        if (!Task.WaitAll([output, error], allowed))
        {
            throw new TimeoutException(
                $"'{fileName} {arguments}' ended, but its output is still open after {allowed.TotalMinutes} minutes: a program that it started holds it.");
        }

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

/// <summary>The packed packages are removed when every test that uses them has run.</summary>
[SetUpFixture]
public sealed class PackedPackages
{
    [OneTimeTearDown]
    public void Delete()
    {
        if (PackageAcceptanceTests.Feed.IsValueCreated)
            Directory.Delete(PackageAcceptanceTests.Feed.Value, recursive: true);
    }
}
