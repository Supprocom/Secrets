using System.Security.Cryptography;
using NUnit.Framework;

#pragma warning disable CA1416 // The Unix file modes are used only on Unix.

namespace Supprocom.Secrets.Tests;

/// <summary>
/// One web app, built once from the packages, moves between .env and a store without a new build. The store comes from a
/// second, test-only adapter package, so this also shows that another store needs no change in the core.
/// </summary>
[TestFixture]
[Parallelizable(ParallelScope.Self)]
public sealed class HeadlineTests
{
    private const string Secret = "made-up-saved-value";
    private string _root = "";
    private string _app = "";
    private string _hash = "";

    [OneTimeSetUp]
    public void BuildOnce()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-headline-").FullName;
        string version = PackageAcceptanceTests.PackageVersion;
        string feed = Directory.CreateDirectory(Path.Combine(_root, "feed")).FullName;
        foreach (string package in Directory.GetFiles(PackageAcceptanceTests.Feed.Value))
            File.Copy(package, Path.Combine(feed, Path.GetFileName(package)));
        Write("NuGet.config", $"""
            <configuration><packageSources><clear />
              <add key="built" value="{feed}" />
            </packageSources></configuration>
            """);

        Write("adapter/Test.Store.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets" Version="{version}" />
                <None Include="Test.Store.props" Pack="true" PackagePath="buildTransitive/Test.Store.props" />
              </ItemGroup>
            </Project>
            """);
        Write("adapter/Test.Store.props", """
            <Project><ItemGroup><SupprocomSecretProvider Include="test-store" Assembly="Test.Store" ProviderType="Test.Store.Provider" /></ItemGroup></Project>
            """);
        Write("adapter/Provider.cs", """
            using Supprocom.Secrets;
            namespace Test.Store;
            /// Keeps each setting in a file whose name is the setting's name in capitals, with '.' for ':'.
            public sealed class Provider : ISecretStoreProvider, ISecretStore
            {
                private string _folder = "";
                public string Scheme => "test-store";
                public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default)
                {
                    _folder = Path.Combine(Environment.GetEnvironmentVariable("TEST_STORE")!, source.Host);
                    return Directory.Exists(_folder)
                        ? Task.FromResult<ISecretStore>(this)
                        : throw new SecretStoreException(SecretStoreFailure.NotFound, "there is no such folder.");
                }
                public Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default) =>
                    Task.FromResult<IReadOnlyDictionary<string, string>>(Directory.GetFiles(_folder)
                        .ToDictionary(file => Path.GetFileName(file).Replace('.', ':'), File.ReadAllText));
                public Task SetAsync(string key, string value, CancellationToken cancellationToken = default) =>
                    File.WriteAllTextAsync(Path.Combine(_folder, key.ToUpperInvariant().Replace(':', '.')), value, cancellationToken);
                public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
            }
            """);
        Run("dotnet", $"pack adapter/Test.Store.csproj -c Release --nologo -o \"{feed}\"");

        _app = Path.Combine(_root, "published");
        Write("app/App.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><PublishDir>{_app}/</PublishDir></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets.AzureKeyVault" Version="{PackageAcceptanceTests.VersionOf("Supprocom.Secrets.AzureKeyVault")}" />
                <PackageReference Include="Test.Store" Version="1.0.0" />
              </ItemGroup>
            </Project>
            """);
        Write("app/Program.cs", """
            using Supprocom.Secrets;
            if (args is ["save", var key, var value])
                await new SupprocomSecretFileStore(new SupprocomSecretsOptions()).SetAsync(key, value);
            var builder = WebApplication.CreateBuilder();
            builder.Configuration.AddSupprocomSecrets();
            var app = builder.Build();
            Console.WriteLine($"password={app.Configuration["Db:Password"]} port={app.Configuration["Mail:Port"]} typed={app.Configuration["Typed"]}");
            """);
        Write("app/Environment/.env.template", "# Settings of a new installation\nMail__Port=25\n");

        // A second app, built without any adapter, and the folder that adds one to it.
        Write("plain/Plain.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><AssemblyName>App</AssemblyName><PublishDir>{Plain}/</PublishDir></PropertyGroup>
              <ItemGroup><PackageReference Include="Supprocom.Secrets" Version="{version}" /></ItemGroup>
            </Project>
            """);
        Write("plain/Program.cs", """
            using Microsoft.Extensions.Configuration;
            var configuration = new ConfigurationBuilder().AddSupprocomSecrets(new()
            {
                InstalledProvidersDirectory = Environment.GetEnvironmentVariable("ADAPTERS") is { Length: > 0 } folder ? folder : null
            }).Build();
            Console.WriteLine($"password={configuration["Db:Password"]}");
            """);
        Write("folder/Folder.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <TargetFramework>net10.0</TargetFramework>
                <PublishDir>{Path.Combine(_root, "adapter-folder")}/</PublishDir>
                <SupprocomWriteInstalledProviders>true</SupprocomWriteInstalledProviders>
              </PropertyGroup>
              <ItemGroup><PackageReference Include="Test.Store" Version="1.0.0" /></ItemGroup>
            </Project>
            """);
        PackageAcceptanceTests.WriteSolution(Path.Combine(_root, "Apps.slnx"), ["app/App.csproj", "plain/Plain.csproj", "folder/Folder.csproj"]);
        Run("dotnet", "publish Apps.slnx -c Release --nologo -p:UseAppHost=false");
        _hash = Hash();
    }

    [OneTimeTearDown]
    public void Delete() => Directory.Delete(_root, recursive: true);

    [SetUp]
    public void FreshInstallation()
    {
        File.Delete(Env);
        foreach (string folder in new[] { "home", "elsewhere", "stores" })
        {
            string path = Path.Combine(_root, folder);
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
            Directory.CreateDirectory(path);
        }

        foreach (string adapters in new[] { Path.Combine(Plain, "SecretProviders"), Path.Combine(_root, "outside") })
        {
            if (new DirectoryInfo(adapters).LinkTarget is not null)
                Directory.Delete(adapters);
            else if (Directory.Exists(adapters))
                Directory.Delete(adapters, recursive: true);
        }

        Directory.CreateDirectory(Path.Combine(_root, "stores", "vault"));
        File.WriteAllText(Path.Combine(_root, "stores", "vault", "DB.PASSWORD"), "from-store");
    }

    [TearDown]
    public void TheAppWasNeverRebuilt() => Assert.That(Hash(), Is.EqualTo(_hash));

    [Test]
    public void BothAdaptersAreRegisteredByAddingTheirPackages()
    {
        string list = File.ReadAllText(Path.Combine(_app, "supprocom-secrets.installed.json"));
        Assert.That(list, Does.Contain("\"azure-keyvault\"").And.Contain("\"test-store\""));
        File.WriteAllText(Env, "SUPPROCOM_SECRET_SOURCE=azure-keyvault://my-vault/refused\n");
        Assert.That(Start(expectedExitCode: null).CombinedOutput, Does.Contain("the address must be azure-keyvault://"));
    }

    [Test]
    public void FromEnvToAStoreAndBackAndThenWithoutAFile()
    {
        File.WriteAllText(Env, "Db__Password=from-file\nMail__Port=25\n");
        Assert.That(Start().StandardOutput, Does.Contain("password=from-file port=25"));

        File.WriteAllText(Env, "SUPPROCOM_SECRET_SOURCE=test-store://vault\n" + File.ReadAllText(Env));
        PackageAcceptanceTests.ProcessResult switched = Start();
        Assert.That(switched.StandardOutput, Does.Contain("password=from-store port=25"));
        Assert.That(switched.StandardError, Does.Contain("also sets Db:Password"));

        File.WriteAllText(Env, File.ReadAllText(Env).Replace("SUPPROCOM_SECRET_SOURCE=test-store://vault\n", ""));
        Assert.That(Start().StandardOutput, Does.Contain("password=from-file port=25"));

        File.Delete(Env);
        File.Move(Template, Template + ".moved");
        try
        {
            Assert.That(Start(expectedExitCode: null).CombinedOutput, Does.Contain("There is no '" + Env));
            Assert.That(Start(source: "test-store://vault").StandardOutput, Does.Contain("password=from-store port= typed="));
            Assert.That(Start(expectedExitCode: null, source: "test-store://other").CombinedOutput, Does.Contain("there is no such folder"));
        }
        finally
        {
            File.Move(Template + ".moved", Template);
        }
    }

    [Test]
    public void AnInstalledAppKeepsItsSettingsPrivateAndMovesToAStoreLater()
    {
        Assert.That(Start().StandardOutput, Does.Contain("password= port=25"), "first start, from the template");
        Assert.That(Start("save Db:Password " + Secret).StandardOutput, Does.Contain("password=" + Secret));
        Assert.That(Start().StandardOutput, Does.Contain("password=" + Secret), "after a restart");
        File.AppendAllText(Env, "Typed='by hand'\n");
        Assert.That(Start().StandardOutput, Does.Contain("typed=by hand"));

        string text = File.ReadAllText(Env);
        Assert.That(text, Does.StartWith("# Settings of a new installation\n").And.Not.Contain(Secret).And.Not.Contain("by hand"));
        PackageAcceptanceTests.ProcessResult copied = StartOnAnotherMachine();
        Assert.That(copied.ExitCode, Is.Not.Zero);
        Assert.That(copied.CombinedOutput, Does.Contain("this program doesn't have that key").And.Not.Contain(Secret));

        File.WriteAllText(Env, "SUPPROCOM_SECRET_SOURCE=test-store://vault\n" + text);
        Assert.That(Start().StandardOutput, Does.Contain("password=from-store port=25 typed=by hand"));
    }

    [Test]
    public void SeveralFirstStartsThatSaveAtOnceLoseNothingAndShareOneKey()
    {
        const int processes = 6;
        Task.WaitAll([.. Enumerable.Range(0, processes).Select(index => Task.Factory.StartNew(
            () => Start($"save Setting{index} value{index}"), TaskCreationOptions.LongRunning))]);

        string text = File.ReadAllText(Env);
        for (int index = 0; index < processes; index++)
            Assert.That(text, Does.Contain($"Setting{index}=\"encrypted:v1:"));
        Assert.That(
            text.Split('\n').Where(line => line.Contains("encrypted:v1:")).Select(line => line.Split(':')[2]).Distinct().Count(),
            Is.EqualTo(1), "one key for all values");
        Assert.That(Start().StandardOutput, Does.Contain("port=25"), "a start opens every value, or it fails");
    }

    // An adapter that is copied into an installed app.

    [Test]
    public void ACopiedAdapterWorksOnlyWhenTheAppTurnedItOn()
    {
        CopyAdapter("SecretProviders/test-store");
        Assert.That(StartPlain("").CombinedOutput, Does.Contain("The app has no adapter for 'test-store'"));
        Assert.That(StartPlain("SecretProviders").StandardOutput, Does.Contain("password=from-store"));
    }

    [Test]
    public void OnlyTheSelectedAdapterIsLoaded()
    {
        CopyAdapter("SecretProviders/test-store");
        CopyAdapter("SecretProviders/planted");
        LetOthersWrite(Path.Combine(Plain, "SecretProviders", "planted"));
        Assert.That(StartPlain("SecretProviders").StandardOutput, Does.Contain("password=from-store"));
        Assert.That(StartPlain("SecretProviders", "planted://vault").CombinedOutput, Does.Contain("other accounts can write to it"));
    }

    [TestCase("SecretProviders")]
    [TestCase("SecretProviders/test-store")]
    [TestCase("SecretProviders/test-store/Test.Store.dll")]
    public void AnAdapterThatOtherAccountsCanChangeIsRefused(string writable)
    {
        CopyAdapter("SecretProviders/test-store");
        LetOthersWrite(Path.Combine(Plain, writable));
        AssertRefused("SecretProviders", "other accounts can write to it");
    }

    [Test]
    public void AnAdapterOutsideTheAppsFolderIsRefused()
    {
        CopyAdapter("../outside/test-store");
        AssertRefused("../outside", "it isn't inside the app's folder");
        AssertRefused(Path.Combine(_root, "outside"), "it isn't inside the app's folder");
    }

    [Test]
    public void ALinkToAnAdapterElsewhereIsRefused()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Creating a link needs extra rights on Windows.");
        CopyAdapter("../outside/test-store");
        Directory.CreateSymbolicLink(Path.Combine(Plain, "SecretProviders"), Path.Combine(_root, "outside"));
        AssertRefused("SecretProviders", "it is a link");
    }

    [Test]
    public void AnAdapterThatBelongsToAnotherAccountIsRefused()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("Needs a file of another account, which this test makes on Linux only.");
        CopyAdapter("SecretProviders/test-store");
        string file = Path.Combine(Plain, "SecretProviders", "test-store", "Test.Store.dll");
        // GitHub's machine has sudo, and its Ubuntu restricts user namespaces.
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true")
        {
            PackageAcceptanceTests.RunProcess("sudo", $"-n chown nobody \"{file}\"", _root, expectedExitCode: 0);
            AssertRefused("SecretProviders", "it belongs to another account");
            return;
        }

        AssertRefused(StartPlainOverFileOfRoot("SecretProviders", file), "it belongs to another account");
    }

    /// <summary>
    /// Starts the app where a file of root's lies over one of its files. In a user namespace root isn't known, so the app
    /// sees a file of another account, while its own files stay its own. Outside, nothing changes, and no sudo is needed.
    /// </summary>
    private PackageAcceptanceTests.ProcessResult StartPlainOverFileOfRoot(string adapters, string file)
    {
        // A library of the installed .NET runtime: any file of root's would do.
        string rootsFile = typeof(object).Assembly.Location;
        Write("namespace.sh", """
            set -e
            mount --bind "$1" "$2"
            user=$3 group=$4
            shift 4
            exec unshare -U --map-user="$user" --map-group="$group" "$@"
            """);
        string user = PackageAcceptanceTests.RunProcess("id", "-u", _root, expectedExitCode: 0).StandardOutput.Trim();
        string group = PackageAcceptanceTests.RunProcess("id", "-g", _root, expectedExitCode: 0).StandardOutput.Trim();
        return PackageAcceptanceTests.RunProcess(
            "unshare",
            $"-U -m --map-root-user sh \"{Path.Combine(_root, "namespace.sh")}\" \"{rootsFile}\" \"{file}\" {user} {group} dotnet App.dll",
            Plain,
            environment: PlainVariables(adapters, "test-store://vault"));
    }

    private string Plain => Path.Combine(_root, "plain-published");

    private void CopyAdapter(string folder)
    {
        string target = Directory.CreateDirectory(Path.Combine(Plain, folder)).FullName;
        foreach (string file in Directory.GetFiles(Path.Combine(_root, "adapter-folder")))
        {
            string copy = Path.Combine(target, Path.GetFileName(file));
            File.Copy(file, copy, overwrite: true);
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(copy, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        for (string item = target; !OperatingSystem.IsWindows() && item.Length > _root.Length; item = Path.GetDirectoryName(item)!)
            File.SetUnixFileMode(item, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private void LetOthersWrite(string path)
    {
        if (OperatingSystem.IsWindows())
            PackageAcceptanceTests.RunProcess("icacls", $"\"{path}\" /grant *S-1-5-32-545:M", _root, expectedExitCode: 0);
        else
            File.SetUnixFileMode(path, File.GetUnixFileMode(path) | UnixFileMode.GroupWrite);
    }

    private void AssertRefused(string folder, string reason) => AssertRefused(StartPlain(folder), reason);

    private static void AssertRefused(PackageAcceptanceTests.ProcessResult result, string reason)
    {
        Assert.That(result.ExitCode, Is.Not.Zero);
        Assert.That(result.CombinedOutput, Does.Contain(reason).And.Not.Contain("password="));
    }

    private PackageAcceptanceTests.ProcessResult StartPlain(string adapters, string source = "test-store://vault") =>
        PackageAcceptanceTests.RunProcess("dotnet", "App.dll", Plain, environment: PlainVariables(adapters, source));

    private Dictionary<string, string> PlainVariables(string adapters, string source) => new()
    {
        ["XDG_DATA_HOME"] = Path.Combine(_root, "home"),
        ["TEST_STORE"] = Path.Combine(_root, "stores"),
        ["SUPPROCOM_SECRET_SOURCE"] = source,
        ["ADAPTERS"] = adapters
    };

    private PackageAcceptanceTests.ProcessResult StartOnAnotherMachine()
    {
        if (!OperatingSystem.IsWindows())
            return Start(expectedExitCode: null, home: "elsewhere");

        // Windows has no variable for the account's data folder, so the key is taken away instead.
        string keys = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Supprocom.Secrets");
        Directory.Move(keys, keys + ".away");
        try
        {
            return Start(expectedExitCode: null);
        }
        finally
        {
            Directory.Move(keys + ".away", keys);
        }
    }

    private string Env => Path.Combine(_app, "Environment", ".env");

    private string Template => Path.Combine(_app, "Environment", ".env.template");

    private PackageAcceptanceTests.ProcessResult Start(string arguments = "", int? expectedExitCode = 0, string home = "home", string source = "") =>
        PackageAcceptanceTests.RunProcess("dotnet", $"App.dll {arguments}", _app, expectedExitCode, new Dictionary<string, string>
        {
            ["XDG_DATA_HOME"] = Path.Combine(_root, home), // The account's data folder on Linux.
            ["TEST_STORE"] = Path.Combine(_root, "stores"),
            ["SUPPROCOM_SECRET_SOURCE"] = source,
            ["SUPPROCOM_SECRETS_KEY"] = "",
            ["DOTNET_ENVIRONMENT"] = "",
            ["ASPNETCORE_ENVIRONMENT"] = ""
        });

    private void Run(string file, string arguments) =>
        PackageAcceptanceTests.RunProcess(file, arguments, _root, expectedExitCode: 0, PackageAcceptanceTests.NuGetEnvironment(_root));

    private void Write(string path, string text) => PackageAcceptanceTests.Write(Path.Combine(_root, path), text);

    private string Hash()
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (string file in Directory.GetFiles(_app).Order(StringComparer.Ordinal))
            hash.AppendData(File.ReadAllBytes(file));
        return Convert.ToHexString(hash.GetHashAndReset());
    }
}
