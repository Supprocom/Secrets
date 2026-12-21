using System.Security.Cryptography;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>
/// One web app, built once from the packages, moves between .env and a store without a new build. The store comes from a
/// second, test-only adapter package, so this also shows that another store needs no change in the core.
/// </summary>
[TestFixture]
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
              <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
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

        Write("app/App.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Supprocom.Secrets.AzureKeyVault" Version="{version}" />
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
        _app = Path.Combine(_root, "published");
        Run("dotnet", $"publish app/App.csproj -c Release --nologo -p:UseAppHost=false -o \"{_app}\"");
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
        Assert.That(copied.CombinedOutput, Does.Contain("this account doesn't have").And.Not.Contain(Secret));

        File.WriteAllText(Env, "SUPPROCOM_SECRET_SOURCE=test-store://vault\n" + text);
        Assert.That(Start().StandardOutput, Does.Contain("password=from-store port=25 typed=by hand"));
    }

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
