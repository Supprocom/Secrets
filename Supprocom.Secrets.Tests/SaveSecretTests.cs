using System.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>After a save that succeeded, a restart gives the saved value; otherwise nothing is saved and the app is told.</summary>
[TestFixture]
[NonParallelizable]
public sealed class SaveSecretTests
{
    /// <summary>Every saved value holds this, so no message may.</summary>
    private const string Secret = "zz-made-up-value-7Q";

    private const string Pointer = "SUPPROCOM_SECRET_SOURCE=made-up-store://vault\n";
    private const string NothingSaved = "Nothing was saved. ";

    private readonly Dictionary<string, string?> _variables = [];
    private string _root = "";
    private string _app = "";
    private MadeUpStore _store = new();

    [SetUp]
    public void CreateInstalledApp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-save-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        _store = new MadeUpStore();
    }

    [TearDown]
    public void Delete()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        Directory.Delete(_root, recursive: true);
    }

    // Where a save goes.

    [Test]
    public async Task WithoutAStoreItIsSavedEncryptedInTheFile()
    {
        Write("Db__Password=old\nPort=1\n");
        IConfiguration app = Start();
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(app["Db:Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllText(Env), Does.Contain("encrypted:v1:").And.Not.Contain(Secret));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));

        await app.DeleteSecretAsync("Db:Password");
        Assert.That(app["Db:Password"], Is.Null);
        Assert.That(Start()["Db:Password"], Is.Null);
        Assert.That(Start()["Port"], Is.EqualTo("1"));
        await app.DeleteSecretAsync("Nowhere");
    }

    [Test]
    public async Task WithAStoreItIsSavedThereAndTheFileStays()
    {
        Write(Pointer + "Port=1\n");
        _store.Values["Db:Password"] = "old";
        IConfiguration app = Start();
        byte[] before = Bytes();
        await app.SaveSecretAsync("Db:Password", Secret);
        await app.SaveSecretAsync("Mail__Password", Secret + "-mail");
        Assert.That(app["Db:Password"], Is.EqualTo(Secret));
        Assert.That(app["Mail:Password"], Is.EqualTo(Secret + "-mail"));
        Assert.That(Bytes(), Is.EqualTo(before));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
        Assert.That(Start()["Mail:Password"], Is.EqualTo(Secret + "-mail"));
    }

    [Test]
    public async Task WithoutAnyFileTheFirstOneIsCreated()
    {
        SupprocomSecretsOptions options = Options();
        options.File.Optional = true;
        IConfiguration app = Start(options);
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(File.Exists(Env), Is.True);
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
    }

    [Test]
    public async Task WithAStoreThatTheEnvironmentNamesNoFolderIsMade()
    {
        Variable("SUPPROCOM_SECRET_SOURCE", "made-up-store://vault");
        SupprocomSecretsOptions options = Options();
        options.File.Directory = Path.Combine(_root, "none");
        IConfiguration app = Start(options);
        await app.SaveSecretAsync("Db:Password", Secret);
        await app.DeleteSecretAsync("Other");
        Assert.That(Directory.Exists(options.File.Directory), Is.False);
        Assert.That(Start(options)["Db:Password"], Is.EqualTo(Secret));
    }

    [Test]
    public async Task AFileThatNowNamesAStoreCounts()
    {
        Write("Db__Password=old\n");
        IConfiguration app = Start();
        Write(Pointer + "Db__Password=old\n");
        byte[] before = Bytes();
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(Bytes(), Is.EqualTo(before));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
    }

    // A value that is in the file and in the store.

    [TestCase(false)]
    [TestCase(true)]
    public async Task TheOldLineStaysAndTheNextStartNamesIt(bool alsoInTheStore)
    {
        Write(Pointer + "Db__Password=old\n");
        if (alsoInTheStore)
            _store.Values["Db:Password"] = "older";
        IConfiguration app = Start();
        byte[] before = Bytes();
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(Bytes(), Is.EqualTo(before));
        SupprocomSecretsOptions options = Options();
        Assert.That(Start(options)["Db:Password"], Is.EqualTo(Secret));
        Assert.That(options.OverriddenKeys, Is.EqualTo(new[] { "Db:Password" }));
        Assert.That(options.Notices.Select(item => item.Code), Does.Contain("KeysOverriddenByProvider"));
    }

    [Test]
    public async Task ADeleteTakesTheLineOutOfTheFileAndThenTheValueOutOfTheStore()
    {
        Write(Pointer + "Db__Password=old\nPort=1\n");
        _store.Values["Db:Password"] = Secret;
        IConfiguration app = Start();
        bool lineWasGone = false;
        _store.BeforeWrite = () => lineWasGone = !File.ReadAllText(Env).Contains("Db__Password", StringComparison.Ordinal);
        await app.DeleteSecretAsync("db:password");
        Assert.That(lineWasGone, Is.True);
        Assert.That(app["Db:Password"], Is.Null);
        Assert.That(_store.Values, Is.Empty);
        Assert.That(Start()["Db:Password"], Is.Null);
        Assert.That(Start()["Port"], Is.EqualTo("1"));
    }

    // What would win over the saved value.

    [Test]
    public void AnEnvironmentVariableIsRefused([Values] bool stored, [Values] bool delete)
    {
        Write((stored ? Pointer : "") + "Db__Password=old\n");
        IConfiguration app = Start();
        byte[] before = Bytes();
        Variable("Db__Password", delete ? Secret : Secret + "-other");
        SupprocomSecretsException refused = Refused(
            "KeyComesFromEnvironment",
            () => delete ? app.DeleteSecretAsync("Db:Password") : app.SaveSecretAsync("Db:Password", Secret));
        Assert.That(refused.Message, Does.StartWith(NothingSaved).And.Contain("'Db__Password'"));
        Assert.That(Bytes(), Is.EqualTo(before));
        Assert.That(_store.Writes, Is.Zero);
    }

    [Test]
    public async Task AVariableWithTheSameValueOrBelowTheFileIsNoHindrance()
    {
        Write("Db__Password=old\n");
        IConfiguration app = Start();
        Variable("Db__Password", Secret);
        await app.SaveSecretAsync("Db:Password", Secret);
        SupprocomSecretsOptions fileWins = Options();
        fileWins.FileOverridesProcessEnvironment = true;
        IConfiguration other = Start(fileWins);
        await other.SaveSecretAsync("Db:Password", Secret + "-new");
        Assert.That(Start(fileWins)["Db:Password"], Is.EqualTo(Secret + "-new"));
    }

    [TestCase("memory", "MemoryConfigurationProvider")]
    [TestCase("json", "JsonConfigurationProvider")]
    [TestCase("command line", "CommandLineConfigurationProvider")]
    public async Task ALaterSourceIsRefusedUnlessItHasTheSameValue(string kind, string named)
    {
        Write("Db__Password=old\n");
        File.WriteAllText(Path.Combine(_root, "later.json"), "{\"Db\":{\"Password\":\"" + Secret + "\"}}");
        var builder = new ConfigurationBuilder();
        builder.AddSupprocomSecrets(Options());
        if (kind == "memory")
            builder.AddInMemoryCollection([new("Db:Password", Secret)]);
        else if (kind == "json")
            builder.SetBasePath(_root).AddJsonFile("later.json");
        else
            builder.AddCommandLine([$"--Db:Password={Secret}"]);
        IConfigurationRoot app = builder.Build();
        byte[] before = Bytes();

        SupprocomSecretsException refused = Refused("KeyComesFromLaterSource", () => app.SaveSecretAsync("Db:Password", Secret + "-other"));
        Assert.That(refused.Message, Does.StartWith(NothingSaved).And.Contain(named).And.Contain("'Db:Password'"));
        Refused("KeyComesFromLaterSource", () => app.DeleteSecretAsync("Db:Password"));
        Assert.That(Bytes(), Is.EqualTo(before));

        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void TheDevelopmentFileStopsADeleteFromAStore()
    {
        Write(Pointer + "Db__Password=old\n");
        File.WriteAllText(Path.Combine(_app, ".dev.env"), "Db__Password=dev\n");
        SupprocomSecretsOptions options = Options();
        options.EnvironmentName = "Development";
        _store.Values["Db:Password"] = "stored";
        IConfiguration app = Start(options);
        byte[] before = Bytes();
        SupprocomSecretsException refused = Refused("KeyComesFromDevelopmentFile", () => app.DeleteSecretAsync("Db:Password"));
        Assert.That(refused.Message, Does.StartWith(NothingSaved).And.Contain(".dev.env"));
        Assert.That(Bytes(), Is.EqualTo(before));
        Assert.That(_store.Writes, Is.Zero);
    }

    [Test]
    public void TheFileStoreNamesTheCallThatWorks()
    {
        Write(Pointer);
        _store.Values["Db:Password"] = "stored";
        var file = new SupprocomSecretFileStore(Options());
        const string start = NothingSaved + "The app reads 'Db:Password' from 'vault'. Change it there, or use ";
        SupprocomSecretsException save = Refused("KeyComesFromProvider", () => file.SetAsync("Db:Password", Secret));
        SupprocomSecretsException delete = Refused("KeyComesFromProvider", () => file.DeleteAsync("Db:Password"));
        Assert.That(save.Message, Is.EqualTo(start + "SaveSecretAsync on the app's configuration."));
        Assert.That(delete.Message, Is.EqualTo(start + "DeleteSecretAsync on the app's configuration."));
    }

    // The call.

    [Test]
    public void ASectionOrAnotherConfigurationIsRefused()
    {
        Write("Db__Password=old\n");
        IConfiguration app = Start();
        byte[] before = Bytes();
        IConfiguration without = new ConfigurationBuilder().AddInMemoryCollection([new("A", "b")]).Build();
        foreach (IConfiguration configuration in new[] { app.GetSection("Db"), without })
        {
            SupprocomSecretsException refused = Refused("SupprocomSecretsNotAdded", () => configuration.SaveSecretAsync("Password", Secret));
            Assert.That(refused.Message, Does.StartWith(NothingSaved).And.Contain("AddSupprocomSecrets"));
            Refused("SupprocomSecretsNotAdded", () => configuration.DeleteSecretAsync("Password"));
        }

        Assert.That(Bytes(), Is.EqualTo(before));
    }

    [Test]
    public async Task AChainedConfigurationSavesAndShowsTheValue()
    {
        Write("Db__Password=old\n");
        IConfigurationRoot inner = new ConfigurationBuilder().AddSupprocomSecrets(Options()).Build();
        IConfigurationRoot outer = new ConfigurationBuilder().AddConfiguration(inner).Build();
        await outer.SaveSecretAsync("Db:Password", Secret);
        Assert.That(outer["Db:Password"], Is.EqualTo(Secret));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));

        IConfigurationRoot covered = new ConfigurationBuilder().AddConfiguration(inner).AddInMemoryCollection([new("Db:Password", "x")]).Build();
        Refused("KeyComesFromLaterSource", () => covered.SaveSecretAsync("Db:Password", Secret + "-other"));
    }

    [Test]
    public async Task AConfigurationManagerSavesAndShowsTheValue()
    {
        Write(Pointer);
        var app = new ConfigurationManager();
        app.AddSupprocomSecrets(Options());
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(app["Db:Password"], Is.EqualTo(Secret));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
        await app.DeleteSecretAsync("Db:Password");
        Assert.That(app["Db:Password"], Is.Null);
        Assert.That(Start()["Db:Password"], Is.Null);
    }

    [Test]
    public async Task OptionsMonitorHasTheValueWhenTheCallReturns([Values] bool stored)
    {
        Write((stored ? Pointer : "") + "Mail__Password=old\n");
        IConfiguration app = Start();
        using ServiceProvider services = new ServiceCollection().Configure<Mail>(app.GetSection("Mail")).BuildServiceProvider();
        var monitor = services.GetRequiredService<IOptionsMonitor<Mail>>();
        Assert.That(monitor.CurrentValue.Password, Is.EqualTo("old"));
        await app.SaveSecretAsync("Mail:Password", Secret);
        Assert.That(monitor.CurrentValue.Password, Is.EqualTo(Secret));
        await app.DeleteSecretAsync("Mail:Password");
        Assert.That(monitor.CurrentValue.Password, Is.Null);
    }

    [Test]
    public async Task TheStoresSpellingIsKept()
    {
        Write(Pointer);
        _store.Values["DB:password"] = "old";
        IConfiguration app = Start();
        await app.SaveSecretAsync("Db:Password", Secret);
        Assert.That(_store.Values.Keys, Is.EqualTo(new[] { "DB:password" }));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
        await app.DeleteSecretAsync("db:PASSWORD");
        Assert.That(_store.Values, Is.Empty);
    }

    [Test]
    public async Task ALaterFileSaveKnowsWhatWasSavedInTheStoreAndDeletedThere()
    {
        Write(Pointer);
        SupprocomSecretsOptions options = Options();
        IConfiguration app = Start(options);
        var file = new SupprocomSecretFileStore(options);
        await app.SaveSecretAsync("Db:Password", Secret);
        Refused("KeyComesFromProvider", () => file.SetAsync("Db:Password", "x"));
        await app.DeleteSecretAsync("Db:Password");
        await file.SetAsync("Db:Password", Secret);
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));
    }

    [Test]
    public async Task TheLastOfTwoSavesAtOnceWinsInBothPlaces([Values] bool stored)
    {
        Write(stored ? Pointer : "Db__Password=old\n");
        IConfiguration app = Start();
        _store.DelayFor = Secret + "-one";
        Task one = app.SaveSecretAsync("Db:Password", Secret + "-one");
        Task two = app.SaveSecretAsync("Db:Password", Secret + "-two");
        await Task.WhenAll(one, two);
        Assert.That(app["Db:Password"], Is.EqualTo(Secret + "-two"));
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret + "-two"));
    }

    [Test]
    public async Task TwoProcessesKeepBothOfTheirSettings([Values] bool stored)
    {
        Write(stored ? Pointer : "Port=1\n");
        Start();
        string values = Directory.CreateDirectory(Path.Combine(_root, "values")).FullName;
        string go = Path.Combine(_root, "go");
        Process[] processes = [.. new[] { "One", "Two" }.Select(name => SecondProcess.Start(_app, values, go, name, Secret))];
        File.WriteAllText(go, "");
        Task<string>[] errors = [.. processes.Select(process => process.StandardError.ReadToEndAsync())];
        // Both end before the first assertion, so that none is left behind.
        foreach (Process process in processes)
            await process.WaitForExitAsync();
        for (int index = 0; index < processes.Length; index++)
        {
            using Process process = processes[index];
            Assert.That(process.ExitCode, Is.Zero, await errors[index]);
        }

        SupprocomSecretsOptions options = Options();
        options.ProviderAdapters.Clear();
        options.ProviderAdapters.Add(new FolderStore(values));
        IConfiguration next = Start(options);
        foreach (string name in new[] { "One", "Two" })
        {
            for (int index = 0; index < SecondProcess.Saves; index++)
                Assert.That(next[$"{name}:{index}"], Is.EqualTo($"{Secret}-{name}-{index}"));
        }
    }

    // Errors of the store.

    private static readonly object[] Unchanged =
    [
        new object[] { "SignInFailed", "ProviderSignInFailed" },
        new object[] { "AccessDenied", "ProviderAccessDenied" },
        new object[] { "NotFound", "ProviderNotFound" },
        new object[] { "SecretNotFound", "ProviderSecretNotFound" },
        new object[] { "Rejected", "ProviderRejected" },
        new object[] { "NotSupported", "ProviderCannotSave" },
        new object[] { "NotImplemented", "ProviderCannotSave" }
    ];

    private static readonly object[] Unknown =
    [
        new object[] { "Unreachable", "ProviderUnreachable" },
        new object[] { "RequestFailed", "ProviderRequestFailed" },
        new object[] { "hangs", "ProviderTimeout" },
        new object[] { "other", "" }
    ];

    [TestCaseSource(nameof(Unchanged))]
    public void ARefusalOfTheStoreSavesNothing(string failure, string code) => CheckFailedWrite(failure, code, code, unchanged: true);

    [TestCaseSource(nameof(Unknown))]
    public void AfterAnotherErrorNobodyKnows(string failure, string code) =>
        CheckFailedWrite(failure, code.Length == 0 ? "ProviderSaveFailed" : code, code.Length == 0 ? "ProviderDeleteFailed" : code, unchanged: false);

    private void CheckFailedWrite(string failure, string saveCode, string deleteCode, bool unchanged)
    {
        Write(Pointer + "Port=1\n");
        _store.Values["Db:Password"] = "old";
        SupprocomSecretsOptions options = Options();
        options.ProviderLoadTimeout = TimeSpan.FromSeconds(2);
        IConfiguration app = Start(options);
        byte[] before = Bytes();
        _store.Failure = failure;

        SupprocomSecretsException save = Refused(saveCode, () => app.SaveSecretAsync("Db:Password", Secret));
        SupprocomSecretsException delete = Refused(deleteCode, () => app.DeleteSecretAsync("Db:Password"));
        // When the store says why, the message names the step, and doesn't say that the store can't be used.
        if (Enum.TryParse<SecretStoreFailure>(failure, out _))
        {
            Assert.That(save.Message, Does.Contain("Saving in 'vault' failed: the vault ").And.Not.Contain("can't be used"));
            Assert.That(delete.Message, Does.Contain("Deleting from 'vault' failed: the vault ").And.Not.Contain("can't be used"));
        }

        if (unchanged)
        {
            Assert.That(save.Message, Does.StartWith(NothingSaved).And.Not.Contain("isn't known"));
            Assert.That(delete.Message, Does.StartWith(NothingSaved).And.Not.Contain("isn't known"));
        }
        else
        {
            Assert.That(save.Message, Does.Not.Contain("Nothing was saved").And.EndsWith(
                "It isn't known whether 'Db:Password' was saved in 'vault'. Look there, or save it again."));
            Assert.That(delete.Message, Does.Not.Contain("Nothing was saved").And.EndsWith(
                "It isn't known whether 'Db:Password' was deleted from 'vault'. Look there, or delete it again."));
        }

        Assert.That(app["Db:Password"], Is.EqualTo("old"));
        Assert.That(Bytes(), Is.EqualTo(before));
    }

    [TestCaseSource(nameof(Unchanged))]
    [TestCaseSource(nameof(Unknown))]
    public void AFailedDeleteSaysThatTheLineIsGoneAlready(string failure, string code)
    {
        Write(Pointer + "Db__Password=old\n");
        _store.Values["Db:Password"] = "stored";
        SupprocomSecretsOptions options = Options();
        options.ProviderLoadTimeout = TimeSpan.FromSeconds(2);
        IConfiguration app = Start(options);
        _store.Failure = failure;
        SupprocomSecretsException refused = Refused(
            code.Length == 0 ? "ProviderDeleteFailed" : code, () => app.DeleteSecretAsync("Db:Password"));
        Assert.That(refused.Message, Does.StartWith($"'Db:Password' is no longer in '{Env}'").And.Not.Contain("Nothing was saved"));
        bool unknown = Unknown.Cast<object[]>().Any(item => (string)item[0] == failure);
        Assert.That(refused.Message, unknown ? Does.Contain("It isn't known whether") : Does.Contain("but 'vault' still has it: "));
        Assert.That(File.ReadAllText(Env), Does.Not.Contain("Db__Password"));
        Assert.That(app["Db:Password"], Is.EqualTo("stored"));
    }

    [Test]
    public void AStoreThatCannotBeUsedChangesNothing([Values] bool delete)
    {
        Write(Pointer + "Db__Password=old\n");
        _store.Values["Db:Password"] = "stored";
        IConfiguration app = Start();
        byte[] before = Bytes();
        _store.LoadFailure = "Unreachable";
        SupprocomSecretsException refused = Refused(
            "ProviderUnreachable",
            () => delete ? app.DeleteSecretAsync("Db:Password") : app.SaveSecretAsync("Db:Password", Secret));
        Assert.That(refused.Message, Is.EqualTo(NothingSaved + "'vault' can't be used: the vault didn't answer."));
        Assert.That(Bytes(), Is.EqualTo(before));
        Assert.That(app["Db:Password"], Is.EqualTo("stored"));
        _store.LoadFailure = null;
        Assert.DoesNotThrowAsync(() => app.SaveSecretAsync("Db:Password", Secret));
    }

    [Test]
    public void ADisabledSecretIsNotSavedOver()
    {
        Write(Pointer);
        _store.Disabled["Db:Password"] = "Db--Password";
        _store.Disabled["Other"] = "Other";
        SupprocomSecretsOptions options = Options();
        options.AllowDisabledProviderSecrets = true;
        IConfiguration app = Start(options);
        SupprocomSecretsException refused = Refused("ProviderSecretDisabled", () => app.SaveSecretAsync("db:password", Secret));
        Assert.That(refused.Message, Is.EqualTo(NothingSaved + "'Db--Password' is disabled in 'vault'. Enable it there first."));
        Assert.That(_store.Writes, Is.Zero);
        Assert.DoesNotThrowAsync(() => app.SaveSecretAsync("Fresh", Secret));
    }

    [Test]
    public void ACancelledCallIsCancelled([Values] bool whileTheStoreSaves)
    {
        Write(Pointer);
        IConfiguration app = Start();
        byte[] before = Bytes();
        using var cancel = new CancellationTokenSource();
        if (whileTheStoreSaves)
        {
            _store.Failure = "hangs";
            _store.BeforeWrite = cancel.Cancel;
        }
        else
        {
            cancel.Cancel();
        }

        Assert.CatchAsync<OperationCanceledException>(() => app.SaveSecretAsync("Db:Password", Secret, cancel.Token));
        Assert.That(_store.Writes, Is.EqualTo(whileTheStoreSaves ? 1 : 0));
        Assert.That(app["Db:Password"], Is.Null);
        Assert.That(Bytes(), Is.EqualTo(before));
    }

    private string Env => Path.Combine(_app, ".env");

    private void Write(string text) => File.WriteAllText(Env, text);

    private byte[] Bytes() => File.ReadAllBytes(Env);

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private SupprocomSecretsOptions Options()
    {
        var options = new SupprocomSecretsOptions { OnNotice = _ => { }, EnvironmentName = "Production" };
        options.File.Directory = _app;
        options.ProviderAdapters.Add(_store);
        return options;
    }

    private IConfigurationRoot Start(SupprocomSecretsOptions? options = null) =>
        new ConfigurationBuilder().AddSupprocomSecrets(options ?? Options()).Build();

    /// <summary>The error of a call, which must not show a value anywhere.</summary>
    private static SupprocomSecretsException Refused(string code, Func<Task> call)
    {
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => call())!;
        Assert.That(refused.Code, Is.EqualTo(code), refused.Message);
        Assert.That(refused.ToString(), Does.Not.Contain(Secret));
        return refused;
    }

    private sealed class Mail
    {
        public string? Password { get; set; }
    }

    /// <summary>A store that keeps its values between starts.</summary>
    private sealed class MadeUpStore : ISecretStoreProvider, ISecretStore
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> Disabled { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? Failure { get; set; }
        public string? LoadFailure { get; set; }
        public string? DelayFor { get; set; }
        public Action? BeforeWrite { get; set; }
        public int Writes { get; private set; }
        public string Scheme => "made-up-store";
        IReadOnlyDictionary<string, string> ISecretStore.DisabledSecrets => Disabled;

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) => Task.FromResult<ISecretStore>(this);

        public async Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default)
        {
            await FailAsync(LoadFailure);
            return new Dictionary<string, string>(Values, StringComparer.Ordinal);
        }

        public async Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
        {
            Writes++;
            BeforeWrite?.Invoke();
            await FailAsync(Failure);
            if (value == DelayFor)
                await Task.Delay(300, CancellationToken.None);
            Values[key] = value;
        }

        public async Task DeleteAsync(string key, CancellationToken cancellationToken = default)
        {
            Writes++;
            BeforeWrite?.Invoke();
            await FailAsync(Failure);
            Values.Remove(key);
        }

        private static Task FailAsync(string? failure) => failure switch
        {
            null => Task.CompletedTask,
            "hangs" => new TaskCompletionSource().Task, // It ignores the token.
            "NotSupported" => throw new NotSupportedException(Secret),
            "NotImplemented" => throw new NotImplementedException(Secret),
            "other" => throw new InvalidOperationException(Secret),
            "Unreachable" => throw new SecretStoreException(SecretStoreFailure.Unreachable, "the vault didn't answer."),
            _ => throw new SecretStoreException(Enum.Parse<SecretStoreFailure>(failure), "the vault said no.")
        };
    }
}
