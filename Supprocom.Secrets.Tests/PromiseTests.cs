using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

#pragma warning disable CA1416 // The Unix file modes are used only on Unix.

namespace Supprocom.Secrets.Tests;

/// <summary>What the project page promises, as a user of the package would see it.</summary>
[TestFixture]
[NonParallelizable]
public sealed class PromiseTests
{
    private const string Secret = "made-up-secret-value";
    private readonly Dictionary<string, string?> _variables = [];
    private string _root = "";
    private string _app = "";

    [SetUp]
    public void CreateInstalledApp()
    {
        _root = Directory.CreateTempSubdirectory("supprocom-promise-").FullName;
        _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
        InstallationKeys.ContainerMarkers = [];
        Variable("XDG_DATA_HOME", Path.Combine(_root, "this-machine"));
        foreach (string name in new[] { "ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT", "DOTNET_RUNNING_IN_CONTAINER", "KUBERNETES_SERVICE_HOST", "STATE_DIRECTORY", SecretDocumentParser.SourceKey, InstallationKeys.Variable })
            Variable(name, null);
    }

    [TearDown]
    public void Delete()
    {
        foreach ((string name, string? value) in _variables)
            Environment.SetEnvironmentVariable(name, value);
        _variables.Clear();
        InstallationKeys.ContainerMarkers = ["/.dockerenv", "/run/.containerenv"];
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_app, (UnixFileMode)0b111_111_101);
        Directory.Delete(_root, recursive: true);
    }

    // 1. A copy that leaks is useless elsewhere.

    [Test]
    public async Task ANewAppWithDefaultSettingsEncryptsSavedValuesAndHandEdits()
    {
        var options = Options();
        options.File.Optional = true;
        Assert.That(Start(options)["Mail:Password"], Is.Null);
        await new SupprocomSecretFileStore(options).SetAsync("Mail:Password", Secret);
        Assert.That(Start()["Mail:Password"], Is.EqualTo(Secret));

        File.AppendAllText(Env, "# typed by an administrator\nTyped='by hand " + Secret + "' # note\n");
        Assert.That(Start()["Typed"], Is.EqualTo("by hand " + Secret));
        Assert.That(File.ReadAllText(Env), Does.Contain("# typed by an administrator\nTyped=\"encrypted:v1:").And.Contain("# note"));
        AssertCopyIsUseless();
    }

    [Test]
    public void AnEmptyValueStaysVisiblyEmptyUntilItIsFilledIn()
    {
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=\nPort=25\n");
        Start();
        Assert.That(File.ReadAllText(Env), Does.StartWith("Password=\nPort=\"encrypted:v1:"));
        Write(File.ReadAllText(Env).Replace("Password=", "Password=" + Secret));
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        AssertCopyIsUseless();
    }

    [TestCase(null)]
    [TestCase("Production")]
    [TestCase("Staging")]
    public void OutsideDevelopmentAPlainFileIsEncryptedAndTheNoticeSaysHowToUndoIt(string? environment)
    {
        Variable("DOTNET_ENVIRONMENT", environment);
        Write("Password=" + Secret + "\n");
        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        AssertCopyIsUseless();

        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "FileEncrypted");
        string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
        Assert.That(notice.Message, Does.Contain(Env).And.Contain(key).And.Contain("options.File.Protection = SecretFileProtection.None;"));

        options = Options();
        Start(options);
        Assert.That(options.Notices, Is.Empty, "said once");

        // The line from the notice brings the plain file back.
        options = Options();
        options.File.Protection = SecretFileProtection.None;
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllText(Env), Is.EqualTo("Password=\"" + Secret + "\"\n"));
    }

    [Test]
    public void DevelopmentKeepsAPlainFilePlainAndAnEncryptedOneEncrypted()
    {
        Write("Password=" + Secret + "\n");
        Variable("DOTNET_ENVIRONMENT", "Development");
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllText(Env), Is.EqualTo("Password=" + Secret + "\n"));

        Variable("DOTNET_ENVIRONMENT", null);
        Start();
        byte[] encrypted = File.ReadAllBytes(Env);
        Variable("DOTNET_ENVIRONMENT", "Development");
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
    }

    [Test]
    public void AnInterruptedKeyMoveIsFinishedByTheNextStart()
    {
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        Start();
        Assert.That(File.Exists(OldKey), Is.False);

        // The state after a crash just before the old key was deleted.
        File.WriteAllBytes(OldKey, old);
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        Assert.That(File.Exists(OldKey), Is.False);
        AssertCopyIsUseless();
    }

    [Test]
    public async Task PlainCopiesLeftBy01xAreEncryptedAndStayReadableForTheApp()
    {
        Write("A=1\n");
        string import = Path.Combine(_app, ".pre-supprocom-import-20261201-x"), unreadable = Path.Combine(_app, ".unreadable-20261201-x");
        File.WriteAllText(import, "{\"Password\":\"" + Secret + "\"}");
        File.WriteAllText(unreadable, "broken\nPassword=" + Secret + "\n");
        var options = Options();
        Start(options);
        AssertCopyIsUseless();
        Assert.That(options.Notices.Count(item => item.Code == "KeptCopyEncrypted"), Is.EqualTo(2));
        Assert.That(
            await new SupprocomSecretFileStore(options).ReadKeptCopyAsync(Path.GetFileName(unreadable)),
            Is.EqualTo("broken\nPassword=" + Secret + "\n"));

        // They also appear while the file is already encrypted.
        File.WriteAllText(import, "{\"Password\":\"" + Secret + "\"}");
        Start();
        AssertCopyIsUseless();
    }

    [TestCase("#OLD_PASSWORD=" + Secret)]
    [TestCase("# OLD_PASSWORD = '" + Secret + "' # rotated in May")]
    [TestCase("  ## export Old__Password=\"" + Secret + "\"")]
    [TestCase("#OLD_PASSWORD=\"" + Secret + "\"trailing")]
    [TestCase("#OLD_PASSWORD='" + Secret + " never closed")]
    [TestCase("# old: PASSWORD=" + Secret)]
    [TestCase("# was PASSWORD = " + Secret + ", until May")]
    [TestCase("# (PASSWORD='" + Secret + " with \\' spaces')")]
    [TestCase("#A=1 # PASSWORD=" + Secret + " # KEY=\"" + Secret + "\"")]
    [TestCase("B=1 # was B=" + Secret)]
    [TestCase("# was PASSWORD=correct horse " + Secret)]
    [TestCase("B=1 # was B='x' or " + Secret)]
    [TestCase("# old PASSWORD=\"first\n# " + Secret + "\" # KEY=" + Secret)]
    [TestCase("# old PASSWORD=\"never closed " + Secret)]
    [TestCase("# postgres://host/db?password=" + Secret + "&x=1")]
    [TestCase("# old /PASSWORD=" + Secret)]
    [TestCase("# old \"PASSWORD\" := " + Secret)]
    [TestCase("# Šifra=" + Secret)]
    [TestCase("# KEY=\"-----BEGIN KEY-----\n# " + Secret + "\n# -----END KEY-----\"")]
    public async Task ASwitchedOffValueIsEncryptedToo(string line)
    {
        // The template the file comes from has it, a hand edit adds it, and a file from 0.1.x may have it.
        File.WriteAllText(Path.Combine(_app, ".env.template"), line + "\nA=1\n");
        Start();
        File.Delete(Path.Combine(_app, ".env.template"));
        AssertCopyIsUseless();
        byte[] first = File.ReadAllBytes(Env);
        Start();
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(first), "the second start changes nothing");
        Assert.That(await new SupprocomSecretFileStore(Options()).ReadDocumentAsync(), Does.Contain(Secret), "the app can still show it");

        Write(line + "\n");
        Start();
        AssertNoSecretInFolder();

        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt(line + "\nA=1\n", old));
        File.WriteAllBytes(OldKey, old);
        Start();
        AssertCopyIsUseless();
    }

    [Test]
    public void RemovingOrAddingTheHashKeepsAnEncryptedValueWorking()
    {
        Write("#OLD_PASSWORD='" + Secret + "'\nNEW_PASSWORD=" + Secret + "2\n");
        Start();
        Write(File.ReadAllText(Env).Replace("#OLD", "OLD").Replace("NEW", "#NEW"));
        IConfiguration configuration = Start();
        Assert.That(configuration["OLD_PASSWORD"], Is.EqualTo(Secret));
        Assert.That(configuration["NEW_PASSWORD"], Is.Null);
        AssertCopyIsUseless();
    }

    [TestCase("# Payment provider, rotate monthly", ExpectedResult = true)]
    [TestCase("# Set the port = 25 for plain mail", ExpectedResult = false)]
    [TestCase("# Here x == y, or x => y", ExpectedResult = true)]
    [TestCase("# a=b? See https://example.test/?q=1", ExpectedResult = false)]
    [TestCase("# ===== Mail =====", ExpectedResult = true)]
    [TestCase("# --- = ---", ExpectedResult = true)]
    [TestCase("#EMPTY=", ExpectedResult = true)]
    [TestCase("#SUPPROCOM_SECRET_SOURCE=azure-keyvault://my-vault", ExpectedResult = true)]
    [TestCase("# https://example.test/?a=b", ExpectedResult = false)]
    [TestCase("# Port=25 is the usual one", ExpectedResult = false)]
    public bool AnOrdinaryCommentStaysReadable(string comment)
    {
        Write(comment + "\nA=1\n");
        Start();
        return File.ReadAllText(Env).StartsWith(comment + "\n", StringComparison.Ordinal);
    }

    [TestCase("DOTNET_RUNNING_IN_CONTAINER", "true")]
    [TestCase("KUBERNETES_SERVICE_HOST", "10.0.0.1")]
    [TestCase(null, null)]
    public void AContainerWithoutALastingKeyStopsAndChangesNothing(string? variable, string? value)
    {
        if (variable is not null)
            Variable(variable, value);
        else
            InstallationKeys.ContainerMarkers = [Path.Combine(_app, ".env")];
        Write("Password=" + Secret + "\n");
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Code, Is.EqualTo("KeyLocationUnavailable"));
        Assert.That(exception.Message, Does.Contain("SUPPROCOM_SECRETS_KEY").And.Contain("InstallationKeyPath").And.Contain("SecretFileProtection.None"));
        Assert.That(File.ReadAllText(Env), Is.EqualTo("Password=" + Secret + "\n"));

        Variable(InstallationKeys.Variable, Convert.ToBase64String([.. Enumerable.Range(7, 32).Select(item => (byte)item)]));
        IConfiguration configuration = Start();
        Assert.That(configuration["Password"], Is.EqualTo(Secret));
        Assert.That(configuration["SUPPROCOM_SECRETS_KEY"], Is.Null);
        Variable(InstallationKeys.Variable, null);
        AssertCopyIsUseless();
    }

    [TestCase("the settings folder")]
    [TestCase("a link to the settings folder")]
    [TestCase("the program's folder")]
    public void AKeyIsNeverCreatedInsideTheAppsFolder(string home)
    {
        string folder = home == "the program's folder" ? AppContext.BaseDirectory : _app;
        if (home == "a link to the settings folder")
        {
            if (OperatingSystem.IsWindows())
                Assert.Ignore("Links need a special right on Windows.");
            folder = Directory.CreateSymbolicLink(Path.Combine(_root, "home"), _app).FullName;
        }

        string data = Path.Combine(folder, ".local", "share");
        Variable("XDG_DATA_HOME", data);
        try
        {
            Write("Password=" + Secret + "\n");
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
            Assert.That(exception.Code, Is.EqualTo("KeyLocationInAppFolder"));
            Assert.That(exception.Message, Does.Contain(data).And.Contain("SUPPROCOM_SECRETS_KEY").And.Contain("InstallationKeyPath"));
            Assert.That(File.ReadAllText(Env), Is.EqualTo("Password=" + Secret + "\n"));
            Assert.That(Directory.Exists(Path.Combine(data, "Supprocom.Secrets")), Is.False);

            var options = Options();
            options.File.InstallationKeyPath = Path.Combine(_root, "elsewhere", "app.key");
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("KeyInProtectedFolder"));
            Variable("XDG_DATA_HOME", Path.Combine(_root, "this-machine"));
            AssertCopyIsUseless();
        }
        finally
        {
            if (home == "the program's folder" && Directory.Exists(Path.Combine(folder, ".local")))
                Directory.Delete(Path.Combine(folder, ".local"), recursive: true);
        }
    }

    [TestCase("/.local/share", "KeyLocationInAppFolder")]
    [TestCase(null, "KeyLocationUnavailable")]
    [TestCase("read-only", "KeyLocationUnavailable")]
    public void AnAppFrom01KeepsRunningWhenItsKeyHasNowhereToGo(string? home, string code)
    {
        if (home is null && !OperatingSystem.IsLinux())
            Assert.Ignore("Uses a folder in which nobody can create anything on Linux.");
        if (home == "read-only")
        {
            if (!OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess)
                Assert.Ignore("Uses Unix file modes that don't stop root.");
            if (OperatingSystem.IsWindows())
                DenyOnWindows(Directory.CreateDirectory(Path.Combine(_root, home)), FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories);
            else
                Directory.CreateDirectory(Path.Combine(_root, home), UnixFileMode.UserRead | UnixFileMode.UserExecute);
        }

        Variable("XDG_DATA_HOME", home is null ? "/proc/no-home" : home == "read-only" ? Path.Combine(_root, home) : _app + home);
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Single(item => item.Code == code).Message, Does.Contain(OldKey).And.Contain("InstallationKeyPath"), $"start {start + 1}");
            Assert.That(File.Exists(OldKey), Is.True);
        }

        var moved = Options();
        moved.File.InstallationKeyPath = Path.Combine(_root, "elsewhere", "app.key");
        Assert.That(Start(moved)["Password"], Is.EqualTo(Secret));
        Assert.That(File.Exists(OldKey), Is.False);
        Assert.That(moved.Notices.Select(item => item.Code), Does.Not.Contain(code));
        Variable("XDG_DATA_HOME", Path.Combine(_root, "this-machine"));
        AssertCopyIsUseless();
    }

    [Test]
    public async Task AKeyThatAlreadyLiesInsideTheAppsFolderWorksAndIsNamedOnEveryStart()
    {
        Write("Password=" + Secret + "\n");
        Start();
        string inside = Path.Combine(_app, ".local", "share");
        Directory.CreateDirectory(Path.GetDirectoryName(inside)!);
        Directory.Move(Path.Combine(_root, "this-machine"), inside);
        Variable("XDG_DATA_HOME", inside);
        string key = Directory.GetFiles(inside, "*.key", SearchOption.AllDirectories).Single();
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Single(item => item.Code == "KeyInProtectedFolder").Message, Does.Contain(key).And.Contain("InstallationKeyPath"), $"start {start + 1}");
        }

        await new SupprocomSecretFileStore(Options()).SetAsync("New", "1");
        string outside = Path.Combine(_root, "app.key");
        File.Move(key, outside);
        var moved = Options();
        moved.File.InstallationKeyPath = outside;
        Assert.That(Start(moved)["Password"], Is.EqualTo(Secret));
        Assert.That(moved.Notices.Select(item => item.Code), Does.Not.Contain("KeyInProtectedFolder"));
    }

    [Test]
    public void AnAppInsideTheAccountsHomeStartsWithoutAWarning()
    {
        Variable("XDG_DATA_HOME", Path.Combine(_root, ".local", "share"));
        Write("Password=" + Secret + "\n");
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("KeyInProtectedFolder").And.Not.Contain("KeyLocationInAppFolder"));
        }

        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        AssertCopyIsUseless();
    }

    [Test]
    public void AServiceWhoseHomeIsTheAppUsesTheFolderThatSystemdKeepsForIt()
    {
        string state = Path.Combine(_root, "state");
        Variable("XDG_DATA_HOME", Path.Combine(_app, ".local", "share"));
        Variable("STATE_DIRECTORY", OperatingSystem.IsWindows() ? null : state + ":" + state + "-2");
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Windows has no systemd.");
        Write("Password=" + Secret + "\n");
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        Assert.That(Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single(), Does.StartWith(state + Path.DirectorySeparatorChar));
        Variable("STATE_DIRECTORY", null);
        AssertCopyIsUseless();
    }

    [TestCase("own folder")]
    [TestCase("chosen file")]
    [TestCase("chosen file that a stopped process left")]
    [TestCase("the app's key store")]
    public void TheDiskHasTheKeyBeforeTheFirstValueIsEncryptedWithIt(string place)
    {
        const string plain = "Password=" + Secret + "\n";
        Write(plain);
        string chosen = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        SupprocomSecretsOptions Chosen()
        {
            var options = Options();
            if (place.StartsWith("chosen", StringComparison.Ordinal))
                options.File.InstallationKeyPath = chosen;
            else if (place != "own folder")
                options.File.InstallationKeyStore = new FileInstallationKeyStore(chosen);
            return options;
        }

        if (place.EndsWith("left", StringComparison.Ordinal))
            File.WriteAllBytes(chosen, [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        var seen = new List<string>();
        try
        {
            // The disk fails before it has the key's name: nothing may be encrypted with that key.
            Disk.FlushedHook = _ => throw new IOException("made-up");
            Assert.That(Code(() => Start(Chosen())), Is.EqualTo("InstallationKeyCreationFailed"));
            Assert.That(File.ReadAllText(Env), Is.EqualTo(plain));
            Assert.That(Directory.GetFiles(_root, "*.tmp", SearchOption.AllDirectories), Is.Empty);

            Disk.FlushedHook = folder => seen.Add(
                Directory.GetFiles(folder, "*.key").Length != 0 ? $"key, .env is {(File.ReadAllText(Env) == plain ? "plain" : "encrypted")}"
                : folder == _app ? $".env is {(File.ReadAllText(Env) == plain ? "plain" : "encrypted")}"
                : folder);
            Assert.That(Start(Chosen())["Password"], Is.EqualTo(Secret));
        }
        finally
        {
            Disk.FlushedHook = null;
        }

        Assert.That(seen.Distinct(), Is.EqualTo(new[] { "key, .env is plain", ".env is encrypted" }));
        Assert.That(Start(Chosen())["Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void ALongPathWorksForTheKeyAndTheFile()
    {
        string folder = Path.Combine(_app, new string('a', 120), new string('b', 120));
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, ".env"), "Password=" + Secret + "\n");
        var options = Options();
        options.File.Directory = folder;
        options.File.InstallationKeyPath = Path.Combine(_root, new string('c', 120), new string('d', 120), "app.key");
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllText(Path.Combine(folder, ".env")), Does.Not.Contain(Secret));
        Assert.That(File.Exists(options.File.InstallationKeyPath));
    }

    [Test]
    public void AnAccountWithoutTheKeyIsToldWhichFileIsMissingAndWhatToDo()
    {
        Write("Password=" + Secret + "\n");
        Start();
        string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
        string encrypted = File.ReadAllText(Env);

        // Another account, or a service with its own data folder, starts the same app.
        string mine = Path.Combine(_root, "another-account");
        Variable("XDG_DATA_HOME", mine);
        string wanted = Path.Combine(mine, "Supprocom.Secrets", "keys", Path.GetFileName(key));
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Code, Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(exception.Message, Does.Contain($"'{wanted}'").And.Contain("Another account or service").And.Contain("InstallationKeyPath").And.Not.Contain(Secret));

        // With its own place for the key, the app names that one, whether the file is missing or holds another key.
        string chosen = Path.Combine(_root, "chosen.key");
        var options = Options();
        options.File.InstallationKeyPath = chosen;
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => Start(options))!.Message, Does.Contain($"'{chosen}'").And.Contain(Path.GetFileName(key)));
        File.WriteAllBytes(chosen, new byte[32]);
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => Start(options))!.Message, Does.Contain($"'{chosen}'").And.Contain(Path.GetFileName(key)));
        Variable(InstallationKeys.Variable, Convert.ToBase64String(new byte[32]));
        Assert.That(Assert.Throws<SupprocomSecretsException>(() => Start())!.Message, Does.Contain("SUPPROCOM_SECRETS_KEY").And.Contain($"'{wanted}'"));
        Variable(InstallationKeys.Variable, null);
        Assert.That(File.ReadAllText(Env), Is.EqualTo(encrypted));

        // What the message says to do works.
        Directory.CreateDirectory(Path.GetDirectoryName(wanted)!);
        File.Copy(key, wanted);
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        File.Delete(wanted);
        options = Options();
        options.File.InstallationKeyPath = key;
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void AChosenKeyAnywhereInsideTheAppsFolderIsNamedOnEveryStart()
    {
        Write("Password=" + Secret + "\n");
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            options.File.InstallationKeyPath = Path.Combine(_app, "data", "keys", "app.key");
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Select(item => item.Code), Does.Contain("KeyInProtectedFolder"), $"start {start + 1}");
        }
    }

    [Test]
    public void AnAccountWithoutAHomeIsToldWhereAKeyCanGo()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("Uses a folder in which nobody can create anything on Linux.");
        Variable("XDG_DATA_HOME", "/proc/no-home");
        Write("Password=" + Secret + "\n");
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Code, Is.EqualTo("KeyLocationUnavailable"));
        Assert.That(exception.Message, Does.Contain("InstallationKeyPath"));
        Assert.That(File.ReadAllText(Env), Is.EqualTo("Password=" + Secret + "\n"));
    }

    [TestCase(true)]
    [TestCase(false)]
    public void TheFileKeepsItsGroupOrTheGroupLosesItsRights(bool canChange)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("Groups are read on Linux only.");
        string[] Groups(string option) => PackageAcceptanceTests.RunProcess("id", option, _root, expectedExitCode: 0).StandardOutput.Split((char[])[' ', '\n'], StringSplitOptions.RemoveEmptyEntries);
        string? other = Groups("-G").Except(Groups("-g")).FirstOrDefault();
        if (other is null)
            Assert.Ignore("This account is in one group only.");
        Write("Password=" + Secret + "\n");
        PackageAcceptanceTests.RunProcess("chgrp", $"{other} \"{Env}\"", _root, expectedExitCode: 0);
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        const UnixFileMode shared = owner | UnixFileMode.GroupRead | UnixFileMode.GroupWrite;
        File.SetUnixFileMode(Env, shared);
        var options = Options();
        Func<string, uint, uint, bool> change = FilePermissionSnapshot.ChangeOwner;
        try
        {
            if (!canChange)
                FilePermissionSnapshot.ChangeOwner = (_, _, _) => false;
            Start(options);
        }
        finally
        {
            FilePermissionSnapshot.ChangeOwner = change;
        }

        Assert.That(File.ReadAllText(Env), Does.Contain("encrypted:v1:"));
        Assert.That(InstallationKeys.GroupOf(Env) == uint.Parse(other!), Is.EqualTo(canChange));
        Assert.That(File.GetUnixFileMode(Env), Is.EqualTo(canChange ? shared : owner));
        Assert.That(options.Notices.Any(item => item.Code == "GroupNotKept"), Is.EqualTo(!canChange));
    }

    [Test]
    public void EachCauseThatNeedsAnotherRemedyHasItsOwnCode()
    {
        Write("Password=" + Secret + "\n");
        Variable(InstallationKeys.Variable, "not a key");
        Assert.That(Code(() => Start()), Is.EqualTo("InvalidInstallationKeyVariable"));
        Variable(InstallationKeys.Variable, null);
        Start();
        var store = new SupprocomSecretFileStore(Options());
        Assert.That(Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReadKeptCopyAsync(".unreadable-1"))!.Code, Is.EqualTo("KeptCopyMissing"));
        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        var options = Options();
        options.File.InstallationKeyStore = new WriteOnlyKeyStore();
        Assert.That(Code(() => Start(options)), Is.EqualTo("InstallationKeyStoreIncomplete"));
    }

    private sealed class WriteOnlyKeyStore : IInstallationKeyStore
    {
        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(new byte[32]);
    }

    [Test]
    public void AKeyThatCannotBeMovedIsReportedOnEveryStart()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            Assert.Ignore("Needs a folder that this account can't write to.");
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        File.SetUnixFileMode(_app, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Select(item => item.Code), Does.Contain("OldKeyNotMoved"), $"start {start + 1}");
        }
    }

    [Test]
    public void ACommentReadsTheSameAfterItWasEncryptedAndOpenedAgain()
    {
        const string text = "\uFEFF# old X=\"p\r\n# q\" # Y=z\r\n" + "M='two\nlines' # was M=" + Secret + " and C=2\nA=\"1\" # was A='it\\'s' and B=\"x\\ny\" or C=z; # D=\n# old: E = \"never closed\n# =\n";
        Write(text.ReplaceLineEndings("\r\n"));
        Start();
        AssertCopyIsUseless();
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        Start(options);
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(System.Text.Encoding.UTF8.GetBytes(text.ReplaceLineEndings("\r\n"))));
    }

    [Test]
    public void AValueCutOffAtAHashIsNamedOnceWithoutQuotingIt()
    {
        Write("Mail__Password=abc #1" + Secret + "\nEmpty= #2" + Secret + "\nQuoted='abc #3' # note\nPlain=abc#4\n");
        var options = Options();
        IConfiguration read = Start(options);
        Assert.That(read["Mail:Password"], Is.EqualTo("abc"));
        Assert.That(read["Quoted"], Is.EqualTo("abc #3"));
        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "TextAfterHashIgnored");
        Assert.That(notice.Keys, Is.EqualTo(new[] { "Mail:Password", "Empty" }));
        Assert.That(notice.Message, Does.Contain("Mail__Password, Empty.").And.Not.Contain(Secret).And.Not.Contain("abc"));

        options = Options();
        Start(options);
        Assert.That(options.Notices, Is.Empty, "said once");

        // Also when the line is typed into a file that is already encrypted.
        File.AppendAllText(Env, "Typed=abc #5\n");
        options = Options();
        Start(options);
        Assert.That(options.Notices.Single().Keys, Is.EqualTo(new[] { "Typed" }));

        // The advice in the notice works.
        Write("Mail__Password='abc #1'\n");
        options = Options();
        Assert.That(Start(options)["Mail:Password"], Is.EqualTo("abc #1"));
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("TextAfterHashIgnored"));
    }

    [Test]
    public void ReadableFilesBesideTheEncryptedOneAreNamedOnEveryStartAndLeftAlone()
    {
        Write("Password=" + Secret + "\n");
        string[] readable = [".dev.env", ".env.bak", ".env~", "..env.swp", "env.txt", "copy of settings"];
        foreach (string name in readable)
            File.WriteAllText(Path.Combine(_app, name), name == "..env.swp" ? "b0VIM\0" + Secret : "Password=" + Secret);
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Port=25\n");
        File.WriteAllText(Path.Combine(_app, "notes.txt"), "a=b");
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Start(options);
            string message = options.Notices.Single(item => item.Code == "ReadableCopies").Message;
            foreach (string name in readable)
                Assert.That(message, Does.Contain($"'{Path.Combine(_app, name)}'"));
            Assert.That(message, Does.Not.Contain("template").And.Not.Contain("notes").And.Not.Contain(Secret).And.Not.Contain($"'{Env}'"));
        }

        foreach (string name in readable)
        {
            Assert.That(File.ReadAllText(Path.Combine(_app, name)), Does.Contain(Secret));
            File.Delete(Path.Combine(_app, name));
        }

        File.Copy(Env, Path.Combine(_app, ".env.bak"));
        var clean = Options();
        Start(clean);
        Assert.That(clean.Notices, Is.Empty, "an encrypted copy gives nothing away");
    }

    [Test]
    public async Task ALinkedFileIsEncryptedWhereItIs()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Creating a link needs extra rights on Windows.");
        string real = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "shared")).FullName, "real.env");
        File.WriteAllText(real, "Password=" + Secret + "\n");
        File.CreateSymbolicLink(Env, real);
        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        await new SupprocomSecretFileStore(Options()).SetAsync("Added", Secret);
        Assert.That(new FileInfo(Env).LinkTarget, Is.EqualTo(real));
        Assert.That(File.ReadAllText(real), Does.Contain("Added=\"encrypted:v1:").And.Not.Contain(Secret));
        AssertCopyIsUseless();
    }

    [Test]
    public void ASecondNameOfThePlainFileIsReported()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The number of names is read on Linux only.");
        string other = Path.Combine(_root, "other.env");
        Write("Password=" + Secret + "\n");
        PackageAcceptanceTests.RunProcess("ln", $"\"{Env}\" \"{other}\"", _root, expectedExitCode: 0);
        var options = Options();
        Start(options);
        Assert.That(File.ReadAllText(other), Does.Contain(Secret));
        Assert.That(options.Notices.Single(item => item.Code == "ReadableCopies").Message, Does.Contain("hard link"));
    }

    [Test]
    public void AReplacedKeyIsNeverUsedForNewValues()
    {
        Write("Password=" + Secret + "\n");
        Start();
        string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
        File.WriteAllBytes(key, [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        byte[] before = File.ReadAllBytes(Env);
        var store = new SupprocomSecretFileStore(Options());
        Assert.That(Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReplaceDocumentAsync("New=" + Secret))!.Code, Is.EqualTo("InstallationKeyReplaced"));
        Assert.That(Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("New", Secret))!.Code, Is.EqualTo("InstallationKeyReplaced"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(before));
    }

    [Test]
    public void TheEncryptedTextDoesNotShowHowLongAValueIs()
    {
        Write("Short=1\nLong=" + Secret + Secret + "\n");
        Start();
        string[] lines = File.ReadAllLines(Env);
        Assert.That(lines[0].Length - "Short".Length, Is.EqualTo(lines[1].Length - "Long".Length));
        Assert.That(Start()["Long"], Is.EqualTo(Secret + Secret));
    }

    [TestCase(0)]
    [TestCase(63)]
    [TestCase(64)]
    [TestCase(65)]
    public void AValueOfAnyLengthComesBackExactly(int length)
    {
        byte[] key = [.. Enumerable.Range(1, 32).Select(item => (byte)item)];
        foreach (string value in new[] { new string('x', length), new string('\0', length), new string('\u0080', length) })
            Assert.That(EnvValueCipher.Decrypt("A", EnvValueCipher.Encrypt("A", value, key), key), Is.EqualTo(value));
    }

    [Test]
    public void AnErrorQuotesNoByteOfTheFile()
    {
        File.WriteAllBytes(Env, [.. "Password=pa"u8, 0xE4, .. "x"u8]);
        Exception exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.ToString(), Does.Contain("not valid UTF-8").And.Not.Contain("E4"));
    }

    [Test]
    public void ASettingPrintsItsNameOnly()
    {
        Assert.That(new SupprocomSecretSetting("Password", Secret).ToString(), Is.EqualTo("SupprocomSecretSetting { Key = Password }"));
    }

    [Test]
    public async Task OtherAccountsCannotWriteToTheFoldersEvenWithLooseDefaults()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Windows folders take their rights from the folder above.");
        uint before = SetDefaultMode(0);
        try
        {
            _app = Path.Combine(_root, "new-app");
            await new SupprocomSecretFileStore(Options()).SetAsync("Password", Secret);
        }
        finally
        {
            SetDefaultMode(before);
        }

        Assert.That(File.GetUnixFileMode(Path.Combine(_app, FileLock.Name)), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite), "nobody else can hold the lock");
        const UnixFileMode othersWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        string[] folders = [_app, Path.Combine(_root, "this-machine", "Supprocom.Secrets"), Path.Combine(_root, "this-machine", "Supprocom.Secrets", "keys")];
        foreach (string folder in folders)
            Assert.That(File.GetUnixFileMode(folder) & othersWrite, Is.EqualTo((UnixFileMode)0), folder);
    }

    [System.Runtime.InteropServices.DllImport("libc", EntryPoint = "umask")]
    private static extern uint SetDefaultMode(uint mode);

    [Test]
    public void OtherAccountsCannotReadTheKeyOrTheFile()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("WindowsKeyTests covers Windows.");
        Write("Password=" + Secret + "\n");
        Start();
        string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
        Assert.That(File.GetUnixFileMode(key), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
        // Others may open the file, but its values aren't readable in it.
        Assert.That(File.ReadAllText(Env), Does.Contain("Password=\"encrypted:v1:").And.Not.Contain(Secret));
    }

    // 2 and 5. Moving to another store is one line, and the code that reads IConfiguration stays as it is.

    [Test]
    public async Task OneLineMovesAFileWithValuesToAStoreAndBack()
    {
        Write("Db__Password=old\nMail__Port=25\n");
        Assert.That(Start()["Db:Password"], Is.EqualTo("old"));

        File.WriteAllText(Env, "SUPPROCOM_SECRET_SOURCE=test-store://vault\n" + File.ReadAllText(Env));
        var options = Options();
        IConfiguration configuration = Start(options);
        Assert.That(configuration["Db:Password"], Is.EqualTo("from-store"));
        Assert.That(configuration["Mail:Port"], Is.EqualTo("25"));
        Assert.That(options.OverriddenKeys, Is.EqualTo(new[] { "Db:Password" }));
        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "KeysOverriddenByProvider");
        Assert.That(notice.Message, Does.Contain("Db:Password").And.Not.Contain("old").And.Not.Contain("from-store"));

        var store = new SupprocomSecretFileStore(options);
        await store.SetAsync("Mail:Port", "26");
        Assert.That(Start()["Mail:Port"], Is.EqualTo("26"));
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("db:password", "x"))!;
        Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"));
        refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => new SupprocomSecretFileStore(Options()).SetAsync("Db:Password", "x"))!;
        Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"), "also before the configuration was loaded");

        File.WriteAllText(Env, File.ReadAllText(Env).Replace("SUPPROCOM_SECRET_SOURCE=test-store://vault\n", ""));
        Assert.That(Start()["Db:Password"], Is.EqualTo("old"));
    }

    [Test]
    public void AStoreWorksWithoutAnyFile()
    {
        Variable(SecretDocumentParser.SourceKey, "test-store://vault");
        Assert.That(Start()["Db:Password"], Is.EqualTo("from-store"));
        Assert.That(Directory.GetFiles(_app).Select(Path.GetFileName), Is.SubsetOf(new[] { FileLock.Name }));
    }

    [Test]
    public void ProcessVariablesComeLastUnlessTheFileIsToldToWin()
    {
        Variable("Db__Password", "from-process");
        Variable("NOT_IN_THE_FILE", "x");
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nDb__Password=old\n");
        Assert.That(Start()["Db:Password"], Is.EqualTo("from-process"));
        Assert.That(Start()["NOT_IN_THE_FILE"], Is.Null);
        var options = Options();
        options.FileOverridesProcessEnvironment = true;
        Assert.That(Start(options)["Db:Password"], Is.EqualTo("from-store"));

        Variable(SecretDocumentParser.SourceKey, "missing://vault");
        options = Options();
        options.FileOverridesProcessEnvironment = true;
        Assert.That(Start(options)["Db:Password"], Is.EqualTo("from-store"), "the file's source wins too");
        Assert.That(Code(() => Start()), Is.EqualTo("ProviderAdapterMissing"));
    }

    [Test]
    public void TheHostsCommandLineStillWinsOverTheFile()
    {
        Write("Port=1\n");
        var configuration = new ConfigurationManager();
        configuration.AddEnvironmentVariables();
        configuration.AddInMemoryCollection([new("Port", "from-command-line")]);
        configuration.AddSupprocomSecrets(Options());
        Assert.That(configuration["Port"], Is.EqualTo("from-command-line"));
    }

    // 3. Every failure has its own code, on every public method and at startup.

    [TestCase(SecretStoreFailure.SignInFailed, "ProviderSignInFailed")]
    [TestCase(SecretStoreFailure.AccessDenied, "ProviderAccessDenied")]
    [TestCase(SecretStoreFailure.NotFound, "ProviderNotFound")]
    [TestCase(SecretStoreFailure.SecretNotFound, "ProviderSecretNotFound")]
    [TestCase(SecretStoreFailure.Unreachable, "ProviderUnreachable")]
    [TestCase(SecretStoreFailure.RequestFailed, "ProviderRequestFailed")]
    public void AStoreThatCannotBeUsedStopsTheStartAndNamesTheCause(SecretStoreFailure failure, string code)
    {
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nDb__Password=" + Secret + "\n");
        var options = Options(new TestStoreProvider(() => throw new SecretStoreException(failure, "the cause.")));
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.Message, Is.EqualTo("'vault' can't be used: the cause."));
    }

    [Test]
    public void TheTimeoutIsTheConfiguredOneEvenWhenAnAdapterIgnoresIt()
    {
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\n");
        using var release = new ManualResetEventSlim();
        TestStoreProvider Blocking() => new(() => { release.Wait(); return []; });
        var options = Options(Blocking());
        options.ProviderLoadTimeout = TimeSpan.FromMilliseconds(50);
        Assert.That(Code(() => Start(options)), Is.EqualTo("ProviderTimeout"));
        foreach (TimeSpan refused in new[] { TimeSpan.Zero, TimeSpan.FromSeconds(-5) })
        {
            options = Options(Blocking());
            options.ProviderLoadTimeout = refused;
            Assert.That(Code(() => Start(options)), Is.EqualTo("InvalidProviderTimeout"));
        }

        release.Set();
        options = Options();
        options.ProviderLoadTimeout = Timeout.InfiniteTimeSpan;
        Assert.That(Start(options)["Db:Password"], Is.EqualTo("from-store"));
    }

    [Test]
    public void AMissingFileNamesEveryWayOut()
    {
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Code, Is.EqualTo("EnvFileMissing"));
        Assert.That(exception.Message, Does.Contain(Env).And.Contain("SUPPROCOM_SECRET_SOURCE").And.Contain("Optional"));
        var elsewhere = Options();
        elsewhere.File.Directory = Path.Combine(_root, "not-created");
        Assert.That(Code(() => Start(elsewhere)), Is.EqualTo("EnvFileMissing"));
        Assert.That(Directory.Exists(elsewhere.File.Directory), Is.False);
    }

    private static readonly (string Name, Func<SupprocomSecretFileStore, Task> Run)[] Methods =
    [
        ("LoadAsync", store => store.LoadAsync()),
        ("SetAsync", store => store.SetAsync("New", "1")),
        ("DeleteAsync", store => store.DeleteAsync("A")),
        ("ReadDocumentAsync", store => store.ReadDocumentAsync()),
        ("ReplaceDocumentAsync", store => store.ReplaceDocumentAsync("A=2\nB=3\n")),
        ("UpdateDocumentAsync", store => store.UpdateDocumentAsync(settings => [.. settings, new("New", "1")])),
        ("GetStateAsync", store => store.GetStateAsync()),
        ("UnprotectAsync", store => store.UnprotectAsync())
    ];

    private static IEnumerable<TestCaseData> Failures()
    {
        foreach (string situation in new[] { "folder instead of file", "no read access", "in use", "no write access", "file instead of folder", "lost key", "replaced key", "changed value" })
        {
            foreach ((string name, _) in Methods)
                yield return new TestCaseData(situation, name);
            yield return new TestCaseData(situation, "startup");
        }
    }

    [TestCaseSource(nameof(Failures))]
    public async Task EveryFailureOfEveryPublicMethodHasACode(string situation, string method)
    {
        if (!OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess)
            Assert.Ignore("Uses Unix file modes that don't stop root.");
        Write("# " + situation + "\nA=" + Secret + "\nB=kept\n");
        Start();
        var options = Options();
        string code = situation switch
        {
            "file instead of folder" => "EnvDirectoryIsFile",
            "folder instead of file" => "EnvFileIsFolder",
            "no read access" => "EnvFileReadDenied",
            "in use" => "EnvFileReadFailed",
            "no write access" => "EnvFileWriteDenied",
            "lost key" => "InstallationKeyUnavailable",
            "replaced key" => "InstallationKeyReplaced",
            _ => "ValueAuthenticationFailed"
        };
        bool works = false;
        using FileStream? inUse = situation == "in use" ? new FileStream(Env, FileMode.Open, FileAccess.Read, FileShare.None) : null;
        switch (situation)
        {
            case "folder instead of file":
                File.Delete(Env);
                Directory.CreateDirectory(Env);
                break;
            case "no read access":
                if (OperatingSystem.IsWindows())
                    DenyOnWindows(new FileInfo(Env), FileSystemRights.ReadData);
                else
                    File.SetUnixFileMode(Env, UnixFileMode.None);
                code = method is "GetStateAsync" or "UnprotectAsync" ? "ProtectionFileReadDenied" : code;
                break;
            case "in use":
                code = method is "GetStateAsync" or "UnprotectAsync" ? "ProtectionFileReadFailed" : code;
                break;
            case "no write access":
                if (OperatingSystem.IsWindows())
                    DenyOnWindows(new DirectoryInfo(_app), FileSystemRights.CreateFiles);
                else
                    File.SetUnixFileMode(_app, UnixFileMode.UserRead | UnixFileMode.UserExecute);
                works = method is "LoadAsync" or "ReadDocumentAsync" or "GetStateAsync" or "startup";
                code = method == "UnprotectAsync" ? "ProtectionUnprotectWriteDenied" : code;
                break;
            case "file instead of folder":
                options.File.Directory = Env;
                break;
            case "lost key":
                Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
                works = method is "GetStateAsync" or "ReplaceDocumentAsync";
                break;
            case "replaced key":
                File.WriteAllBytes(Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single(), [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
                works = method is "GetStateAsync";
                break;
            default:
                File.WriteAllText(Env, File.ReadAllText(Env).Replace("A=\"", "C=\""));
                works = method is "GetStateAsync" or "ReplaceDocumentAsync";
                break;
        }

        Exception? thrown = null;
        try
        {
            if (method == "startup")
                Start(options);
            else
                await Methods.Single(item => item.Name == method).Run(new SupprocomSecretFileStore(options));
        }
        catch (Exception exception)
        {
            thrown = exception;
        }

        if (works)
        {
            Assert.That(thrown, Is.Null);
            return;
        }

        Assert.That(thrown, Is.TypeOf<SupprocomSecretsException>());
        Assert.That(((SupprocomSecretsException)thrown!).Code, Is.EqualTo(code));
        Assert.That(thrown.ToString(), Does.Not.Contain(Secret));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(_app, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Assert.That(Directory.GetFiles(_app, "*.tmp"), Is.Empty);
    }

    [Test]
    public async Task NoSavingMethodResetsADamagedFile()
    {
        const string damaged = "Password=" + Secret + "\nthis is not a setting\n";
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=template\n");
        foreach ((string name, Func<SupprocomSecretFileStore, Task> run) in Methods)
        {
            if (name is "LoadAsync" or "ReplaceDocumentAsync" or "GetStateAsync")
                continue;
            Write(damaged);
            var options = Options();
            options.File.Recovery = SecretFileRecovery.QuarantineAndRestoreTemplate;
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => run(new SupprocomSecretFileStore(options)), name)!;
            Assert.That(exception.Code, Is.EqualTo(name == "UnprotectAsync" ? "ProtectionFileAlreadyPlaintext" : "InvalidDotenvAssignment"), name);
            Assert.That(File.ReadAllText(Env), Is.EqualTo(damaged), name);
        }

        var starting = Options();
        starting.File.Recovery = SecretFileRecovery.QuarantineAndRestoreTemplate;
        Assert.That(Start(starting)["Password"], Is.EqualTo("template"));
        Assert.That(starting.Notices.Single(item => item.Code == "FileReset").Message, Does.Contain("line 2").And.Not.Contain(Secret));
        AssertCopyIsUseless();
        string kept = Path.GetFileName(Directory.GetFiles(_app, ".unreadable-*").Single());
        Assert.That(await new SupprocomSecretFileStore(Options()).ReadKeptCopyAsync(kept), Is.EqualTo(damaged));
    }

    /// <summary>Takes a right from this account, which stops an administrator as well.</summary>
    private static void DenyOnWindows(FileSystemInfo item, FileSystemRights right)
    {
        var rule = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, right, AccessControlType.Deny);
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
    }

    private string Env => Path.Combine(_app, ".env");

    private string OldKey => Path.Combine(_app, ".installation.key");

    private void Write(string text) => File.WriteAllText(Env, text);

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private SupprocomSecretsOptions Options(ISecretStoreProvider? provider = null)
    {
        var options = new SupprocomSecretsOptions { OnNotice = _ => { } };
        options.File.Directory = _app;
        options.ProviderAdapters.Add(provider ?? new TestStoreProvider(() => new() { ["Db:Password"] = "from-store" }));
        return options;
    }

    private IConfiguration Start(SupprocomSecretsOptions? options = null) =>
        new ConfigurationBuilder().AddSupprocomSecrets(options ?? Options()).Build();

    private static string Code(Action action) =>
        Assert.Throws<SupprocomSecretsException>(() => action())!.Code;

    /// <summary>No file in the app's folder shows the secret, and another machine can't open the settings.</summary>
    private void AssertCopyIsUseless()
    {
        AssertNoSecretInFolder();
        string? data = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        try
        {
            Assert.That(Code(() => Start()), Is.EqualTo("InstallationKeyUnavailable"));
        }
        finally
        {
            Environment.SetEnvironmentVariable("XDG_DATA_HOME", data);
        }
    }

    private void AssertNoSecretInFolder()
    {
        foreach (string file in Directory.GetFiles(_app, "*", SearchOption.AllDirectories))
            Assert.That(File.ReadAllText(file), Does.Not.Contain(Secret), file);
    }

    private sealed class TestStoreProvider(Func<Dictionary<string, string>> load) : ISecretStoreProvider, ISecretStore
    {
        public string Scheme => "test-store";

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) => Task.FromResult<ISecretStore>(this);

        public Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyDictionary<string, string>>(load());

        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
