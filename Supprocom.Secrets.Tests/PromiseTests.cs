using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Win32.SafeHandles;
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
        Disk.FlushedHook = null;
        Disk.ErrorHook = null;
        Disk.SyncedHook = null;
        Disk.BeforeNewNameHook = null;
        Disk.CreatedHook = null;
        Disk.BeforeRightsHook = null;
        SecretFolder.StatxIsMissing = false;
        SecretFolder.HardLinksAreMissing = false;
        SecretFolder.RenameAlwaysReplaces = false;
        Disk.BeforeRenameHook = null;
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
        DirectoryInfo? readOnlyDir = null;
        FileSystemAccessRule? readOnlyRule = null;
        if (home == "read-only")
        {
            if (!OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess)
                Assert.Ignore("Uses Unix file modes that don't stop root.");
            if (OperatingSystem.IsWindows())
            {
                readOnlyDir = Directory.CreateDirectory(Path.Combine(_root, home));
                readOnlyRule = DenyOnWindows(readOnlyDir, FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories);
            }
            else
            {
                Directory.CreateDirectory(Path.Combine(_root, home), UnixFileMode.UserRead | UnixFileMode.UserExecute);
            }
        }

        try
        {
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
        finally
        {
            if (readOnlyDir is not null && readOnlyRule is not null)
                RemoveRuleOnWindows(readOnlyDir, readOnlyRule);
        }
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
        // Windows has no flush of a folder: the disk has a name when MoveFileEx returns, and nothing moves a key that was there.
        bool keyMoves = !(OperatingSystem.IsWindows() && place.EndsWith("left", StringComparison.Ordinal));

        // The disk fails before it has the key's name: nothing may be encrypted with that key.
        if (OperatingSystem.IsWindows())
            Disk.FlushedHook = _ => throw new IOException("made-up");
        else
            Disk.ErrorHook = _ => 5;
        if (keyMoves)
        {
            Assert.That(Code(() => Start(Chosen())), Is.EqualTo("InstallationKeyCreationFailed"));
            Assert.That(File.ReadAllText(Env), Is.EqualTo(plain));
            Assert.That(Directory.GetFiles(_root, "*.tmp", SearchOption.AllDirectories), Is.Empty);
            if (OperatingSystem.IsWindows())
                File.Delete(chosen); // The move had put it there before the failure, and a key that is there isn't moved again.
        }

        var seen = new List<string>();
        Disk.ErrorHook = null;
        Disk.FlushedHook = folder =>
        {
            string state = File.ReadAllText(Env) == plain ? "plain" : "encrypted";
            if (Directory.GetFiles(folder, "*.key").Length != 0)
                seen.Add($"key, .env is {state}");
            else if (folder == _app)
                seen.Add($".env is {state}");
        };
        Assert.That(Start(Chosen())["Password"], Is.EqualTo(Secret));
        Disk.FlushedHook = null;

        Assert.That(seen.Distinct(), Is.EqualTo(keyMoves ? ["key, .env is plain", ".env is encrypted"] : new[] { ".env is encrypted" }));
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
        Assert.That(exception.Message, Does.Contain($"'{wanted}'").And.Contain("another account or service").And.Contain("InstallationKeyPath").And.Not.Contain(Secret));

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

    [TestCase("default folder")]
    [TestCase("wrong variable")]
    [TestCase("wrong InstallationKeyPath")]
    [TestCase("missing InstallationKeyPath")]
    [TestCase("own store with a missing file")]
    [TestCase("own store with another key")]
    [TestCase("container without any key")]
    [TestCase("variable unset after it was used")]
    [TestCase("key folder without access")]
    [TestCase("keys folder itself without access")]
    [TestCase("folder where the key file belongs")]
    [TestCase("right key in a folder without access")]
    public void TheMissingKeyMessageSaysOnlyWhatIsTrueAndItsRemedyWorks(string situation)
    {
        bool withoutAccess = situation.EndsWith("without access", StringComparison.Ordinal);
        if (withoutAccess && (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess))
            Assert.Ignore("Needs a folder that this account can't open.");
        byte[] made = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        byte[] wrong = [.. Enumerable.Range(101, 32).Select(value => (byte)value)];
        string chosen = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        bool fromVariable = situation.Contains("variable", StringComparison.Ordinal);
        bool fromStore = situation.StartsWith("own store", StringComparison.Ordinal);
        bool fromPath = situation.Contains("InstallationKeyPath", StringComparison.Ordinal) || situation.StartsWith("right key", StringComparison.Ordinal) ||
            situation.StartsWith("folder where", StringComparison.Ordinal);
        SupprocomSecretsOptions Configured(string file)
        {
            var options = Options();
            if (fromStore)
                options.File.InstallationKeyStore = new FileInstallationKeyStore(file);
            else if (fromPath)
                options.File.InstallationKeyPath = file;
            return options;
        }

        if (fromVariable)
            Variable(InstallationKeys.Variable, Convert.ToBase64String(made));
        Write("Password=" + Secret + "\n");
        Start(Configured(chosen));
        string encrypted = File.ReadAllText(Env);
        byte[] key = fromVariable ? made
            : File.ReadAllBytes(fromStore || fromPath ? chosen : Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single());
        string id = EnvValueCipher.KeyId(key);
        string data = Path.Combine(_root, "this-machine");
        string Own() => Path.Combine(data, "Supprocom.Secrets", "keys", $"{id}.key");
        string start = $"The values in '{_app}' were encrypted with key {id}, and this program doesn't have that key.";
        string There(string path) => $"'{path}' isn't there.";
        string CannotOpen(string path) => $"'{path}' can't be opened by this account; check the rights on the file and its folders.";
        string LongRemedy() => $"If another account or service started the app first, copy {id}.key from its data folder to '{Path.GetDirectoryName(Own())}', readable only for this account. " +
                               "If the key came from SUPPROCOM_SECRETS_KEY or InstallationKeyPath, set that again.";
        string pathRemedy = $"Put the file with key {id} at '{chosen}', or set InstallationKeyPath to where it is.";
        string storeRemedy = $"The app's own key store has to return key {id}.";

        string expected;
        Func<SupprocomSecretsOptions> followRemedy = () => Configured(chosen);
        string? closed = null;
        switch (situation)
        {
            case "default folder":
                data = Path.Combine(_root, "another-account");
                Variable("XDG_DATA_HOME", data);
                expected = $"{start} {There(Own())} {LongRemedy()}";
                followRemedy = () =>
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(Own())!);
                    File.WriteAllBytes(Own(), key);
                    return Options();
                };
                break;
            case "wrong variable":
                Variable(InstallationKeys.Variable, Convert.ToBase64String(wrong));
                expected = $"{start} The SUPPROCOM_SECRETS_KEY variable holds another key. {There(Own())} Set SUPPROCOM_SECRETS_KEY to key {id}.";
                followRemedy = () =>
                {
                    Variable(InstallationKeys.Variable, Convert.ToBase64String(made));
                    return Options();
                };
                break;
            case "wrong InstallationKeyPath":
                File.WriteAllBytes(chosen, wrong);
                expected = $"{start} '{chosen}' holds another key. {There(Own())} {pathRemedy}";
                followRemedy = () =>
                {
                    File.WriteAllBytes(chosen, key);
                    return Configured(chosen);
                };
                break;
            case "missing InstallationKeyPath":
            case "own store with a missing file":
                File.Delete(chosen);
                expected = fromStore
                    ? $"{start} The existing installation key '{chosen}' is unavailable. {There(Own())} {storeRemedy}"
                    : $"{start} {There(chosen)} {There(Own())} {pathRemedy}";
                followRemedy = () =>
                {
                    File.WriteAllBytes(chosen, key);
                    return Configured(chosen);
                };
                break;
            case "own store with another key":
                File.WriteAllBytes(chosen, wrong);
                expected = $"{start} The app's own key store returned another key. {There(Own())} {storeRemedy}";
                followRemedy = () =>
                {
                    File.WriteAllBytes(chosen, key);
                    return Configured(chosen);
                };
                break;
            case "container without any key":
                Variable("DOTNET_RUNNING_IN_CONTAINER", "true");
                expected = $"{start} Set SUPPROCOM_SECRETS_KEY to key {id}, or InstallationKeyPath to a file with it.";
                followRemedy = () =>
                {
                    File.WriteAllBytes(chosen, key);
                    var options = Options();
                    options.File.InstallationKeyPath = chosen;
                    Assert.That(Start(options)["Password"], Is.EqualTo(Secret), "the second remedy");
                    Variable(InstallationKeys.Variable, Convert.ToBase64String(key));
                    return Options();
                };
                break;
            case "variable unset after it was used":
                Variable(InstallationKeys.Variable, null);
                expected = $"{start} {There(Own())} {LongRemedy()}";
                followRemedy = () =>
                {
                    Variable(InstallationKeys.Variable, Convert.ToBase64String(made));
                    return Options();
                };
                break;
            case "key folder without access":
                closed = Path.Combine(data, "Supprocom.Secrets");
                expected = $"{start} {CannotOpen(Own())} {LongRemedy()}";
                followRemedy = () => Options(); // The key is there, once this account can read it.
                break;
            case "keys folder itself without access":
                closed = Path.GetDirectoryName(Own())!;
                expected = $"{start} {CannotOpen(Own())} {LongRemedy()}";
                followRemedy = () => Options();
                break;
            case "folder where the key file belongs":
                File.Delete(chosen);
                Directory.CreateDirectory(chosen);
                expected = $"{start} '{chosen}' is a folder, not a key file. {There(Own())} {pathRemedy}";
                followRemedy = () =>
                {
                    Directory.Delete(chosen);
                    File.WriteAllBytes(chosen, key);
                    return Configured(chosen);
                };
                break;
            default:
                closed = Path.GetDirectoryName(chosen)!;
                expected = $"{start} {CannotOpen(chosen)} {There(Own())} {pathRemedy}";
                followRemedy = () =>
                {
                    string copy = Path.Combine(_root, "copy.key");
                    File.WriteAllBytes(copy, key);
                    return Configured(copy);
                };
                break;
        }

        UnixFileMode mode = default;
        if (closed is not null && !OperatingSystem.IsWindows())
        {
            mode = File.GetUnixFileMode(closed);
            File.SetUnixFileMode(closed, UnixFileMode.None);
        }

        try
        {
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start(Configured(chosen)))!;
            TestContext.Progress.WriteLine($"MESSAGE [{situation}] {exception.Message}");
            Assert.That(exception.Code, Is.EqualTo(closed is null ? "InstallationKeyUnavailable" : "InstallationKeyReadDenied"));
            // What the app's own key store said stays reachable.
            Assert.That(exception.InnerException, situation == "own store with a missing file" ? Is.TypeOf<SupprocomSecretsException>()
                : closed is null ? Is.Null : Is.TypeOf<UnauthorizedAccessException>());
            Assert.That(exception.Message, Is.EqualTo(expected));
            Assert.That(exception.Message, Does.Not.Contain(Secret).And.Not.Contain(Convert.ToBase64String(key)).And.Not.Contain(Convert.ToHexString(key)));
            Assert.That(File.ReadAllText(Env), Is.EqualTo(encrypted));
            if (situation == "right key in a folder without access")
                Assert.That(Start(followRemedy())["Password"], Is.EqualTo(Secret));
        }
        finally
        {
            if (closed is not null && !OperatingSystem.IsWindows())
                File.SetUnixFileMode(closed, mode);
        }

        Assert.That(Start(followRemedy())["Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void TheResetNoticeDoesNotSayThatNothingWasChanged()
    {
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=\n");
        Write("Password=" + Secret + "\n");
        Start();
        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-account"));
        var options = Options();
        options.File.Recovery = SecretFileRecovery.QuarantineAndRestoreTemplate;
        Start(options);
        string message = options.Notices.Single(item => item.Code == "FileReset").Message;
        TestContext.Progress.WriteLine($"MESSAGE [reset notice] {message}");
        Assert.That(message, Does.Contain("ALL SETTINGS WERE RESET").And.Not.Contain("Nothing was changed").And.Not.Contain(Secret));
    }

    [Test]
    public void AnOldFileWithAMissingInstallationKeyPathNamesThatPath()
    {
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        // This account has a key of its own, which doesn't open the file.
        byte[] other = [.. Enumerable.Range(101, 32).Select(value => (byte)value)];
        string keys = Directory.CreateDirectory(Path.Combine(_root, "this-machine", "Supprocom.Secrets", "keys")).FullName;
        File.WriteAllBytes(Path.Combine(keys, EnvValueCipher.KeyId(other) + ".key"), other);
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(_root, "chosen.key");
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
        TestContext.Progress.WriteLine($"MESSAGE [old file, missing InstallationKeyPath] {exception.Code} {exception.Message}");
        Assert.That(exception.Code, Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(exception.Message, Does.Contain($"'{options.File.InstallationKeyPath}'"));
    }

    [TestCase("key folder", true)]
    [TestCase("new folder above it", true)]
    [TestCase("folder that holds the highest new one", true)]
    [TestCase("folder further up", false)]
    public void AnErrorOfTheDiskStopsTheStartOnlyForAFolderThatGotANewName(string where, bool stops)
    {
        OnlyWhereFoldersAreFlushed();
        const string plain = "Password=" + Secret + "\n";
        Write(plain);
        string holder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string above = Path.Combine(holder, "new1"), folder = Path.Combine(above, "new2");
        string failing = where switch { "key folder" => folder, "new folder above it" => above, "folder further up" => _root, _ => holder };
        int reported = 0;
        Disk.ErrorHook = path => path == failing && ++reported > 0 ? 5 : 0;
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(folder, "app.key");
        if (stops)
        {
            Assert.That(Code(() => Start(options)), Is.EqualTo("InstallationKeyCreationFailed"));
            Assert.That(File.ReadAllText(Env), Is.EqualTo(plain));
        }
        else
        {
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        }

        Assert.That(reported, Is.GreaterThan(0), "the folder was flushed");
    }

    [TestCase("new")]
    [TestCase("there")]
    public void TheFoldersAboveAKeyAreFlushedToo(string key)
    {
        OnlyWhereFoldersAreFlushed();
        Write("Password=" + Secret + "\n");
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys", "deeper")).FullName;
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(folder, "app.key");
        if (key == "there")
            File.WriteAllBytes(options.File.InstallationKeyPath, [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        var seen = new List<string>();
        Disk.FlushedHook = seen.Add;
        Start(options);
        Assert.That(seen, Does.Contain(folder).And.Contain(Path.Combine(_root, "keys")).And.Contain(_root).And.Contain(Path.GetDirectoryName(_root)!));
    }

    [TestCase("its own folder", true)]
    [TestCase("a folder further up", false)]
    public async Task TheFolderOfAKeyThatWasThereIsFlushedOncePerProcess(string failing, bool stops)
    {
        OnlyWhereFoldersAreFlushed();
        const string plain = "Password=" + Secret + "\n";
        Write(plain);
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(folder, "app.key");
        File.WriteAllBytes(options.File.InstallationKeyPath, [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        string bad = stops ? folder : _root;
        Disk.ErrorHook = path => path == bad ? 5 : 0;
        if (stops)
        {
            Assert.That(Code(() => Start(options)), Is.EqualTo("InstallationKeyCreationFailed"));
            Assert.That(File.ReadAllText(Env), Is.EqualTo(plain));
        }

        Disk.ErrorHook = stops ? null : Disk.ErrorHook;
        var seen = new List<string>();
        Disk.FlushedHook = seen.Add;
        var store = new SupprocomSecretFileStore(options);
        for (int save = 0; save < 3; save++)
            await store.SetAsync($"Value{save}", "made-up");
        Assert.That(seen.Count(path => path == folder), Is.EqualTo(1));
    }

    [Test]
    public void AFolderThatCannotBeFlushedAloneIsWrittenWithEverythingOnce()
    {
        OnlyWhereFoldersAreFlushed();
        Write("Password=" + Secret + "\n");
        string drop = Directory.CreateDirectory(Path.Combine(_root, "drop")).FullName;
        int synced = 0;
        Disk.SyncedHook = () => synced++;
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(drop, "sub", "app.key");
        SetMode(drop, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(synced, Is.EqualTo(1));
        }
        finally
        {
            SetMode(drop, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [Test]
    public async Task SavingWithAKeyThatWasThereNeverWritesTheWholeMachine()
    {
        OnlyWhereFoldersAreFlushed();
        Write("Password=" + Secret + "\n");
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(folder, "app.key");
        File.WriteAllBytes(options.File.InstallationKeyPath, [.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        SetMode(options.File.InstallationKeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        int synced = 0;
        Disk.SyncedHook = () => synced++;
        SetMode(folder, UnixFileMode.UserExecute);
        try
        {
            Start(options);
            var store = new SupprocomSecretFileStore(options);
            await store.SetAsync("Second", "made-up");
            await store.SetAsync("Third", "made-up");
            Assert.That(synced, Is.Zero);
        }
        finally
        {
            SetMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [Test]
    public async Task AnErrorOfTheDiskAfterEnvWasReplacedSaysThatItWasReplaced()
    {
        OnlyWhereFoldersAreFlushed();
        Write("Password=" + Secret + "\n");
        Start();
        string before = File.ReadAllText(Env);
        Disk.ErrorHook = path => path == _app ? 5 : 0;
        var store = new SupprocomSecretFileStore(Options());
        var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("Other", "made-up"))!;
        TestContext.Progress.WriteLine($"MESSAGE [EIO on the .env folder] {exception.Code} {exception.Message}");
        Assert.That(exception.Code, Is.EqualTo("EnvFileWriteFailed"));
        Assert.That(exception.Message, Is.EqualTo($"'{Env}' was replaced, but the disk reported an error, so the change may be lost."));
        Assert.That(File.ReadAllText(Env), Is.Not.EqualTo(before).And.Contain("Other="));
        Disk.ErrorHook = null;
        Assert.That((await new SupprocomSecretFileStore(Options()).LoadAsync())["Other"], Is.EqualTo("made-up"));
    }

    [Test]
    public void AKeyInAFolderThatCanBeEnteredButNotListedIsReadAndNothingIsReset()
    {
        OnlyWhereModesStopThisAccount();
        SupprocomSecretsOptions Recovering() => WithRecovery(Options());
        Start(Recovering());
        SetMode(OwnKeys, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            var options = Recovering();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("FileReset"));
            Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Is.Empty);
        }
        finally
        {
            SetMode(OwnKeys, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [TestCase("keys folder", "000", false)]
    [TestCase("keys folder", "000", true)]
    [TestCase("keys folder", "111", false)]
    [TestCase("keys folder", "111", true)]
    [TestCase("parent of the keys folder", "000", false)]
    [TestCase("parent of the keys folder", "000", true)]
    [TestCase("folder of InstallationKeyPath", "000", false)]
    [TestCase("folder of InstallationKeyPath", "000", true)]
    public void AKeyThatCannotBeReachedNeverLeadsToAReset(string where, string mode, bool stateDirectory)
    {
        OnlyWhereModesStopThisAccount();
        string? chosen = where.EndsWith("InstallationKeyPath", StringComparison.Ordinal)
            ? Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key")
            : null;
        SupprocomSecretsOptions Recovering()
        {
            var options = WithRecovery(Options());
            options.File.InstallationKeyPath = chosen;
            return options;
        }

        Start(Recovering());
        if (stateDirectory)
            Variable("STATE_DIRECTORY", Directory.CreateDirectory(Path.Combine(_root, "state")).FullName);
        byte[] encrypted = File.ReadAllBytes(Env);
        string[] files = Directory.GetFiles(_app, "*", SearchOption.AllDirectories);
        string[] keys = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories);
        string closed = chosen is not null ? Path.GetDirectoryName(chosen)!
            : where == "keys folder" ? OwnKeys : Path.GetDirectoryName(OwnKeys)!;
        var options = Recovering();
        SetMode(closed, mode == "111" ? UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute : UnixFileMode.None);
        try
        {
            if (mode == "111")
                Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            else
                Assert.That(Code(() => Start(options)), Is.EqualTo("InstallationKeyReadDenied"));
        }
        finally
        {
            SetMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
        Assert.That(Directory.GetFiles(_app, "*", SearchOption.AllDirectories), Is.EquivalentTo(files));
        Assert.That(Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories), Is.EquivalentTo(keys));
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("FileReset"));
    }

    [TestCase("own folder")]
    [TestCase("InstallationKeyPath")]
    public void AnErrorOfReadingThatIsNotDeniedStopsWithoutAReset(string where)
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Uses a link that leads to itself.");
        string? chosen = where == "own folder" ? null
            : Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        var first = Options();
        first.File.InstallationKeyPath = chosen;
        Write("Password=" + Secret + "\n");
        Start(first);
        byte[] encrypted = File.ReadAllBytes(Env);
        // Every path through a link that leads to itself fails with "too many levels of symbolic links".
        string folder = chosen is null ? OwnKeys : Path.GetDirectoryName(chosen)!;
        Directory.Move(folder, folder + "-aside");
        Directory.CreateSymbolicLink(folder, folder);
        var options = WithRecovery(Options());
        options.File.InstallationKeyPath = chosen;
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
        TestContext.Progress.WriteLine($"MESSAGE [link loop, {where}] {exception.Code} {exception.Message}");
        Assert.That(exception.Code, Is.EqualTo("InstallationKeyReadFailed"));
        Assert.That(exception.InnerException, Is.InstanceOf<IOException>());
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Is.Empty);
    }

    [TestCase("300")]
    [TestCase("000")]
    public void AnOldFileIsNotResetWhenTheKeyFolderCannotBeListed(string mode)
    {
        OnlyWhereModesStopThisAccount();
        Write("Password=" + Secret + "\n");
        Start();
        string key = Directory.GetFiles(OwnKeys, "*.key").Single();
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", File.ReadAllBytes(key)));
        byte[] encrypted = File.ReadAllBytes(Env);
        var options = WithRecovery(Options());
        SetMode(OwnKeys, mode == "300" ? UnixFileMode.UserWrite | UnixFileMode.UserExecute : UnixFileMode.None);
        try
        {
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
            TestContext.Progress.WriteLine($"MESSAGE [old file, keys folder {mode}] {exception.Code} {exception.Message}");
            Assert.That(exception.Code, Is.EqualTo("InstallationKeyReadDenied"));
            Assert.That(exception.Message, Is.EqualTo($"'{OwnKeys}' can't be listed by this account, so the key may be in it; check the rights on the folder."));
        }
        finally
        {
            SetMode(OwnKeys, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Is.Empty);
        Assert.That(Start(WithRecovery(Options()))["Password"], Is.EqualTo(Secret));
    }

    [Test]
    public void AKeyThatIsReallyMissingStillResets()
    {
        Start(WithRecovery(Options()));
        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        var options = WithRecovery(Options());
        Assert.That(Start(options)["Password"], Is.Empty);
        Assert.That(options.Notices.Select(item => item.Code), Does.Contain("FileReset"));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Has.Length.EqualTo(1));
    }

    [Test]
    public void WhatTheAppsOwnKeyStoreSaidStaysReachable()
    {
        var options = Options();
        string chosen = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        options.File.InstallationKeyStore = new FileInstallationKeyStore(chosen);
        Write("Password=" + Secret + "\n");
        Start(options);
        File.Delete(chosen);
        options = Options();
        options.File.InstallationKeyStore = new FileInstallationKeyStore(chosen);
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
        Assert.That(exception.InnerException, Is.TypeOf<SupprocomSecretsException>());
        Assert.That(((SupprocomSecretsException)exception.InnerException!).Code, Is.EqualTo("InstallationKeyUnavailable"));
    }

    [Test]
    public void AResetIsToldEvenWhenTheDiskFailsRightAfterIt()
    {
        OnlyWhereFoldersAreFlushed();
        Start(WithRecovery(Options()));
        string before = File.ReadAllText(Env);
        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-machine"));
        // Only the flush that follows the new .env fails; the one of the kept copy comes before it.
        Disk.ErrorHook = path => path == _app && File.ReadAllText(Env) != before ? 5 : 0;
        var options = WithRecovery(Options());
        Assert.That(Code(() => Start(options)), Is.EqualTo("EnvFileWriteFailed"));
        Assert.That(options.Notices.Select(item => item.Code), Does.Contain("FileReset"));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Has.Length.EqualTo(1));
    }

    [Test]
    public void AFolderThatReallyCannotBeFlushedIsWrittenWithEverything()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("/proc is Linux's, and its fsync fails.");
        int synced = 0;
        Disk.SyncedHook = () => synced++;
        using (SecretFolder folder = SecretFolder.Open("/proc"))
            folder.FlushNew();
        Assert.That(synced, Is.EqualTo(1));
    }

    // The gap inside .NET's own move, between its look and its rename, can't be reached from in here. The order
    // forced from outside (a process stopped at the system call) covers that.
    [Test]
    public void TheSecondToMakeAKeyUsesTheOneThatIsThere()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string key = Path.Combine(folder, "app.key");
        // The other app names the same file in another way, as another process has its own way to it.
        string otherName;
        if (OperatingSystem.IsWindows())
        {
            otherName = @"\\?\" + key;
        }
        else
        {
            Directory.CreateSymbolicLink(Path.Combine(_root, "other-name"), folder);
            otherName = Path.Combine(_root, "other-name", "app.key");
        }

        string otherApp = Directory.CreateDirectory(Path.Combine(_root, "other-app")).FullName;
        File.WriteAllText(Path.Combine(otherApp, ".env"), "Password=" + Secret + "\n");
        Write("Password=" + Secret + "\n");
        SupprocomSecretsOptions For(string app, string path)
        {
            var options = Options();
            options.File.Directory = app;
            options.File.InstallationKeyPath = path;
            return options;
        }

        byte[]? theirs = null;
        // The first start has found no key and has written its own; the other one's whole first start runs now.
        Disk.BeforeNewNameHook = _ =>
        {
            Disk.BeforeNewNameHook = null;
            Assert.That(Start(For(otherApp, otherName))["Password"], Is.EqualTo(Secret));
            theirs = File.ReadAllBytes(key);
        };
        Assert.That(Start(For(_app, key))["Password"], Is.EqualTo(Secret));

        Assert.That(File.ReadAllBytes(key), Is.EqualTo(theirs), "the key was replaced");
        string id = EnvValueCipher.KeyId(theirs!);
        Assert.That(File.ReadAllText(Env), Does.Contain($"encrypted:v1:{id}:"));
        Assert.That(File.ReadAllText(Path.Combine(otherApp, ".env")), Does.Contain($"encrypted:v1:{id}:"));
        Assert.That(Directory.GetFiles(folder), Is.EqualTo(new[] { key }));
        foreach (string app in new[] { _app, otherApp })
            Assert.That(Start(For(app, key))["Password"], Is.EqualTo(Secret));
    }

    [Test]
    public async Task WithoutHardLinksANewFileDoesNotReplaceOneThatAppearsAtTheLastMoment()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("renameat2 is a system call of Linux.");
        SecretFolder.HardLinksAreMissing = true;
        string target = Path.Combine(_root, "name");
        using SecretFolder folder = SecretFolder.Open(_root);
        using SecretFile added = folder.CreateTemporary("new-");
        await added.WriteAllAsync("second"u8.ToArray(), CancellationToken.None);
        Disk.BeforeRenameHook = path => File.WriteAllText(path, "first");
        Assert.That(folder.AddIfFree(added, "name"), Is.False);
        Assert.That(File.ReadAllText(target), Is.EqualTo("first"));
        Assert.That(File.ReadAllText(added.Path), Is.EqualTo("second"));
    }

    [TestCase("hard links")]
    [TestCase("no hard links")]
    [TestCase("no hard links, and every rename replaces")]
    public async Task ANewFileGoesOnlyWhereTheNameIsFree(string system)
    {
        SecretFolder.HardLinksAreMissing = system != "hard links";
        SecretFolder.RenameAlwaysReplaces = system.EndsWith("replaces", StringComparison.Ordinal);
        string target = Path.Combine(_root, "name");
        using SecretFolder folder = SecretFolder.Open(_root);
        using SecretFile added = folder.CreateTemporary("new-");
        await added.WriteAllAsync("second"u8.ToArray(), CancellationToken.None);
        File.WriteAllText(target, "first");
        Assert.That(folder.AddIfFree(added, "name"), Is.False);
        Assert.That(File.ReadAllText(target), Is.EqualTo("first"));
        Assert.That(File.ReadAllText(added.Path), Is.EqualTo("second"));
        File.Delete(target);
        Assert.That(folder.AddIfFree(added, "name"), Is.True);
        Assert.That(File.ReadAllText(target), Is.EqualTo("second"));
        Assert.That(File.Exists(added.Path), Is.False);
        if (OperatingSystem.IsLinux())
        {
            using SecretFile put = folder.OpenFile("name")!;
            Assert.That(put.LinkCount, Is.EqualTo(1));
        }
    }

    [TestCase("644", true)]
    [TestCase("600", false)]
    [TestCase("640", false)]
    [TestCase("below a closed folder", false)]
    [TestCase("all values encrypted", false)]
    [TestCase("a space and a quote in the path", true)]
    [TestCase("through a link", true)]
    [TestCase("Development file", true)]
    public void APlainFileThatEveryAccountCanReadIsNamedOnEveryStart(string situation, bool warned)
    {
        OpenToEveryone();
        if (situation == "a space and a quote in the path")
        {
            _app = Directory.CreateDirectory(Path.Combine(_root, "it's an app")).FullName;
            SetMode(_app, OpenFolder);
        }

        bool encrypted = situation == "all values encrypted";
        string name = situation == "Development file" ? ".env.development" : ".env";
        string file = Path.Combine(_app, name), read = file;
        if (situation == "through a link")
        {
            string elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
            SetMode(elsewhere, OpenFolder);
            read = Path.Combine(elsewhere, "settings");
            File.CreateSymbolicLink(file, read);
        }

        File.WriteAllText(read, "Password=" + Secret + "\n");
        SetMode(read, situation switch { "600" => (UnixFileMode)0b110_000_000, "640" => (UnixFileMode)0b110_100_000, _ => (UnixFileMode)0b110_100_100 });
        if (situation == "below a closed folder")
            SetMode(_root, (UnixFileMode)0b111_101_000);
        UnixFileMode before = ModeOf(read);
        SupprocomSecretsOptions Plain()
        {
            var options = Options();
            if (!encrypted)
                options.File.Protection = SecretFileProtection.None;
            if (situation == "Development file")
                options.EnvironmentName = "Development";
            return options;
        }

        string expected = $"Every account on this machine can read '{file}', and it holds settings in plain text. To close it: chmod o-rwx '{file.Replace("'", "'\\''")}'";
        for (int start = 0; start < 2; start++)
        {
            var options = Plain();
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            Assert.That(ReadableByAll(options.Notices), warned ? Is.EqualTo(new[] { expected }) : Is.Empty, $"start {start + 1}");
        }

        Assert.That(ModeOf(read), Is.EqualTo(before), "the file's rights are the owner's choice");
        if (!warned)
            return;
        // The command in the notice does what it says.
        string command = expected[(expected.IndexOf("To close it: ", StringComparison.Ordinal) + "To close it: ".Length)..];
        using (var shell = System.Diagnostics.Process.Start("/bin/sh", ["-c", command]))
        {
            shell.WaitForExit();
            Assert.That(shell.ExitCode, Is.Zero);
        }

        var after = Plain();
        Start(after);
        Assert.That(ReadableByAll(after.Notices), Is.Empty);
    }

    [Test]
    public async Task SavingDoesNotRepeatTheNoticeOfAReadableFile()
    {
        OpenToEveryone();
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_100_100);
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        var store = new SupprocomSecretFileStore(options);
        await store.SetAsync("Other", "made-up");
        Assert.That(ReadableByAll(options.Notices), Is.Empty);
    }

    [TestCase("plain")]
    [TestCase("encrypted by this start")]
    public void AKeptCopyDoesNotStayOpenToOthers(string copy)
    {
        OpenToEveryone();
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_000_000);
        string kept = Path.Combine(_app, ".unreadable-made-up");
        File.WriteAllText(kept, "Password=" + Secret + "\n");
        SetMode(kept, (UnixFileMode)0b110_100_100);

        var options = Options();
        if (copy != "encrypted by this start")
            options.File.Protection = SecretFileProtection.None;
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(ReadableByAll(options.Notices), Is.Empty);
        Assert.That(ModeOf(kept), Is.EqualTo((UnixFileMode)0b110_000_000));
        Assert.That(SecretFileProtectionCodec.IsEnvelope(File.ReadAllBytes(kept)), Is.EqualTo(copy == "encrypted by this start"));
    }

    [Test]
    public void AFileThatTheAppCreatesIsForItsAccountOnlyEvenAfterAnOpenOneWasDeleted()
    {
        OpenToEveryone();
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=\n");
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_100_100);
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        Start(options);
        File.Delete(Env);
        Start(options);
        Assert.That(ModeOf(Env), Is.EqualTo((UnixFileMode)0b110_000_000));
    }

    private const UnixFileMode OpenFolder = (UnixFileMode)0b111_101_101;

    private static string[] ReadableByAll(IReadOnlyList<SupprocomSecretsNotice> notices) =>
        [.. notices.Where(item => item.Code == "EnvFileReadableByAll").Select(item => item.Message)];

    private static UnixFileMode ModeOf(string path) => OperatingSystem.IsWindows() ? default : File.GetUnixFileMode(path);

    /// <summary>Moves the test to folders that every account can reach; an account's own temporary folder may be closed.</summary>
    private void OpenToEveryone()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Unix file modes.");
        for (string? folder = Path.GetDirectoryName(_root); folder is not null; folder = Path.GetDirectoryName(folder))
        {
            if (ModeOf(folder).HasFlag(UnixFileMode.OtherExecute))
                continue;
            Directory.Delete(_root, recursive: true);
            _root = Directory.CreateDirectory(Path.Combine("/tmp", "supprocom-promise-" + Guid.NewGuid().ToString("N"))).FullName;
            _app = Directory.CreateDirectory(Path.Combine(_root, "app")).FullName;
            Variable("XDG_DATA_HOME", Path.Combine(_root, "this-machine"));
            break;
        }

        SetMode(_root, OpenFolder);
        SetMode(_app, OpenFolder);
    }

    [TestCase("a value, with its name twice", "Key=x\nKey=" + Marker + "\n", "DuplicateDotenvKey")]
    [TestCase("a wrapped second line with '=', pasted twice", "Key=abc\n" + Marker + "=\n" + Marker + "=\n", "DuplicateDotenvKey")]
    [TestCase("a wrapped second line that is a valid name, pasted twice", "Key=abc\n" + Marker + "=x\nKey2=y\n" + Marker + "=x\n", "DuplicateDotenvKey")]
    [TestCase("a wrapped second line with '/' and '+'", "Key=abc\n" + Marker + "/+a=\n", "InvalidDotenvKey")]
    [TestCase("a wrapped second line without '='", "Key=abc\n" + Marker + "\n", "InvalidDotenvAssignment")]
    [TestCase("quotes that never close", "Key=\"abc\n" + Marker + "\n", "InvalidQuotedValue")]
    [TestCase("text after the closing quote", "Key=\"" + Marker + "\" " + Marker + "\n", "InvalidQuotedValue")]
    [TestCase("a broken old block", "SUPPROCOM_LOCAL_OPTIONS={\"A\": \"" + Marker + "\" " + Marker + "}\n", "InvalidLocalOptions")]
    [TestCase("a line after the old block", "SUPPROCOM_LOCAL_OPTIONS={\"A\": \"b\"}\n" + Marker + "=x\n", "LocalOptionsMustBeFinal")]
    public void NoErrorShowsAPieceOfALineThatCouldNotBeRead(string situation, string text, string code)
    {
        Write(text);
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Code, Is.EqualTo(code), situation);
        Assert.That(exception.Message, Does.Contain(Env));
        var texts = new List<string> { exception.ToString() };
        for (Exception? each = exception; each is not null; each = each.InnerException)
            texts.Add(each.Message);
        foreach (string shown in texts)
        {
            for (int start = 0; start + 6 <= Marker.Length; start++)
                Assert.That(shown, Does.Not.Contain(Marker.Substring(start, 6)).IgnoreCase, situation);
        }
    }

    [Test]
    public void ADuplicateNameIsFoundByItsTwoLines()
    {
        Write("A=1\n" + Marker + "=2\nB=3\n" + Marker + "=4\n");
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
        Assert.That(exception.Message, Is.EqualTo($"'{Env}' line 4: The name is already set on line 2."));
    }

    private const string Marker = "Zq7Xv9Kp3Wm5Rt8";

    [TestCase("InstallationKeyPath in a folder without access")]
    [TestCase("own key without access, and no key at InstallationKeyPath")]
    public void AnOldFileIsNotResetWhenItsKeyCannotBeRead(string where)
    {
        OnlyWhereModesStopThisAccount();
        bool fromPath = where.StartsWith("InstallationKeyPath", StringComparison.Ordinal);
        string chosen = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        var first = Options();
        if (fromPath)
            first.File.InstallationKeyPath = chosen;
        Start(WithRecovery(first));
        string key = fromPath ? chosen : Directory.GetFiles(OwnKeys, "*.key").Single();
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", File.ReadAllBytes(key)));
        byte[] encrypted = File.ReadAllBytes(Env);
        var options = WithRecovery(Options());
        options.File.InstallationKeyPath = chosen;
        string closed = fromPath ? Path.GetDirectoryName(chosen)! : key;
        UnixFileMode mode = ModeOfFile(closed);
        SetMode(closed, UnixFileMode.None);
        try
        {
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
            TestContext.Progress.WriteLine($"MESSAGE [old file, {where}] {exception.Code} {exception.Message}");
            Assert.That(exception.Code, Is.EqualTo("InstallationKeyReadDenied"));
        }
        finally
        {
            SetMode(closed, mode);
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Is.Empty);
    }

    [TestCase("a .env")]
    [TestCase("a file of 0.1.x")]
    public void AKeyThatCannotBeReadGoesBeforeABadKeyAtAnotherPlace(string file)
    {
        OnlyWhereModesStopThisAccount();
        Start(WithRecovery(Options()));
        string key = Directory.GetFiles(OwnKeys, "*.key").Single();
        if (file != "a .env")
            File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", File.ReadAllBytes(key)));
        byte[] encrypted = File.ReadAllBytes(Env);
        var options = WithRecovery(Options());
        options.File.InstallationKeyPath = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "chosen.key");
        File.WriteAllText(options.File.InstallationKeyPath, "not a key");
        UnixFileMode mode = ModeOfFile(key);
        SetMode(key, UnixFileMode.None);
        try
        {
            Assert.That(Code(() => Start(options)), Is.EqualTo("InstallationKeyReadDenied"));
        }
        finally
        {
            SetMode(key, mode);
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
        Assert.That(Directory.GetFiles(_app, ".unreadable-*"), Is.Empty);
    }

    private static UnixFileMode ModeOfFile(string path) => OperatingSystem.IsWindows() ? default : File.GetUnixFileMode(path);

    [Test]
    public void WhatALinkAmongTheKeptCopiesLeadsToIsNotChanged()
    {
        OpenToEveryone();
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_000_000);
        string elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        SetMode(elsewhere, OpenFolder);
        string outside = Path.Combine(elsewhere, "somebody's file");
        File.WriteAllText(outside, "Password=" + Secret + "\n");
        SetMode(outside, (UnixFileMode)0b110_100_100);
        string link = Path.Combine(_app, ".unreadable-made-up");
        File.CreateSymbolicLink(link, outside);
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(File.ReadAllText(outside), Is.EqualTo("Password=" + Secret + "\n"));
        Assert.That(ModeOf(outside), Is.EqualTo((UnixFileMode)0b110_100_100));
        Assert.That(ReadableByAll(options.Notices), Is.EqualTo(new[]
        {
            $"Every account on this machine can read '{link.Replace("'", "'\\''")}', and it holds settings in plain text. To close it: chmod o-rwx '{link.Replace("'", "'\\''")}'"
        }));
    }

    [Test]
    public void AFolderThatCannotBeSearchedForKeptCopiesIsSaid()
    {
        OnlyWhereModesStopThisAccount();
        Write("Password=" + Secret + "\n");
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        SetMode(_app, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        }
        finally
        {
            SetMode(_app, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.That(
            options.Notices.Where(item => item.Code == "KeptCopiesNotChecked").Select(item => item.Message),
            Is.EqualTo(new[] { $"'{_app}' can't be searched for old copies with settings in plain text (UnauthorizedAccessException)." }));
    }

    [Test]
    public void AKeptCopyThatIsALinkIsNotEncrypted()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Making a link needs rights that a Windows account may not have.");
        string elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        string outside = Path.Combine(elsewhere, "somebody's file");
        byte[] content = Encoding.UTF8.GetBytes("Password=" + Secret + "\n");
        File.WriteAllBytes(outside, content);
        Write("Password=" + Secret + "\n");
        Start();
        string link = Path.Combine(_app, ".unreadable-made-up");
        File.CreateSymbolicLink(link, outside);
        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            Start(options);
            Assert.That(
                options.Notices.Where(item => item.Code == "KeptCopyNotEncrypted").Select(item => item.Message),
                Is.EqualTo(new[] { $"'{link}' holds settings in plain text and couldn't be encrypted (it is a link). Delete it or move it away." }));
        }

        Assert.That(File.ReadAllBytes(outside), Is.EqualTo(content));
        Assert.That(new FileInfo(link).LinkTarget, Is.EqualTo(outside));
    }

    [TestCase("an old copy")]
    [TestCase("the .env that can't be read")]
    public void ContentThatIsNotUtf8IsKeptByteForByte(string what)
    {
        byte[] content = [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("Password=" + Secret + "\n")];
        SupprocomSecretsOptions options;
        if (what == "an old copy")
        {
            Write("Password=" + Secret + "\n");
            Start();
            File.WriteAllBytes(Path.Combine(_app, ".unreadable-made-up"), content);
            options = Options();
        }
        else
        {
            options = WithRecovery(Options());
            File.WriteAllBytes(Env, content);
        }

        Start(options);
        string kept = Directory.GetFiles(_app, ".unreadable-*").Single();
        Assert.That(File.ReadAllBytes(kept), Is.EqualTo(content));
        if (!OperatingSystem.IsWindows())
            Assert.That(File.GetUnixFileMode(kept), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
        Assert.That(
            options.Notices.Where(item => item.Code == "KeptCopyNotEncrypted").Select(item => item.Message),
            Is.EqualTo(new[] { $"'{kept}' holds settings in plain text and couldn't be encrypted (it isn't UTF-8 text). Delete it or move it away." }));
    }

    [Test]
    public void RecoveryNeverWritesThroughALink()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Making a link needs rights that a Windows account may not have.");
        string elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        string outside = Path.Combine(elsewhere, "somebody's file");
        byte[] content = Encoding.UTF8.GetBytes("Password=" + Secret + "\nthis is not a setting\n");
        var options = WithRecovery(Options());
        File.WriteAllBytes(outside, content);
        File.Delete(Env);
        File.CreateSymbolicLink(Env, outside);
        string[] Files() => [.. Directory.GetFiles(_app).Concat(Directory.GetFiles(elsewhere))
            .Where(path => Path.GetFileName(path) != ".supprocom.lock").Order(StringComparer.Ordinal)];
        string[] before = Files();
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(options))!;
        Assert.That(exception.Code, Is.EqualTo("RecoveryRefusedForLink"));
        var cause = (SupprocomSecretsException)exception.InnerException!;
        Assert.That(exception.Message, Is.EqualTo(
            $"{cause.Message} '{Env}' is a link to '{outside}', so it wasn't replaced by the template. Repair that file, or remove the link."));
        Assert.That(File.ReadAllBytes(outside), Is.EqualTo(content));
        Assert.That(new FileInfo(Env).LinkTarget, Is.EqualTo(outside));
        Assert.That(Files(), Is.EqualTo(before));
    }

    // The owner of a link is made up here: the tests run as one account.
    [TestCase(0b111_111_111, "file", false)]
    [TestCase(0b111_111_111, "folder", false)]
    [TestCase(0b111_111_101, "file", true)]
    [TestCase(0b111_101_101, "folder", true)]
    public void AStrangersLinkIsNotFollowedWhereEverybodyCanWrite(int folderMode, string strangers, bool followed)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The rule is for Linux.");
        // .env -> ..data/.env and ..data -> ..real, as Kubernetes lays out a mounted folder.
        string real = Directory.CreateDirectory(Path.Combine(_app, "..real")).FullName;
        string target = Path.Combine(real, ".env");
        byte[] content = Encoding.UTF8.GetBytes("Password=" + Secret + "\n");
        File.WriteAllBytes(target, content);
        Directory.CreateSymbolicLink(Path.Combine(_app, "..data"), "..real");
        File.CreateSymbolicLink(Env, "..data/.env");
        SetMode(_app, (UnixFileMode)folderMode);
        string link = strangers == "file" ? Env : Path.Combine(InstallationKeys.RealPath(_app), "..data");
        string name = Path.GetFileName(link);
        Func<string, uint?, uint?> actual = SecretFolder.LinkOwnerOf;
        SecretFolder.LinkOwnerOf = (path, owner) => Path.GetFileName(path) == name ? 4242u : actual(path, owner);
        try
        {
            if (followed)
            {
                Assert.That(Start()["Password"], Is.EqualTo(Secret));
                return;
            }

            var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
            Assert.That(exception.Code, Is.EqualTo("LinkOfAnotherAccount"));
            Assert.That(exception.Message, Does.Contain("belongs to account 4242, which owns neither the app nor the folder"));
            Assert.That(Code(() => new SupprocomSecretFileStore(Options()).SetAsync("Password", "made-up").GetAwaiter().GetResult()),
                Is.EqualTo("LinkOfAnotherAccount"));
            Assert.That(File.ReadAllBytes(target), Is.EqualTo(content));
        }
        finally
        {
            SecretFolder.LinkOwnerOf = actual;
        }
    }

    [TestCase(".installation.key")]
    [TestCase("chosen.key")]
    public async Task TheRightsOfAKeyAreNeverChangedThroughALink(string name)
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Making a link needs rights that a Windows account may not have.");
        byte[] key = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        string target = Path.Combine(_root, "somebody's file");
        File.WriteAllBytes(target, key);
        SetMode(target, (UnixFileMode)0b110_100_100);
        string link = Path.Combine(_app, name);
        File.CreateSymbolicLink(link, target);
        var notices = new List<SupprocomSecretsNotice>();
        Assert.That(await new FileInstallationKeyStore(link, notices.Add).ReadExistingKeyAsync(), Is.EqualTo(key));
        Assert.That(ModeOf(target), Is.EqualTo((UnixFileMode)0b110_100_100));
        Assert.That(notices.Select(item => item.Code), Is.EqualTo(new[] { "KeyPermissionsNotRestricted" }));
    }

    // Whoever can write to the folder sees a new file appear and puts a link in its place.
    [Test]
    public void RightsAreNeverSetThroughALinkPutInPlaceOfANewFile()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Unix file modes.");
        string target = Path.Combine(_root, "somebody's file");
        File.WriteAllText(target, "made-up");
        SetMode(target, (UnixFileMode)0b110_000_000);
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_110_110);
        int swapped = 0;
        Disk.CreatedHook = path =>
        {
            if (swapped != 0 || Path.GetDirectoryName(path) != _app)
                return;
            swapped++;
            File.Move(path, path + ".away");
            File.CreateSymbolicLink(path, target);
        };

        Start();

        Assert.That(swapped, Is.EqualTo(1));
        Assert.That(ModeOf(target), Is.EqualTo((UnixFileMode)0b110_000_000));
    }

    // Whoever can write to the folder, but can't read the file, puts an open file of their own at its name between the
    // read and the write. The app asks its key store in between.
    [Test]
    public async Task APlainFileGetsTheRightsOfTheFileThatWasReadNotOfAnotherPutThereMeanwhile()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Unix file modes.");
        var keys = new SwappingKeyStore();
        var options = Options();
        options.File.InstallationKeyStore = keys;
        Write("Password=" + Secret + "\n");
        Start(options);
        SetMode(Env, (UnixFileMode)0b110_000_000);
        keys.Meanwhile = () =>
        {
            File.Move(Env, Path.Combine(_root, "moved aside"));
            File.WriteAllText(Env, "");
            SetMode(Env, (UnixFileMode)0b110_110_110);
        };

        await new SupprocomSecretFileStore(options).UnprotectAsync();

        Assert.That(File.ReadAllText(Env), Does.Contain(Secret));
        Assert.That(ModeOf(Env), Is.EqualTo((UnixFileMode)0b110_000_000));
    }

    private sealed class SwappingKeyStore : IInstallationKeyStore
    {
        public Action? Meanwhile { get; set; }

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => ReadExistingKeyAsync(cancellationToken);

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
        {
            Action? action = Meanwhile;
            Meanwhile = null;
            action?.Invoke();
            return Task.FromResult<byte[]>([.. Enumerable.Range(1, 32).Select(value => (byte)value)]);
        }
    }

    [Test]
    public void OnWindowsAKeptCopyHasTheRulesOfItsOriginal()
    {
        if (!OperatingSystem.IsWindows())
            Assert.Ignore("Windows access rules.");
        else
        {
            var options = WithRecovery(Options());
            options.File.Protection = SecretFileProtection.None;
            File.WriteAllText(Env, "Password=" + Secret + "\nthis is not a setting\n");
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            // Everybody may read what is new in this folder.
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var app = new DirectoryInfo(_app);
            DirectorySecurity open = app.GetAccessControl(AccessControlSections.Access);
            open.AddAccessRule(new FileSystemAccessRule(
                everyone, FileSystemRights.Read, InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            app.SetAccessControl(open);
            var file = new FileInfo(Env);
            var rules = new FileSecurity();
            rules.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            rules.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, AccessControlType.Allow));
            file.SetAccessControl(rules);

            Start(options);

            string beside = Path.Combine(_app, "new file");
            File.WriteAllText(beside, "");
            Assert.That(Readers(beside), Does.Contain(everyone), "a new file gets the folder's rules");
            Assert.That(Readers(Directory.GetFiles(_app, ".unreadable-*").Single()), Is.EqualTo(new IdentityReference[] { identity.User! }));

            static IdentityReference[] Readers(string path) =>
            [
                .. new FileInfo(path).GetAccessControl(AccessControlSections.Access)
                    .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                    .Cast<FileSystemAccessRule>()
                    .Select(rule => rule.IdentityReference)
            ];
        }
    }

    [Test]
    public void TheLockFileIsNeverCreatedThroughALink()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The rule is for Linux.");
        string elsewhere = Path.Combine(_root, "made through the lock");
        File.CreateSymbolicLink(Path.Combine(_app, FileLock.Name), elsewhere);
        Write("Password=" + Secret + "\n");

        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));

        Assert.That(File.Exists(elsewhere), Is.False);
        Assert.That(
            options.Notices.Single(item => item.Code == "SavedWithoutLock").Message,
            Does.Contain("because that is a link, which isn't followed").And.EndWith("Delete the link."));
    }

    [TestCase(".unreadable-made-up")]
    [TestCase("chosen.key")]
    public async Task RightsAreNotChangedThroughALinkPutThereAfterTheCheck(string name)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The rule is for Linux.");
        byte[] content = [.. Enumerable.Range(2, 32).Select(value => (byte)value)];
        string target = Path.Combine(_root, "somebody's file");
        File.WriteAllBytes(target, content);
        SetMode(target, (UnixFileMode)0b110_100_100);
        string path = Path.Combine(_app, name);
        File.WriteAllBytes(path, content);
        SetMode(path, (UnixFileMode)0b110_100_100);
        int swapped = 0;
        Disk.BeforeRightsHook = changed =>
        {
            if (changed != path)
                return;
            swapped++;
            File.Delete(path);
            File.CreateSymbolicLink(path, target);
        };

        if (name == "chosen.key")
        {
            await new FileInstallationKeyStore(path, _ => { }).ReadExistingKeyAsync();
        }
        else
        {
            Write("Password=" + Secret + "\n");
            var options = Options();
            options.File.Protection = SecretFileProtection.None;
            Start(options);
        }

        Assert.That(swapped, Is.EqualTo(1));
        Assert.That(ModeOf(target), Is.EqualTo((UnixFileMode)0b110_100_100));
    }

    // In a container no second copy of the old key is made, so deleting the file that the app configured would lose it.
    [Test]
    public void AConfiguredKeyThatIsTheOldOneUnderAnotherNameIsNotDeleted()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Making a link needs rights that a Windows account may not have.");
        byte[] key = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(OldKey, key);
        Write("Password=" + Secret + "\n");
        string otherName = Path.Combine(_root, "another name of the folder");
        Directory.CreateSymbolicLink(otherName, _app);
        Variable("DOTNET_RUNNING_IN_CONTAINER", "true");
        var options = Options();
        options.File.InstallationKeyPath = Path.Combine(otherName, ".installation.key");

        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));

        Assert.That(File.ReadAllText(Env), Does.Contain("encrypted:v1:"));
        Assert.That(File.ReadAllBytes(OldKey), Is.EqualTo(key));
    }

    // 0.1.x kept its key there, and an app may go on naming that file with a store of the package.
    [Test]
    public void TheKeyOfTheAppsFileStoreIsNotDeletedWhereTheOldKeyWas([Values] bool container)
    {
        byte[] key = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(OldKey, key);
        Write("Password=" + Secret + "\n");
        if (container)
            Variable("DOTNET_RUNNING_IN_CONTAINER", "true");

        for (int start = 0; start < 2; start++)
        {
            var options = Options();
            options.File.InstallationKeyStore = new FileInstallationKeyStore(OldKey);
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret), $"start {start + 1}");
            Assert.That(File.ReadAllBytes(OldKey), Is.EqualTo(key));
            Assert.That(options.Notices.Select(item => item.Code), Does.Contain("KeyInProtectedFolder"));
        }
    }

    [Test]
    public async Task NothingIsWrittenWithAStrangersKeyWhereEverybodyCanWrite(
        [Values("InstallationKeyPath", "file store", "old key", "link")] string place)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The owner of a file is read on Linux.");
        byte[] key = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        string shared = place == "old key" ? _app : Directory.CreateDirectory(Path.Combine(_root, "shared")).FullName;
        string chosen = place == "old key" ? OldKey : Path.Combine(shared, "chosen.key");
        if (place == "link")
        {
            string target = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName, "real.key");
            File.WriteAllBytes(target, key);
            File.CreateSymbolicLink(chosen, target);
        }
        else
        {
            File.WriteAllBytes(chosen, key);
        }

        SetMode(shared, (UnixFileMode)0b111_111_111);
        SupprocomSecretsOptions Chosen()
        {
            var options = Options();
            if (place == "file store")
                options.File.InstallationKeyStore = new FileInstallationKeyStore(chosen);
            else if (place != "old key")
                options.File.InstallationKeyPath = chosen;
            return options;
        }

        Func<string> data = InstallationKeys.DataFolder;
        Func<SecretFile, uint?> owner = InstallationKeys.KeyOwnerOf;
        Func<string, uint?, uint?> linkOwner = SecretFolder.LinkOwnerOf;
        try
        {
            if (place == "old key")
                InstallationKeys.DataFolder = () => ""; // No better place for a key, so the old one stays in use.
            Write("Password=" + Secret + "\n");
            Start(Chosen());
            byte[] encrypted = File.ReadAllBytes(Env);
            // The 0.1 form, which a read would rewrite as a file of the app's own.
            File.WriteAllText(chosen, Convert.ToBase64String(key));
            if (place == "link")
                SecretFolder.LinkOwnerOf = (path, actual) => path.EndsWith("chosen.key", StringComparison.Ordinal) ? 4242u : linkOwner(path, actual);
            else
                InstallationKeys.KeyOwnerOf = _ => 4242u;

            Assert.That(Start(Chosen())["Password"], Is.EqualTo(Secret), "a start that only reads goes on");
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(
                () => new SupprocomSecretFileStore(Chosen()).SetAsync("Port", "25"))!;
            Assert.That(exception.Code, Is.EqualTo("KeyOfAnotherAccount"));
            Assert.That(exception.Message, Does.Contain("chosen.key").Or.Contain(".installation.key"));
            Assert.That(exception.Message, Does.Contain("belongs to account 4242"));
            Assert.That(File.ReadAllBytes(Env), Is.EqualTo(encrypted));
            Assert.That(File.ReadAllText(chosen), Is.EqualTo(Convert.ToBase64String(key)));
        }
        finally
        {
            InstallationKeys.DataFolder = data;
            InstallationKeys.KeyOwnerOf = owner;
            SecretFolder.LinkOwnerOf = linkOwner;
        }
    }

    // Whoever can write to the parent folder exchanges the settings folder for a link while a save is running.
    [Test]
    public async Task AFileIsWrittenInTheFolderThatIsLockedWhateverItsPathLeadsToByThen()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("Folders are held open on Linux.");
        Write("Password=" + Secret + "\n");
        Start();
        string away = Path.Combine(_root, "moved aside");
        string elsewhere = Directory.CreateDirectory(Path.Combine(_root, "elsewhere")).FullName;
        int swapped = 0;
        Disk.CreatedHook = path =>
        {
            if (swapped != 0 || Path.GetDirectoryName(path) != _app)
                return;
            swapped++;
            Directory.Move(_app, away);
            Directory.CreateSymbolicLink(_app, elsewhere);
        };
        try
        {
            await new SupprocomSecretFileStore(Options()).SetAsync("Port", "25");

            Assert.That(swapped, Is.EqualTo(1));
            Assert.That(Directory.EnumerateFileSystemEntries(elsewhere), Is.Empty);
            Assert.That(File.ReadAllText(Path.Combine(away, ".env")), Does.Contain("Port="));
        }
        finally
        {
            if (swapped != 0)
            {
                Directory.Delete(_app);
                Directory.Move(away, _app);
            }
        }
    }

    // The app asks its key store between the read and the write, and the link gets another target then.
    [Test]
    public async Task TheFileThatWasReadIsTheOneThatIsReplaced()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Making a link needs rights that a Windows account may not have.");
        string read = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "one")).FullName, ".env");
        string other = Path.Combine(Directory.CreateDirectory(Path.Combine(_root, "two")).FullName, ".env");
        File.WriteAllText(read, "Password=" + Secret + "\n");
        File.WriteAllText(other, "Other=made-up\n");
        File.CreateSymbolicLink(Env, read);
        var keys = new SwappingKeyStore();
        var options = Options();
        options.File.InstallationKeyStore = keys;
        Start(options);
        keys.Meanwhile = () =>
        {
            File.Delete(Env);
            File.CreateSymbolicLink(Env, other);
        };

        await new SupprocomSecretFileStore(options).SetAsync("Port", "25");

        Assert.That(File.ReadAllText(read), Does.Contain("Port="));
        Assert.That(File.ReadAllText(other), Is.EqualTo("Other=made-up\n"));
    }

    [TestCase(".env")]
    [TestCase("key")]
    public void APipeIsAnErrorAtOnceAndNoEmptyFile(string which)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The rule is for Linux.");
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=\n");
        var options = Options();
        string pipe = which == "key" ? Path.Combine(_root, "key") : Env;
        if (which == "key")
        {
            Write("Password=" + Secret + "\n");
            options.File.InstallationKeyPath = pipe;
        }

        PackageAcceptanceTests.RunProcess("mkfifo", $"\"{pipe}\"", _root, expectedExitCode: 0);
        Assert.That(CodeAtOnce(options, pipe), Is.EqualTo(which == "key" ? "InstallationKeyReadFailed" : "EnvFileReadFailed"));
        PackageAcceptanceTests.RunProcess("test", $"-p \"{pipe}\"", _root, expectedExitCode: 0);
    }

    private string CodeAtOnce(SupprocomSecretsOptions options, string pipe)
    {
        Task<string> code = Task.Run(() => Code(() => Start(options)));
        bool answered = ((IAsyncResult)code).AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(10));
        if (!answered)
        {
            using (new FileStream(pipe, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                // Lets a reader that waits for the other end go.
            }
        }

        Assert.That(answered, Is.True, "the start waits for the other end of the pipe");
        return code.GetAwaiter().GetResult();
    }

    // An old C library has no statx, and some sandboxes forbid it.
    [Test]
    public async Task WithoutStatxTheFilesAreReadSavedAndRefusedAsWithIt()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("statx is Linux's.");
        SecretFolder.StatxIsMissing = true;
        // A start that took the file for a missing one would put this in its place.
        File.WriteAllText(Path.Combine(_app, ".env.template"), "Password=\n");
        Write("Password=" + Secret + "\n");

        Assert.That(Start()["Password"], Is.EqualTo(Secret));
        await new SupprocomSecretFileStore(Options()).SetAsync("Port", "25");
        IConfiguration saved = Start();
        Assert.That(saved["Password"], Is.EqualTo(Secret));
        Assert.That(saved["Port"], Is.EqualTo("25"));

        File.Delete(Env);
        PackageAcceptanceTests.RunProcess("mkfifo", $"\"{Env}\"", _root, expectedExitCode: 0);
        Assert.That(CodeAtOnce(Options(), Env), Is.EqualTo("EnvFileReadFailed"));
        PackageAcceptanceTests.RunProcess("test", $"-p \"{Env}\"", _root, expectedExitCode: 0);
    }

    [Test]
    public void ATemporaryFileThatWasNeverCreatedIsNotReportedAsLeftBehind()
    {
        OnlyWhereModesStopThisAccount();
        string closed = Directory.CreateDirectory(Path.Combine(_root, "closed")).FullName;
        SetMode(closed, UnixFileMode.None);
        try
        {
            var store = new FileInstallationKeyStore(Path.Combine(closed, "app.key"));
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(async () => await store.GetOrCreateKeyAsync())!;
            Assert.That(exception.Code, Is.EqualTo("InstallationKeyCreationDenied"));
        }
        finally
        {
            SetMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // The files of the settings folder are written again under the new key, but never through a stranger's link.
    [Test]
    public void AStrangersLinkIsNotWrittenThroughWhileTheOldKeyIsReplaced()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The owner of a link is read on Linux.");
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(OldKey, old);
        Write("Password=" + Secret + "\n");
        string target = Path.Combine(_root, "somebody's file");
        byte[] content = SecretFileProtectionCodec.Encrypt("A=1\n", old);
        File.WriteAllBytes(target, content);
        File.CreateSymbolicLink(Path.Combine(_app, "linked"), target);
        SetMode(_app, (UnixFileMode)0b111_111_111);
        Func<string, uint?, uint?> actual = SecretFolder.LinkOwnerOf;
        SecretFolder.LinkOwnerOf = (path, owner) => Path.GetFileName(path) == "linked" ? 4242u : actual(path, owner);
        try
        {
            Assert.That(Code(() => Start()), Is.EqualTo("LinkOfAnotherAccount"));
            Assert.That(File.ReadAllBytes(target), Is.EqualTo(content));
            Assert.That(File.Exists(OldKey), Is.True);
        }
        finally
        {
            SecretFolder.LinkOwnerOf = actual;
        }
    }

    [Test]
    public async Task ASaveWaitsForAnotherWriterUpToTheConfiguredTime()
    {
        Write("Password=" + Secret + "\n");
        var options = Options();
        options.File.LockTimeout = TimeSpan.FromMilliseconds(200);
        var store = new SupprocomSecretFileStore(options);
        using (new FileStream(Path.Combine(_app, FileLock.Name), FileMode.OpenOrCreate, FileAccess.Read, FileShare.None))
        {
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("Port", "25"))!;
            Assert.That(exception.Code, Is.EqualTo("FileLockTimeout"));
        }

        await store.SetAsync("Port", "25");
        Assert.That((await store.LoadAsync())["Port"], Is.EqualTo("25"));
    }

    [Test]
    public void AFileThatIsNoEnvFileIsNotNamedBesideTheEncryptedOne()
    {
        Write("Password=" + Secret + "\n");
        File.WriteAllText(Path.Combine(_app, "readme"), "just words");
        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("ReadableCopies"));
    }

    [Test]
    public void AWarningThatCannotBeGivenDoesNotStopTheStart()
    {
        OpenToEveryone();
        Write("Password=" + Secret + "\n");
        SetMode(Env, (UnixFileMode)0b110_100_100);
        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        options.OnNotice = notice =>
        {
            if (notice.Code == "EnvFileReadableByAll")
                throw new ObjectDisposedException("the error stream");
        };
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(options.Notices.Select(item => item.Code), Does.Contain("EnvFileReadableByAll"));
    }

    [TestCase("another account")]
    [TestCase("no file at InstallationKeyPath")]
    [TestCase("no file in the app's file store")]
    public void ASwitchedOffValueWhoseKeyIsNotHereStaysAsItIs(string where)
    {
        string switchedOff = SwitchOffTwoValues();
        var options = Options();
        string missing = Path.Combine(_root, "missing.key");
        Variable("XDG_DATA_HOME", Path.Combine(_root, "another-account"));
        if (where == "no file at InstallationKeyPath")
            options.File.InstallationKeyPath = missing;
        else if (where == "no file in the app's file store")
            options.File.InstallationKeyStore = new FileInstallationKeyStore(missing);

        Assert.That(Start(options)["Password"], Is.Null);
        Assert.That(File.ReadAllText(Env), Is.EqualTo(switchedOff));
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("SwitchedOffValueNotRead"));
    }

    [TestCase("damaged key file")]
    [TestCase("failing key store")]
    public void ASwitchedOffValueWhoseKeyCannotBeReadIsNamedOnce(string why)
    {
        string switchedOff = SwitchOffTwoValues();
        var options = Options();
        if (why == "damaged key file")
            File.WriteAllText(Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single(), "damaged");
        else
        {
            options.File.InstallationKeyStore = new UnreachableKeyStore();
            Variable("XDG_DATA_HOME", Path.Combine(_root, "another-account"));
        }

        Assert.That(Start(options)["Password"], Is.Null);
        Assert.That(File.ReadAllText(Env), Is.EqualTo(switchedOff));
        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "SwitchedOffValueNotRead");
        Assert.That(notice.Message, Does.StartWith($"'Password' in a comment of '{Env}' stays as it is, because its key couldn't be read: ")
            .And.Not.Contain(Secret));
    }

    private string SwitchOffTwoValues()
    {
        Write("Password=" + Secret + "\nToken=" + Secret + "\n");
        Start();
        string switchedOff = string.Concat(File.ReadAllLines(Env).Select(line => "#" + line + "\n"));
        Write(switchedOff);
        return switchedOff;
    }

    private sealed class UnreachableKeyStore : IInstallationKeyStore
    {
        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => ReadExistingKeyAsync(cancellationToken);

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default) =>
            throw new SupprocomSecretsException("InstallationKeyUnavailable", "The store doesn't answer.", new IOException("The connection was refused."));
    }

    [Test]
    public void AFileThatCannotBeReadWhileTheOldKeyIsReplacedIsNamed()
    {
        OnlyWhereModesStopThisAccount();
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        string closed = Path.Combine(_app, "somebody's notes");
        File.WriteAllText(closed, "notes");
        SetMode(closed, UnixFileMode.None);
        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(File.Exists(OldKey), Is.False);
        Assert.That(
            options.Notices.Single(item => item.Code == "FileNotChecked").Message,
            Is.EqualTo($"'{closed}' couldn't be read while the old key was replaced (UnauthorizedAccessException). If it holds encrypted settings, the kept key still opens it."));
    }

    [Test]
    public void AHomeThatCannotBeCreatedLeavesNoPlaceForAKey()
    {
        Write("Password=" + Secret + "\n");
        Func<string> dataFolder = InstallationKeys.DataFolder;
        InstallationKeys.DataFolder = () => throw new UnauthorizedAccessException();
        try
        {
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start())!;
            Assert.That(exception.Code, Is.EqualTo("KeyLocationUnavailable"));
        }
        finally
        {
            InstallationKeys.DataFolder = dataFolder;
        }
    }

    [Test]
    public void ARootFolderIsRefusedAsAKeyPath()
    {
        var store = new FileInstallationKeyStore(Path.GetPathRoot(_app)!);
        var exception = Assert.ThrowsAsync<SupprocomSecretsException>(async () => await store.GetOrCreateKeyAsync())!;
        Assert.That(exception.Code, Is.EqualTo("InstallationKeyUnavailable"));
    }

    [Test]
    public void AFolderRemovedDuringAWriteIsReportedAsAFailedWrite()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Windows doesn't remove a folder with an open file.");
        Write("Password=" + Secret + "\n");
        Start();
        SecretFileRuntime.UnprotectBeforeInstallHook = _ =>
        {
            Directory.Delete(_app, recursive: true);
            return Task.CompletedTask;
        };
        try
        {
            var store = new SupprocomSecretFileStore(Options());
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.UnprotectAsync())!;
            Assert.That(exception.Code, Is.EqualTo("ProtectionUnprotectWriteFailed"));
        }
        finally
        {
            SecretFileRuntime.UnprotectBeforeInstallHook = null;
            Directory.CreateDirectory(_app);
        }
    }

    [Test]
    public void AKeyFolderRemovedDuringAWriteIsReportedAsAFailedWrite()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string path = Path.Combine(folder, "app.key");
        File.WriteAllText(path, Convert.ToBase64String(new byte[32]));
        FileInstallationKeyStore.LegacyKeyMigrationBeforeInstallHook = _ =>
        {
            Directory.Delete(folder, recursive: true);
            return Task.CompletedTask;
        };
        try
        {
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(async () => await new FileInstallationKeyStore(path).GetOrCreateKeyAsync())!;
            Assert.That(exception.Code, Is.EqualTo("InstallationKeyMigrationFailed"));
        }
        finally
        {
            FileInstallationKeyStore.LegacyKeyMigrationBeforeInstallHook = null;
        }
    }

    [Test]
    public async Task AnOldFormOfKeyInAReadOnlyFolderStaysAsItIs()
    {
        OnlyWhereModesStopThisAccount();
        string folder = Directory.CreateDirectory(Path.Combine(_root, "keys")).FullName;
        string path = Path.Combine(folder, "app.key");
        byte[] key = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllText(path, Convert.ToBase64String(key));
        SetMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        SetMode(folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            Assert.That(await new FileInstallationKeyStore(path).GetOrCreateKeyAsync(), Is.EqualTo(key));
            Assert.That(File.ReadAllText(path), Is.EqualTo(Convert.ToBase64String(key)));
        }
        finally
        {
            SetMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [TestCase("a file from 0.1.x")]
    [TestCase("a plain file")]
    public async Task TheOldKeyStaysWhileAFileStillNeedsIt(string settings)
    {
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        byte[] chosen = [.. Enumerable.Range(101, 32).Select(value => (byte)value)];
        Variable("DOTNET_RUNNING_IN_CONTAINER", "true");
        Variable(InstallationKeys.Variable, Convert.ToBase64String(chosen));
        if (settings == "a plain file")
            Write("Password=" + Secret + "\n");
        else
            File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        string backup = Path.Combine(_app, ".env.backup");
        string value = EnvValueCipher.Encrypt("Token", Secret, old);
        string text = $"Token=\"{value}\"\nthis line is broken\n";
        File.WriteAllText(backup, text);
        string notice = $"'{OldKey}' stays, because '{backup}' still needs it and couldn't be converted (InvalidDotenvAssignment). Repair or delete that file, and the key is removed at the next start. Until then, a copy of this folder can be read.";

        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        await new SupprocomSecretFileStore(options).SetAsync("Port", "25");

        Assert.That(options.Notices.Single(item => item.Code == "OldKeyStillNeeded").Message, Is.EqualTo(notice));
        Assert.That(options.Notices.Select(item => item.Code), Does.Not.Contain("OldKeyNotMoved"));
        Assert.That(File.ReadAllText(backup), Is.EqualTo(text));
        Assert.That(EnvValueCipher.Decrypt("Token", value, File.ReadAllBytes(OldKey)), Is.EqualTo(Secret));

        File.WriteAllText(backup, $"Token=\"{value}\"\n");
        Assert.That(Start()["Port"], Is.EqualTo("25"));
        Assert.That(File.Exists(OldKey), Is.False);
        string converted = File.ReadAllText(backup).Split('"')[1];
        Assert.That(EnvValueCipher.Decrypt("Token", converted, chosen), Is.EqualTo(Secret));
    }

    [Test]
    public void AFileThatCannotBeConvertedIsNamedWhenTheOldKeyIsKept()
    {
        byte[] old = [.. Enumerable.Range(1, 32).Select(value => (byte)value)];
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("Password=" + Secret + "\n", old));
        File.WriteAllBytes(OldKey, old);
        string backup = Path.Combine(_app, ".env.backup");
        File.WriteAllText(backup, $"Token=\"{EnvValueCipher.Encrypt("Token", Secret, old)}\"\nthis line is broken\n");

        var options = Options();
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(File.Exists(OldKey), Is.False);
        Assert.That(options.Notices.Single(item => item.Code == "FileNotChecked").Message, Does.Contain($"'{backup}'"));
    }

    [Test]
    public async Task ASaveWithoutTheLockSaysSo()
    {
        OnlyWhereModesStopThisAccount();
        Write("Password=" + Secret + "\n");
        Start();
        string lockFile = Path.Combine(_app, FileLock.Name);
        SetMode(lockFile, UnixFileMode.None);
        var options = Options();
        var store = new SupprocomSecretFileStore(options);

        await store.SetAsync("Port", "25");
        await store.SetAsync("Port", "26");

        Assert.That((await store.LoadAsync())["Port"], Is.EqualTo("26"));
        Assert.That(
            options.Notices.Single(item => item.Code == "SavedWithoutLock").Message,
            Is.EqualTo($"'{Env}' was saved without the lock '{lockFile}', because this account can't open it (UnauthorizedAccessException). If another process saves at the same time, one of the two changes is lost. Give this account the right to read that file."));
    }

    /// <summary>Puts a .env and its template in place, with recovery switched on.</summary>
    private SupprocomSecretsOptions WithRecovery(SupprocomSecretsOptions options)
    {
        string template = Path.Combine(_app, ".env.template");
        if (!File.Exists(template))
            File.WriteAllText(template, "Password=\n");
        if (!File.Exists(Env))
            Write("Password=" + Secret + "\n");
        options.File.Recovery = SecretFileRecovery.QuarantineAndRestoreTemplate;
        return options;
    }

    private string OwnKeys => Path.Combine(_root, "this-machine", "Supprocom.Secrets", "keys");

    private static void OnlyWhereModesStopThisAccount()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            Assert.Ignore("Uses Unix file modes that don't stop root.");
    }

    private static void OnlyWhereFoldersAreFlushed()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            Assert.Ignore("Folders are flushed on Unix only, and their modes don't stop root.");
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, mode);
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
        Func<SafeFileHandle, uint, uint, bool> change = FilePermissionSnapshot.ChangeOwner;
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
        using SecretFolder folder = SecretFolder.Open(_app);
        using SecretFile saved = folder.OpenFile(".env")!;
        Assert.That(saved.Group == uint.Parse(other!), Is.EqualTo(canChange));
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
        SupprocomSecretsNotice notice = options.Notices.Single(item => item.Code == "KeysOverriddenByProvider");
        Assert.That(notice.Keys, Is.EqualTo(new[] { "Db:Password" }));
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
        var exception = Assert.Throws<SupprocomSecretsException>(() => Start(Options(), new TestStoreProvider(() => throw new SecretStoreException(failure, "the cause."))))!;
        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.Message, Is.EqualTo("'vault' can't be used: the cause."));
    }

    [Test]
    public void TheTimeoutIsTheConfiguredOneEvenWhenAnAdapterIgnoresIt()
    {
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\n");
        using var release = new ManualResetEventSlim();
        TestStoreProvider Blocking() => new(() => { release.Wait(); return []; });
        var options = Options();
        options.ProviderLoadTimeout = TimeSpan.FromMilliseconds(50);
        Assert.That(Code(() => Start(options, Blocking())), Is.EqualTo("ProviderTimeout"));
        foreach (TimeSpan refused in new[] { TimeSpan.Zero, TimeSpan.FromSeconds(-5) })
        {
            options = Options();
            options.ProviderLoadTimeout = refused;
            Assert.That(Code(() => Start(options, Blocking())), Is.EqualTo("InvalidProviderTimeout"));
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
        foreach (string situation in new[] { "folder instead of file", "no read access", "in use", "no write access", "file instead of folder", "lost key", "replaced key", "changed value", "key folder without access", "old file, key folder without access" })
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
            "key folder without access" or "old file, key folder without access" => "InstallationKeyReadDenied",
            "replaced key" => "InstallationKeyReplaced",
            _ => "ValueAuthenticationFailed"
        };
        bool works = false;
        string? closed = null;
        var deniedOnWindows = new List<(FileSystemInfo Item, FileSystemAccessRule Rule)>();
        void Deny(FileSystemInfo item, FileSystemRights right, InheritanceFlags inheritance = InheritanceFlags.None) =>
            deniedOnWindows.Add((item, DenyOnWindows(item, right, inheritance)));
        using FileStream? inUse = situation == "in use" ? new FileStream(Env, FileMode.Open, FileAccess.Read, FileShare.None) : null;
        Exception? thrown = null;
        try
        {
            switch (situation)
            {
                case "folder instead of file":
                    File.Delete(Env);
                    Directory.CreateDirectory(Env);
                    break;
                case "no read access":
                    if (OperatingSystem.IsWindows())
                        Deny(new FileInfo(Env), FileSystemRights.ReadData);
                    else
                        File.SetUnixFileMode(Env, UnixFileMode.None);
                    code = method is "GetStateAsync" or "UnprotectAsync" ? "ProtectionFileReadDenied" : code;
                    break;
                case "in use":
                    code = method is "GetStateAsync" or "UnprotectAsync" ? "ProtectionFileReadFailed" : code;
                    break;
                case "no write access":
                    if (OperatingSystem.IsWindows())
                        Deny(new DirectoryInfo(_app), FileSystemRights.CreateFiles);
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
                case "key folder without access":
                case "old file, key folder without access":
                    string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
                    if (situation.StartsWith("old file", StringComparison.Ordinal))
                        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt("A=" + Secret + "\nB=kept\n", File.ReadAllBytes(key)));

                    works = method is "GetStateAsync";
                    // It saves without reading a value, so what it misses is a folder for the key.
                    code = method == "ReplaceDocumentAsync" ? "KeyLocationUnavailable" : code;

                    closed = Path.GetDirectoryName(key)!;
                    if (OperatingSystem.IsWindows())
                    {
                        Deny(new DirectoryInfo(closed), FileSystemRights.ReadData | FileSystemRights.WriteData, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
                        // CloseToOthers protects the key's access list, so the folder's rule doesn't reach it.
                        Deny(new FileInfo(key), FileSystemRights.ReadData);
                    }
                    else
                    {
                        File.SetUnixFileMode(closed, UnixFileMode.None);
                    }

                    break;
                default:
                    File.WriteAllText(Env, File.ReadAllText(Env).Replace("A=\"", "C=\""));
                    works = method is "GetStateAsync" or "ReplaceDocumentAsync";
                    break;
            }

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
        }
        finally
        {
            if (OperatingSystem.IsWindows())
            {
                List<Exception>? cleanupErrors = null;
                for (int i = deniedOnWindows.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        RemoveRuleOnWindows(deniedOnWindows[i].Item, deniedOnWindows[i].Rule);
                    }
                    catch (Exception exception)
                    {
                        cleanupErrors ??= [];
                        cleanupErrors.Add(exception);
                    }
                }

                if (cleanupErrors is not null)
                    throw new AggregateException(cleanupErrors);
            }
            else if (closed is not null)
            {
                File.SetUnixFileMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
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
    public void ReplaceDocumentReportsMissingKeyLocationWhenKeyFolderIsNotWritableAndKeyCannotBeRead()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Uses Unix file modes to simulate File.Exists succeeding when the key file cannot be read.");
        if (Environment.IsPrivilegedProcess)
            Assert.Ignore("Uses Unix file modes that don't stop root.");

        Write("A=" + Secret + "\n");
        Start();
        string key = Directory.GetFiles(_root, "*.key", SearchOption.AllDirectories).Single();
        string keyFolder = Path.GetDirectoryName(key)!;
        var store = new SupprocomSecretFileStore(Options());

        // Case 1: File.Exists succeeds (key folder has execute), key cannot be read, key folder is not writable -> KeyLocationUnavailable.
        SetMode(key, UnixFileMode.None);
        SetMode(keyFolder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            SupprocomSecretsException exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReplaceDocumentAsync("A=2\n"))!;
            Assert.That(exception.Code, Is.EqualTo("KeyLocationUnavailable"));
        }
        finally
        {
            SetMode(keyFolder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            SetMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        // Case 2: key cannot be read, key folder IS writable -> InstallationKeyReadDenied.
        SetMode(key, UnixFileMode.None);
        try
        {
            SupprocomSecretsException exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReplaceDocumentAsync("A=2\n"))!;
            Assert.That(exception.Code, Is.EqualTo("InstallationKeyReadDenied"));
        }
        finally
        {
            SetMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        // Case 3: key IS readable, key folder is not writable -> succeeds and reuses the existing key.
        SetMode(key, UnixFileMode.UserRead);
        SetMode(keyFolder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            Assert.DoesNotThrowAsync(() => store.ReplaceDocumentAsync("A=2\n"));
        }
        finally
        {
            SetMode(keyFolder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            SetMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        Assert.That(Start()["A"], Is.EqualTo("2"));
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

    // 6. After a save that succeeded, a restart gives the saved value; otherwise nothing is saved and the app gets an error.

    [Test]
    public async Task ASettingThatTheStoreHasCannotBeDeleted()
    {
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nMail__Port=25\n");
        var options = Options();
        Start(options);
        var store = new SupprocomSecretFileStore(options);
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.DeleteAsync("Db:Password"))!;
        Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"), "also without a line in the file");

        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nDb__Password=old\nMail__Port=25\n");
        string before = File.ReadAllText(Env);
        refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => new SupprocomSecretFileStore(Options()).DeleteAsync("db__password"))!;
        Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"));
        Assert.That(File.ReadAllText(Env), Is.EqualTo(before));

        await store.DeleteAsync("Mail:Port");
        Assert.That(Start()["Mail:Port"], Is.Null);

        // A person tidies up what the notice names.
        await store.UpdateDocumentAsync(settings => [.. settings.Where(item => item.Key != "Db:Password")]);
        Assert.That(await store.ReadDocumentAsync(), Does.Not.Contain("Db__Password"));
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nDb__Password=old\n");
        await store.ReplaceDocumentAsync("SUPPROCOM_SECRET_SOURCE=test-store://vault\n");
        Assert.That(await store.ReadDocumentAsync(), Does.Not.Contain("Db__Password"));
    }

    [Test]
    public async Task ASettingThatAnEnvironmentVariableReplacesIsNotSaved()
    {
        Write("Db__Password=old\nPort=1\n");
        Start();
        Variable("Db__Password", Secret);
        Variable("Fresh", Secret);
        var store = new SupprocomSecretFileStore(Options());
        byte[] before = File.ReadAllBytes(Env);
        Func<Task>[] saves =
        [
            () => store.SetAsync("db:password", "new"),
            () => store.SetAsync("Db:Password", "old"),
            () => store.SetAsync("Fresh", "new"),
            () => store.ReplaceDocumentAsync("Db__Password=new\nPort=1\n"),
            () => store.UpdateDocumentAsync(settings => [.. settings.Where(item => item.Key == "Port"), new("Db:Password", "new")])
        ];
        foreach (Func<Task> save in saves)
        {
            var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => save())!;
            Assert.That(refused.Code, Is.EqualTo("KeyComesFromEnvironment"));
            Assert.That(refused.Message, Does.Contain("'Db__Password'").Or.Contain("'Fresh'"));
            Assert.That(refused.Message, Does.Not.Contain(Secret));
            Assert.That(File.ReadAllBytes(Env), Is.EqualTo(before));
        }

        // What isn't changed doesn't stand in the way.
        await store.ReplaceDocumentAsync("Db__Password=old\nPort=2\n");
        await store.UpdateDocumentAsync(settings => [.. settings.Where(item => item.Key != "Port"), new("Port", "3")]);
        Assert.That(Start()["Port"], Is.EqualTo("3"));

        await store.SetAsync("Db:Password", Secret);
        Assert.That(Start()["Db:Password"], Is.EqualTo(Secret));

        var fileWins = Options();
        fileWins.FileOverridesProcessEnvironment = true;
        await new SupprocomSecretFileStore(fileWins).SetAsync("Db:Password", "new");
        Assert.That(Start(fileWins)["Db:Password"], Is.EqualTo("new"));

        await store.DeleteAsync("Db:Password");
        Assert.That(Start()["Db:Password"], Is.Null);

        // A damaged file is still repaired, as long as no variable stands against what is written.
        Write("this is not a setting\n");
        var damaged = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReplaceDocumentAsync("Db__Password=new\n"))!;
        Assert.That(damaged.Code, Is.EqualTo("KeyComesFromEnvironment"));
        await store.ReplaceDocumentAsync("Port=4\n");
        Assert.That(Start()["Port"], Is.EqualTo("4"));
    }

    [Test]
    public async Task AnAdapterRegisteredWithTheCallIsKnownToLaterSavesOfItsFolderOnly()
    {
        const string source = "SUPPROCOM_SECRET_SOURCE=test-store://vault\n";
        Write(source);
        var adapter = new TestStoreProvider(() => new() { ["Db:Password"] = "from-store" });
        var builder = new ConfigurationBuilder();
        SupprocomSecretsOptions atTheStart = WithoutAdapter(_app);
        builder.AddSupprocomSecretsProvider(adapter);
        builder.AddSupprocomSecrets(atTheStart).Build();

        var store = new SupprocomSecretFileStore(WithoutAdapter(_app + Path.DirectorySeparatorChar));
        await store.SetAsync("Mail:Port", "26");
        Assert.That(await store.ReadDocumentAsync(), Does.Contain("Mail__Port"));
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("Db:Password", "x"))!;
        Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"));

        string other = Directory.CreateDirectory(Path.Combine(_root, "other")).FullName;
        File.WriteAllText(Path.Combine(other, ".env"), source);
        refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => new SupprocomSecretFileStore(WithoutAdapter(other)).SetAsync("Mail:Port", "26"))!;
        Assert.That(refused.Code, Is.EqualTo("ProviderAdapterMissing"));

        static SupprocomSecretsOptions WithoutAdapter(string directory)
        {
            var options = new SupprocomSecretsOptions { OnNotice = _ => { } };
            options.File.Directory = directory;
            return options;
        }
    }

    private const string NothingSaved = "Nothing was saved. ";

    [Test]
    public void AnErrorWhileSavingSaysFirstThatNothingWasSaved()
    {
        Write("SUPPROCOM_SECRET_SOURCE=test-store://vault\nDb__Password=old\n");
        Start();
        var store = new SupprocomSecretFileStore(Options());
        var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("Db:Password", "x"))!;
        Assert.That(refused.Message, Is.EqualTo(NothingSaved + "The app reads 'Db:Password' from 'vault'. Change it there, or use SaveSecretAsync on the app's configuration."));

        Write("this is not a setting\n");
        foreach ((string name, Func<SupprocomSecretFileStore, Task> run) in Methods)
        {
            if (name is "GetStateAsync" or "UnprotectAsync" or "ReplaceDocumentAsync")
                continue;
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => run(store), name)!;
            Assert.That(exception.Code, Is.EqualTo("InvalidDotenvAssignment"), name);
            Assert.That(
                exception.Message.StartsWith(NothingSaved, StringComparison.Ordinal),
                Is.EqualTo(name is "SetAsync" or "DeleteAsync" or "UpdateDocumentAsync"), name);
        }

        var replaced = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.ReplaceDocumentAsync("this is not a setting\n"))!;
        Assert.That(replaced.Message, Does.StartWith(NothingSaved));
        var unprotected = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.UnprotectAsync())!;
        Assert.That(unprotected.Message, Does.Not.Contain(NothingSaved));
    }

    [Test]
    public void AnErrorBeforeTheNewFileIsInPlaceSaysThatNothingWasSaved()
    {
        Write("{\"A\": \"b\"}");
        var options = Options();
        options.File.Import = SecretFileImport.JsonWithCommentsOnce;
        var cause = new IOException("made-up");
        SecretFileRuntime.ImportPreservationBeforeInstallHook = _ => Task.FromException(cause);
        try
        {
            var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => new SupprocomSecretFileStore(options).SetAsync("New", "1"))!;
            Assert.That(exception.Code, Is.EqualTo("ImportPreservationFailed"));
            Assert.That(exception.Message, Does.StartWith(NothingSaved + "Unable to write"));
            Assert.That(exception.InnerException, Is.SameAs(cause));
        }
        finally
        {
            SecretFileRuntime.ImportPreservationBeforeInstallHook = null;
        }

        Assert.That(File.ReadAllText(Env), Is.EqualTo("{\"A\": \"b\"}"));
    }

    [Test]
    public void AnErrorAfterTheNewFileIsInPlaceDoesNotSayThatNothingWasSaved()
    {
        OnlyWhereFoldersAreFlushed();
        Write("A=1\n");
        Start();
        byte[] before = File.ReadAllBytes(Env);
        var store = new SupprocomSecretFileStore(Options());
        Disk.ErrorHook = path => path == _app && !File.ReadAllBytes(Env).SequenceEqual(before) ? 5 : 0;
        var exception = Assert.ThrowsAsync<SupprocomSecretsException>(() => store.SetAsync("New", "2"))!;
        Disk.ErrorHook = null;
        Assert.That(exception.Code, Is.EqualTo("EnvFileWriteFailed"));
        Assert.That(exception.Message, Does.Not.Contain(NothingSaved));
        Assert.That(Start()["New"], Is.EqualTo("2"));
    }

    [Test]
    public async Task InDevelopmentASettingThatTheDevelopmentFileSetsIsNotSaved()
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        Write("A=base\nB=base\n");
        string development = Path.Combine(_app, ".dev.env");
        File.WriteAllText(development + ".template", "A=dev\n");
        var store = new SupprocomSecretFileStore(Options());
        Func<Task>[] saves =
        [
            () => store.SetAsync("a", "new"),
            () => store.SetAsync("A", "base"),
            () => store.DeleteAsync("A"),
            () => store.UpdateDocumentAsync(settings => [.. settings.Where(item => item.Key != "A"), new("A", "new")])
        ];
        foreach (Func<Task> save in saves)
        {
            var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => save())!;
            Assert.That(refused.Code, Is.EqualTo("KeyComesFromDevelopmentFile"));
            Assert.That(refused.Message, Is.EqualTo(
                NothingSaved + $"In Development, the app reads '{refused.Message.Split('\'')[1]}' from '{development}'. Change it there."));
            Assert.That(File.ReadAllText(Env), Is.EqualTo("A=base\nB=base\n"));
            Assert.That(File.Exists(development), Is.False, "nothing is saved, not even the template");
        }

        Start();
        await store.SetAsync("B", "new");
        await store.SetAsync("C", "new");
        await store.SetAsync("A", "dev");
        Assert.That(Start()["A"], Is.EqualTo("dev"));
        Assert.That(Start()["B"], Is.EqualTo("new"));
        Assert.That(Assert.ThrowsAsync<SupprocomSecretsException>(() => store.DeleteAsync("A"))!.Code, Is.EqualTo("KeyComesFromDevelopmentFile"));
        await store.ReplaceDocumentAsync("A=replaced\n");

        // A development file that is the settings file itself hides nothing.
        var same = Options();
        same.File.DevelopmentName = ".env";
        await new SupprocomSecretFileStore(same).SetAsync("A", "new");
        Assert.That(Start(same)["A"], Is.EqualTo("new"));
    }

    [Test]
    public async Task InDevelopmentNothingIsSavedIntoAFileThatIsNotRead()
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        Write("A=base\n");
        string development = Path.Combine(_app, ".env.development");
        File.WriteAllText(development, "B=dev\n");
        var store = new SupprocomSecretFileStore(Options());
        Func<Task>[] saves =
        [
            () => store.SetAsync("New", "1"),
            () => store.DeleteAsync("A"),
            () => store.UpdateDocumentAsync(settings => settings)
        ];
        foreach (Func<Task> save in saves)
        {
            var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => save())!;
            Assert.That(refused.Code, Is.EqualTo("KeyComesFromDevelopmentFile"));
            Assert.That(refused.Message, Is.EqualTo(
                NothingSaved + $"In Development, the app reads '{development}' instead of '{Env}'. Change it there."));
            Assert.That(File.ReadAllText(Env), Is.EqualTo("A=base\n"));
        }

        await store.ReplaceDocumentAsync("A=replaced\n");
        Assert.That(await store.ReadDocumentAsync(), Does.Contain("replaced"));
    }

    [Test]
    public void AStoreThatOnlyTheDevelopmentFileNamesIsKnownToSaves()
    {
        Variable("DOTNET_ENVIRONMENT", "Development");
        Write("Port=1\n");
        File.WriteAllText(Path.Combine(_app, ".dev.env"), "SUPPROCOM_SECRET_SOURCE=test-store://vault\n");
        Start();
        var store = new SupprocomSecretFileStore(Options());
        foreach (Func<Task> save in new Func<Task>[] { () => store.SetAsync("Db:Password", "x"), () => store.DeleteAsync("Db:Password") })
        {
            var refused = Assert.ThrowsAsync<SupprocomSecretsException>(() => save())!;
            Assert.That(refused.Code, Is.EqualTo("KeyComesFromProvider"));
        }

        Assert.That(File.ReadAllText(Env), Is.EqualTo("Port=1\n"));
    }

    [Test]
    public async Task OutsideDevelopmentTheDevelopmentFileStandsInNoWay()
    {
        Variable("DOTNET_ENVIRONMENT", "Production");
        Write("A=base\n");
        File.WriteAllText(Path.Combine(_app, ".dev.env"), "A=dev\n");
        var store = new SupprocomSecretFileStore(Options());
        await store.SetAsync("A", "new");
        Assert.That(Start()["A"], Is.EqualTo("new"));
        await store.DeleteAsync("A");
        Assert.That(Start()["A"], Is.Null);
    }

    [Test]
    public void AFileWhoseRightsCannotBeReadIsNamedAndTheAppStarts()
    {
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess)
            Assert.Ignore("Closes a folder to this account, so it needs Unix file modes and an ordinary account.");
        Write("Password=" + Secret + "\n");
        string closed = Directory.CreateDirectory(Path.Combine(_root, "closed")).FullName;
        File.WriteAllText(Path.Combine(closed, "copy"), "Password=" + Secret + "\n");
        string copy = Path.Combine(_app, ".unreadable-made-up");
        File.CreateSymbolicLink(copy, Path.Combine(closed, "copy"));
        File.SetUnixFileMode(closed, UnixFileMode.None);
        try
        {
            var options = Options();
            options.File.Protection = SecretFileProtection.None;
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
            string[] notices = [.. options.Notices.Where(item => item.Code == "EnvFileReadersUnknown").Select(item => item.Message)];
            Assert.That(notices, Has.Length.EqualTo(1));
            Assert.That(notices[0], Does.Contain(copy).And.Contain("UnauthorizedAccessException").And.Not.Contain(Secret));

            // A notice that can't be written doesn't stop the start either.
            options = Options();
            options.File.Protection = SecretFileProtection.None;
            options.OnNotice = _ => throw new IOException("closed");
            Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        }
        finally
        {
            File.SetUnixFileMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [TestCase("the file", false)]
    [TestCase("its folder", true)]
    public void OnWindowsARuleOfTheFileGoesBeforeOneOfItsFolder(string denies, bool readable)
    {
        if (!OperatingSystem.IsWindows() || NativeLibrary.TryGetExport(NativeLibrary.Load("ntdll.dll"), "wine_get_version", out _))
            Assert.Ignore("Windows keeps the access rules of a file; Wine doesn't.");
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        DirectoryInfo folder = Directory.CreateDirectory(Path.Combine(_root, "rules"));
        if (denies == "its folder")
        {
            DirectorySecurity inherited = folder.GetAccessControl();
            inherited.AddAccessRule(new FileSystemAccessRule(
                users, FileSystemRights.ReadData, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Deny));
            folder.SetAccessControl(inherited);
        }

        var file = new FileInfo(Path.Combine(folder.FullName, "file"));
        File.WriteAllText(file.FullName, "");
        FileSecurity security = file.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Read, AccessControlType.Allow));
        if (denies == "the file")
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadData, AccessControlType.Deny));
        file.SetAccessControl(security);

        Assert.That(
            file.GetAccessControl().GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Count(rule => rule.IdentityReference.Equals(users)),
            Is.EqualTo(2), "one rule that allows and one that denies");
        Assert.That(SecretFolder.GroupsThatCanRead(file.FullName).Select(group => group.Name), readable ? Is.EqualTo(new[] { "Users" }) : Is.Empty);
    }

    [TestCase("Users may read", true)]
    [TestCase("only Users may read", true)]
    [TestCase("only Users may read and write", true)]
    [TestCase("only this account may read", false)]
    public async Task OnWindowsAPlainFileThatEveryAccountCanReadIsNamed(string rules, bool named)
    {
        if (!OperatingSystem.IsWindows() || NativeLibrary.TryGetExport(NativeLibrary.Load("ntdll.dll"), "wine_get_version", out _))
            Assert.Ignore("Windows keeps the access rules of a file; Wine doesn't.");
        Write("Password=" + Secret + "\n");
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        bool write = rules.EndsWith("write", StringComparison.Ordinal);
        if (!rules.StartsWith("only Users", StringComparison.Ordinal))
        {
            using WindowsIdentity current = WindowsIdentity.GetCurrent();
            security.AddAccessRule(new FileSystemAccessRule(current.User!, FileSystemRights.FullControl, AccessControlType.Allow));
        }
        if (rules.Contains("Users", StringComparison.Ordinal))
            security.AddAccessRule(new FileSystemAccessRule(users, write ? FileSystemRights.Modify : FileSystemRights.Read, AccessControlType.Allow));
        new FileInfo(Env).SetAccessControl(security);

        var options = Options();
        options.File.Protection = SecretFileProtection.None;
        Start(options);
        string[] notices = ReadableByAll(options.Notices);
        Assert.That(notices, Has.Length.EqualTo(named ? 1 : 0));
        if (!named)
            return;
        Assert.That(notices[0], Does.Contain(Env).And.Not.Contain(Secret));

        // The command from the notice, exactly, closes the file and leaves the app its own access.
        string command = notices[0][notices[0].IndexOf("icacls ", StringComparison.Ordinal)..];
        using (Process run = Process.Start(new ProcessStartInfo("cmd", "/c " + command))!)
        {
            run.WaitForExit();
            Assert.That(run.ExitCode, Is.Zero, command);
        }

        options = Options();
        options.File.Protection = SecretFileProtection.None;
        Assert.That(Start(options)["Password"], Is.EqualTo(Secret));
        Assert.That(ReadableByAll(options.Notices), Is.Empty);
        Assert.That(
            new FileInfo(Env).GetAccessControl().GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Select(rule => rule.IdentityReference),
            Does.Not.Contain(users));
        if (!write)
            return;
        await new SupprocomSecretFileStore(options).SetAsync("Mail:Port", "26");
        Assert.That(Start(options)["Mail:Port"], Is.EqualTo("26"));
    }

    private string Env => Path.Combine(_app, ".env");

    private string OldKey => Path.Combine(_app, ".installation.key");

    private void Write(string text) => File.WriteAllText(Env, text);

    private void Variable(string name, string? value)
    {
        _variables.TryAdd(name, Environment.GetEnvironmentVariable(name));
        Environment.SetEnvironmentVariable(name, value);
    }

    private SupprocomSecretsOptions Options()
    {
        var options = new SupprocomSecretsOptions { OnNotice = _ => { } };
        options.File.Directory = _app;
        return options;
    }

    private IConfiguration Start(SupprocomSecretsOptions? options = null, ISecretStoreProvider? provider = null) =>
        new ConfigurationBuilder()
            .AddSupprocomSecretsProvider(provider ?? new TestStoreProvider(() => new() { ["Db:Password"] = "from-store" }))
            .AddSupprocomSecrets(options ?? Options())
            .Build();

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

    /// <summary>Takes a right from this account, which stops an administrator as well.</summary>
    private static FileSystemAccessRule DenyOnWindows(FileSystemInfo item, FileSystemRights right, InheritanceFlags inheritance = InheritanceFlags.None)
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

    private static void RemoveRuleOnWindows(FileSystemInfo item, FileSystemAccessRule rule)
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
