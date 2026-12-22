using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>Plain copies, the rights of files and what exception texts may say.</summary>
[TestFixture]
public sealed partial class SecurityUpdateTests
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode Readable = OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode OpenFolder = OwnerOnly | UnixFileMode.UserExecute | UnixFileMode.GroupRead |
        UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;

    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

    private uint _umask;

    [SetUp]
    public void UseTheCommonUmask()
    {
        if (!OperatingSystem.IsWindows())
            _umask = Umask(Convert.ToUInt32("022", 8));
    }

    [TearDown]
    public void RestoreUmask()
    {
        if (!OperatingSystem.IsWindows())
            Umask(_umask);
    }

    // ---- plain originals ----

    [Test]
    public async Task ImportedOriginalIsEncryptedAndImportsAgain()
    {
        using var folder = new Folder();
        const string json = """{ "ApiKey": "made-up-import-value" }""";
        folder.Write(".env", json, Readable);

        var values = await folder.Store(protect: true, import: true).LoadAsync();

        string copy = folder.Copies(".pre-supprocom-import-").Single();
        byte[] content = File.ReadAllBytes(copy);
        Assert.That(Encoding.UTF8.GetString(content), Does.Not.Contain("made-up-import-value"));
        Assert.That(SecretFileProtectionCodec.Decrypt(content, Key, copy), Is.EqualTo(json));
        AssertMode(copy, OwnerOnly);

        // Put back as .env it opens and imports again.
        File.Copy(copy, folder.PathOf(".env"), overwrite: true);
        var again = await folder.Store(protect: true, import: true).LoadAsync();
        Assert.That(again["ApiKey"], Is.EqualTo(values["ApiKey"]));
        Assert.That(File.ReadAllBytes(folder.PathOf(".env"))[0], Is.EqualTo(1));
        foreach (string each in folder.Copies(".pre-supprocom-import-"))
            Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(each), Key, each), Is.EqualTo(json));
    }

    [Test]
    public async Task PlainCopiesFromAnEarlierVersionAreEncryptedAtTheNextStart()
    {
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up-current\n", Readable);
        folder.Write(".pre-supprocom-import-20260101000000000-a", """{"ApiKey":"made-up-old"}""", Readable);
        folder.Write(".pre-supprocom-import-tmp-20260101000000000-b", "half a fi", Readable);
        byte[] binary = [0x41, 0x00, 0x3d, 0x00, 0x6d, 0x00];
        File.WriteAllBytes(folder.PathOf(".unreadable-20260101000000000-c"), binary);
        folder.Write(".unreadable-20260101000000000-empty", "", Readable);
        byte[] envelope = SecretFileProtectionCodec.Encrypt("already encrypted", Key);
        File.WriteAllBytes(folder.PathOf(".unreadable-20260101000000000-d"), envelope);
        folder.Write("notes.unreadable-x", "not a kept copy", Readable);

        var values = await folder.Store(protect: true).LoadAsync();

        Assert.That(values["ApiKey"], Is.EqualTo("made-up-current"));
        foreach ((string name, byte[] plain) in new[]
        {
            (".pre-supprocom-import-20260101000000000-a", Encoding.UTF8.GetBytes("""{"ApiKey":"made-up-old"}""")),
            (".pre-supprocom-import-tmp-20260101000000000-b", Encoding.UTF8.GetBytes("half a fi")),
            (".unreadable-20260101000000000-c", binary)
        })
        {
            Assert.That(Open(File.ReadAllBytes(folder.PathOf(name))), Is.EqualTo(plain), name);
            AssertMode(folder.PathOf(name), OwnerOnly);
        }

        Assert.That(new FileInfo(folder.PathOf(".unreadable-20260101000000000-empty")).Length, Is.Zero);
        Assert.That(File.ReadAllBytes(folder.PathOf(".unreadable-20260101000000000-d")), Is.EqualTo(envelope));
        Assert.That(File.ReadAllText(folder.PathOf("notes.unreadable-x")), Is.EqualTo("not a kept copy"));
        Assert.That(Directory.GetFiles(folder.Path, ".supprocom-*"), Is.Empty);
    }

    [Test]
    public async Task NewUnreadableCopyIsEncrypted([Values] bool duringASave)
    {
        using var folder = new Folder();
        folder.Write(".env.template", "ApiKey=\n", Readable);
        folder.Write(".env", "ApiKey=made-up-unreadable\nbroken line\n", Readable);
        SupprocomSecretFileStore store = folder.Store(protect: true, recover: true);

        if (duringASave)
            await store.SetAsync("Other", "made-up-other");
        else
            await store.LoadAsync();

        string copy = folder.Copies(".unreadable-").Single();
        Assert.That(
            SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(copy), Key, copy),
            Is.EqualTo("ApiKey=made-up-unreadable\nbroken line\n"));
        AssertMode(copy, OwnerOnly);
    }

    [Test]
    public async Task AnOldCopyThatCannotBeEncryptedIsNamedAndTheStartGoesOn([Values] bool readOnlyFolder)
    {
        AssumeUnprivilegedUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        await folder.Store(protect: true).LoadAsync();
        folder.Write(".unreadable-x", "ApiKey=made-up-old\n", readOnlyFolder ? OwnerOnly : UnixFileMode.None);
        if (readOnlyFolder)
            SetMode(folder.Path, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            string output = await folder.ErrorOutputOf(async () =>
                Assert.That((await folder.Store(protect: true).LoadAsync())["ApiKey"], Is.EqualTo("made-up")));
            Assert.That(output, Is.EqualTo(NotEncrypted(folder.PathOf(".unreadable-x"), "UnauthorizedAccessException")));
        }
        finally
        {
            SetMode(folder.Path, OpenFolder);
        }
    }

    [Test]
    public async Task AFolderThatCannotBeSearchedIsNamedAndTheStartGoesOn()
    {
        AssumeUnprivilegedUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        SetMode(folder.Path, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            string output = await folder.ErrorOutputOf(async () =>
                Assert.That((await folder.Store(protect: true).LoadAsync())["ApiKey"], Is.EqualTo("made-up")));
            Assert.That(output, Is.EqualTo(
                $"Supprocom.Secrets: '{folder.Path}' can't be searched for old copies with settings in plain text " +
                $"(UnauthorizedAccessException).{Environment.NewLine}"));
        }
        finally
        {
            SetMode(folder.Path, OpenFolder);
        }
    }

    [Test]
    public void ANewCopyThatCannotBeEncryptedFailsTheStart()
    {
        using var folder = new Folder();
        folder.Write(".env.template", "ApiKey=\n", Readable);
        folder.Write(".env", "broken line made-up\n", Readable);
        var options = folder.Options(protect: true, recover: true);
        options.InstallationKeyStore = new OneUseKeyStore();

        var error = Assert.ThrowsAsync<SupprocomSecretsException>(
            async () => await new SupprocomSecretFileStore(options, "Production").LoadAsync())!;

        Assert.That(error.Code, Is.EqualTo("EnvFileWriteFailed"));
    }

    [Test]
    public async Task ACopyThatIsNotUtf8StaysPlainForThisAccountOnlyAndIsNamed([Values] bool madeByThisStart)
    {
        using var folder = new Folder();
        byte[] utf16 = [0xff, 0xfe, 0x41, 0x00, 0x3d, 0x00, 0x6d, 0x00];
        folder.Write(".env.template", "ApiKey=\n", Readable);
        string name = madeByThisStart ? ".env" : ".unreadable-x";
        File.WriteAllBytes(folder.PathOf(name), utf16);
        if (!OperatingSystem.IsWindows())
            SetMode(folder.PathOf(name), Readable);

        string output = await folder.ErrorOutputOf(() => folder.Store(protect: true, recover: true).LoadAsync());

        string copy = folder.Copies(".unreadable-").Single();
        Assert.That(File.ReadAllBytes(copy), Is.EqualTo(utf16));
        AssertMode(copy, OwnerOnly);
        Assert.That(output, Is.EqualTo(NotEncrypted(copy, "it isn't UTF-8 text")));
    }

    [Test]
    public async Task WhatALinkedCopyLeadsToIsNeverChanged([Values] bool protect)
    {
        AssumeUnix();
        using var folder = new Folder();
        using var elsewhere = new Folder();
        elsewhere.Write("other-file", "made-up-content of another file\n", Readable);
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        string link = folder.PathOf(".unreadable-x");
        File.CreateSymbolicLink(link, elsewhere.PathOf("other-file"));

        string output = await folder.ErrorOutputOf(() => folder.Store(protect: protect).LoadAsync());

        Assert.That(File.ReadAllText(elsewhere.PathOf("other-file")), Is.EqualTo("made-up-content of another file\n"));
        AssertMode(elsewhere.PathOf("other-file"), Readable);
        Assert.That(new FileInfo(link).LinkTarget, Is.EqualTo(elsewhere.PathOf("other-file")));
        Assert.That(output, Is.EqualTo(protect ? NotEncrypted(link, "it is a link") : Warning(link)));
    }

    [Test]
    public async Task WithoutProtectionNewCopiesStayPlainForThisAccountOnly()
    {
        using var folder = new Folder();
        folder.Write(".env.template", "ApiKey=\n", Readable);
        folder.Write(".env", """{ "ApiKey": "made-up-import" }""", Readable);
        await folder.Store(import: true).LoadAsync();
        folder.Write(".env", "broken line made-up\n", Readable);
        await folder.Store(recover: true).LoadAsync();

        string imported = folder.Copies(".pre-supprocom-import-").Single();
        string unreadable = folder.Copies(".unreadable-").Single();
        Assert.That(File.ReadAllText(imported), Is.EqualTo("""{ "ApiKey": "made-up-import" }"""));
        Assert.That(File.ReadAllText(unreadable), Is.EqualTo("broken line made-up\n"));
        AssertMode(imported, OwnerOnly);
        AssertMode(unreadable, OwnerOnly);
    }

    [Test]
    public async Task WithoutProtectionEarlierCopiesAreClosedQuietly()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        folder.Write(".pre-supprocom-import-x", "made-up-old", Readable);
        folder.Write(".unreadable-x", "made-up-old", OpenFolder);

        string output = await folder.ErrorOutputOf(() => folder.Store().LoadAsync());

        Assert.That(output, Is.Empty);
        AssertMode(folder.PathOf(".pre-supprocom-import-x"), OwnerOnly);
        AssertMode(folder.PathOf(".unreadable-x"), OwnerOnly | UnixFileMode.UserExecute);
        Assert.That(File.ReadAllText(folder.PathOf(".unreadable-x")), Is.EqualTo("made-up-old"));
    }

    [Test]
    public async Task ACopyThatCannotBeClosedIsNamedAndTheStartGoesOn()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        folder.Write(".unreadable-x", "made-up-old", Readable);
        Action<string, UnixFileMode> real = SecretFile.SetMode;
        SecretFile.SetMode = (_, _) => throw new UnauthorizedAccessException();
        try
        {
            string output = await folder.ErrorOutputOf(() => folder.Store().LoadAsync());
            Assert.That(output, Is.EqualTo(Warning(folder.PathOf(".unreadable-x"))));
        }
        finally
        {
            SecretFile.SetMode = real;
        }
    }

    [Test]
    public async Task WhatALinkedEnvFileLedToIsNamedAndNotChanged()
    {
        AssumeUnix();
        using var folder = new Folder();
        using var elsewhere = new Folder();
        elsewhere.Write("real.env", "ApiKey=made-up\n", Readable);
        string target = elsewhere.PathOf("real.env");
        File.CreateSymbolicLink(folder.PathOf(".env"), target);

        string output = await folder.ErrorOutputOf(() => folder.Store(protect: true).LoadAsync());

        Assert.That(File.ReadAllText(target), Is.EqualTo("ApiKey=made-up\n"));
        AssertMode(target, Readable);
        Assert.That(new FileInfo(folder.PathOf(".env")).LinkTarget, Is.Null);
        Assert.That(output, Is.EqualTo(
            $"Supprocom.Secrets: '{target}' still holds settings in plain text. '.env' was a link to it and is now an " +
            $"encrypted file of its own. Delete it or move it away.{Environment.NewLine}"));
    }

    // ---- rights of new files ----

    [Test]
    public async Task ANewEnvFileIsForThisAccountOnly()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env.template", "ApiKey=\n", Readable);
        await folder.Store().LoadAsync();
        AssertMode(folder.PathOf(".env"), OwnerOnly);

        // An earlier file's rights don't come back once it is deleted.
        SetMode(folder.PathOf(".env"), Readable);
        File.Delete(folder.PathOf(".env"));
        await folder.Store().LoadAsync();
        AssertMode(folder.PathOf(".env"), OwnerOnly);
    }

    [Test]
    public async Task AReplacedFileKeepsItsRights()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly | UnixFileMode.GroupRead);
        await folder.Store().SetAsync("ApiKey", "made-up-next");
        AssertMode(folder.PathOf(".env"), OwnerOnly | UnixFileMode.GroupRead);
    }

    [Test]
    public async Task EveryCreatedFileIsForThisAccountOnlyFromItsFirstMoment()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", """{ "ApiKey": "made-up" }""", Readable);
        var created = new List<(string Name, UnixFileMode Mode)>();
        SecretFile.CreatedHook = path => created.Add((System.IO.Path.GetFileName(path), SecretFile.GetMode(path)));
        try
        {
            // A new key, the kept original and the new .env.
            await folder.Store(protect: true, import: true, keyName: "new.key").LoadAsync();
            // A key of the older text form is rewritten.
            folder.Write("old.key", Convert.ToBase64String(Key), OwnerOnly);
            folder.Write("second.env", "ApiKey=made-up\n", Readable);
            var options = folder.Options(protect: true, keyName: "old.key");
            options.ActiveName = "second.env";
            await new SupprocomSecretFileStore(options).LoadAsync();
        }
        finally
        {
            SecretFile.CreatedHook = null;
        }

        Assert.That(created.Count(file => file.Name.StartsWith(".supprocom-key-", StringComparison.Ordinal)), Is.EqualTo(2));
        Assert.That(created.Count(file => !file.Name.StartsWith(".supprocom-key-", StringComparison.Ordinal)), Is.EqualTo(3));
        Assert.That(created.Select(file => file.Mode), Is.All.EqualTo(OwnerOnly));
    }

    // ---- the warning for a plain .env that every account can read ----

    [Test]
    public async Task APlainFileThatEveryAccountCanReadIsNamedOnceAndNotAtASave([Values] bool oddName)
    {
        AssumeUnix();
        using var folder = new Folder(oddName ? "it's a folder " : "");
        folder.Write(".env", "ApiKey=made-up-value\n", Readable);

        string output = await folder.ErrorOutputOf(() =>
        {
            IConfigurationRoot configuration = new ConfigurationBuilder()
                .AddSupprocomSecrets(options => options.File.Directory = folder.Path)
                .Build();
            configuration.Reload();
            configuration.Reload();
            return folder.Store().LoadAsync();
        });
        Assert.That(output, Is.EqualTo(Warning(folder.PathOf(".env"))));
        Assert.That(output, Does.Not.Contain("made-up-value").And.Not.Contain("ApiKey"));

        Assert.That(await folder.ErrorOutputOf(() => folder.Store().SetAsync("ApiKey", "made-up-next")), Is.Empty);
        AssertMode(folder.PathOf(".env"), Readable);
    }

    [Test]
    public async Task NoWarningForAFileWithoutASetting(
        [Values("# made-up\n", "ApiKey=\nOther=\"\"\n", "SUPPROCOM_SECRET_SOURCE=vault://host/made-up\n")] string content)
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", content, Readable);

        string output = await folder.ErrorOutputOf(async () =>
        {
            try
            {
                await folder.Store().LoadAsync();
            }
            catch (SupprocomSecretsException error) when (error.Code == "ExternalProviderPointer")
            {
                // A pointer file holds no settings of its own.
            }
        });

        Assert.That(output, Is.Empty);
    }

    [Test]
    public async Task LocalOptionsAloneAreSettings()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "SUPPROCOM_LOCAL_OPTIONS={\"A\":\"made-up\"}\n", Readable);

        string output = await folder.ErrorOutputOf(() => folder.Store().LoadAsync());

        Assert.That(output, Is.EqualTo(Warning(folder.PathOf(".env"))));
    }

    [Test]
    public async Task TheDevelopmentFileIsNamedToo()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        folder.Write(".dev.env", "Other=made-up\n", Readable);

        string output = await folder.ErrorOutputOf(
            () => new SupprocomSecretFileStore(folder.Options(), "Development").LoadAsync());

        Assert.That(output, Is.EqualTo(Warning(folder.PathOf(".dev.env"))));
    }

    [TestCase("600")]
    [TestCase("640")]
    [TestCase("660")]
    public async Task NoWarningWhenOthersCannotReadTheFile(string mode)
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", (UnixFileMode)Convert.ToInt32(mode, 8));
        Assert.That(await folder.ErrorOutputOf(() => folder.Store().LoadAsync()), Is.Empty);
    }

    [Test]
    public async Task NoWarningBelowAFolderThatOthersCannotEnter([Values] bool throughALink)
    {
        AssumeUnix();
        using var folder = new Folder();
        string closed = folder.PathOf("closed");
        string inner = System.IO.Path.Combine(closed, "inner");
        Directory.CreateDirectory(inner);
        SetMode(inner, OpenFolder);
        SetMode(closed, OpenFolder & ~UnixFileMode.OtherExecute);
        folder.Write(System.IO.Path.Combine(inner, ".env"), "ApiKey=made-up\n", Readable);
        string directory = inner;
        if (throughALink)
        {
            // The path looks open, but the file lies in the closed folder.
            directory = folder.PathOf("open");
            Directory.CreateDirectory(directory);
            SetMode(directory, OpenFolder);
            File.CreateSymbolicLink(System.IO.Path.Combine(directory, ".env"), System.IO.Path.Combine(inner, ".env"));
        }

        var options = folder.Options();
        options.Directory = directory;
        Assert.That(
            await folder.ErrorOutputOf(() => new SupprocomSecretFileStore(options).LoadAsync()),
            Is.Empty);
    }

    [Test]
    public async Task NoWarningForAnEncryptedFile()
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", Readable);
        Assert.That(await folder.ErrorOutputOf(() => folder.Store(protect: true).LoadAsync()), Is.Empty);
        Assert.That(await folder.ErrorOutputOf(() => folder.Store(protect: true).LoadAsync()), Is.Empty);
        AssertMode(folder.PathOf(".env"), Readable);
    }

    [Test]
    public async Task TheWarningNeverStopsAStart([Values] bool rightsUnreadable)
    {
        AssumeUnix();
        using var folder = new Folder();
        folder.Write(".env", "ApiKey=made-up\n", Readable);
        TextWriter error = Console.Error;
        Func<string, UnixFileMode> real = SecretFile.GetMode;
        if (rightsUnreadable)
            SecretFile.GetMode = _ => throw new UnauthorizedAccessException();
        else
            Console.SetError(new BrokenWriter());
        try
        {
            var values = await folder.Store().LoadAsync();
            Assert.That(values["ApiKey"], Is.EqualTo("made-up"));
        }
        finally
        {
            SecretFile.GetMode = real;
            Console.SetError(error);
        }
    }

    // Whoever can write to the folder sees a new file appear and puts a link in its place.
    [Test]
    public async Task RightsAreNeverSetThroughALinkPutInPlaceOfANewFile()
    {
        AssumeUnix();
        using var folder = new Folder();
        using var elsewhere = new Folder();
        elsewhere.Write("somebody's file", "made-up", OwnerOnly);
        string target = elsewhere.PathOf("somebody's file");
        folder.Write(".env", "ApiKey=made-up\n", Readable | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        int swapped = 0;
        SecretFile.CreatedHook = path =>
        {
            if (swapped != 0 || System.IO.Path.GetDirectoryName(path) != folder.Path)
                return;
            swapped++;
            File.Move(path, path + ".away");
            File.CreateSymbolicLink(path, target);
        };
        try
        {
            await folder.Store(protect: true).LoadAsync();
        }
        finally
        {
            SecretFile.CreatedHook = null;
        }

        Assert.That(swapped, Is.EqualTo(1));
        AssertMode(target, OwnerOnly);
    }

    // Whoever can write to the folder, but can't read the file, puts an open file of their own at its name between the
    // read and the write. The app asks its key store in between.
    [Test]
    public async Task APlainFileGetsTheRightsOfTheFileThatWasReadNotOfAnotherPutThereMeanwhile()
    {
        AssumeUnix();
        using var folder = new Folder();
        using var elsewhere = new Folder();
        var keys = new SwappingKeyStore();
        SupprocomSecretFileOptions options = folder.Options(protect: true);
        options.InstallationKeyStore = keys;
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        var store = new SupprocomSecretFileStore(options, "Production");
        await store.LoadAsync();
        keys.Meanwhile = () =>
        {
            File.Move(folder.PathOf(".env"), elsewhere.PathOf("moved aside"));
            folder.Write(".env", "", Readable | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        };

        await store.UnprotectAsync();

        Assert.That(File.ReadAllText(folder.PathOf(".env")), Does.Contain("made-up"));
        AssertMode(folder.PathOf(".env"), OwnerOnly);
    }

    [TestCase(".unreadable-x")]
    [TestCase("app.key")]
    public async Task RightsAreNotChangedThroughALinkPutThereAfterTheCheck(string name)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The rule is for Linux.");
        using var folder = new Folder();
        using var elsewhere = new Folder();
        string target = elsewhere.PathOf("somebody's file");
        // A copy that starts with byte 1, as Key does, would pass for an encrypted one.
        byte[] content = name == "app.key" ? Key : Encoding.UTF8.GetBytes("made-up-old");
        File.WriteAllBytes(target, content);
        SetMode(target, Readable);
        string path = folder.PathOf(name);
        File.WriteAllBytes(path, content);
        SetMode(path, Readable);
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        int swapped = 0;
        Action<string, UnixFileMode> real = SecretFile.SetMode;
        SecretFile.SetMode = (changed, mode) =>
        {
            if (changed == path)
            {
                swapped++;
                File.Delete(path);
                File.CreateSymbolicLink(path, target);
            }

            real(changed, mode);
        };
        try
        {
            if (name == "app.key")
            {
                var error = Assert.ThrowsAsync<SupprocomSecretsException>(
                    async () => await new FileInstallationKeyStore(path).ReadExistingKeyAsync())!;
                Assert.That(error.Code, Is.EqualTo("InstallationKeyPermissions"));
            }
            else
            {
                await folder.Store().LoadAsync();
            }
        }
        finally
        {
            SecretFile.SetMode = real;
        }

        Assert.That(swapped, Is.EqualTo(1));
        AssertMode(target, Readable);
    }

    // ---- what exception texts may say ----

    private const string Marker = "Zq7mArKeR9xPv3";

    private static IEnumerable<TestCaseData> BrokenFiles()
    {
        var files = new (string Name, string Content)[]
        {
            ("wrapped line with =", $"Key=made-up\n{Marker}+/x==\n"),
            ("wrapped line with = in the middle", $"Key=made-up\nab/{Marker}=cd\n"),
            ("wrapped line without =", $"Key=made-up\n{Marker}+/x\n"),
            ("nothing before =", $"={Marker}\n"),
            ("open quote", $"Key=\"{Marker}\n"),
            ("open quote, wrapped with =", $"Key=\"made-up\n{Marker}=\"\n"),
            ("text after quote", $"Key=\"x\" {Marker}\n"),
            ("broken escape", $"Key=\"\\q{Marker}\"\n"),
            ("local options, wrapped in a string", $"SUPPROCOM_LOCAL_OPTIONS={{\"A\":\"made-up\n{Marker}\"}}\n"),
            ("local options, bare value", $"SUPPROCOM_LOCAL_OPTIONS={{\"A\":{Marker}}}\n"),
            ("local options, open", $"SUPPROCOM_LOCAL_OPTIONS={{\"A\":\"{Marker}\"\n"),
            ("after local options", $"SUPPROCOM_LOCAL_OPTIONS={{\"A\":1}}\n{Marker}+=\n"),
            ("same line after local options", $"SUPPROCOM_LOCAL_OPTIONS={{\"A\":1}} {Marker}\n"),
            ("local options not an object", $"SUPPROCOM_LOCAL_OPTIONS={Marker}\n"),
            ("wrapped line that looks like a name, twice", $"Key=made-up\n{Marker}=\n{Marker}=\n"),
            ("wrapped line that looks like a name, open quote", $"Key=made-up\n{Marker}=\"\n"),
            ("JSON, bare value", $"{{\"A\": {Marker}}}"),
            ("JSON, wrapped in a string", $"{{\"A\": \"made-up\n{Marker}=x\"}}"),
            ("JSON, open", $"{{\"A\": \"{Marker}\""),
            ("JSON, provider of the wrong type", $"{{\"SUPPROCOM_SECRET_SOURCE\": [\"{Marker}\"]}}"),
            ("JSON, local options of the wrong type", $"{{\"SUPPROCOM_LOCAL_OPTIONS\": \"{Marker}\"}}"),
            ("source that is no address", $"SUPPROCOM_SECRET_SOURCE={Marker}\n"),
            ("source with a password", $"SUPPROCOM_SECRET_SOURCE=vault://a:{Marker}@host\n"),
            ("source with settings", $"Key={Marker}\nSUPPROCOM_SECRET_SOURCE=vault://host\n")
        };
        foreach ((string name, string content) in files)
            yield return new TestCaseData(content).SetArgDisplayNames(name);
    }

    [TestCaseSource(nameof(BrokenFiles))]
    public async Task NoExceptionTextQuotesALine(string content)
    {
        var errors = new List<Exception>();
        using var folder = new Folder();
        foreach (bool import in new[] { false, true })
        {
            folder.Write(".env", content, OwnerOnly);
            await Catch(() => folder.Store(import: import).LoadAsync());
            folder.Write(".env", content, OwnerOnly);
            await Catch(() => folder.Store(import: import).SetAsync("Other", "made-up"));
            folder.Write(".env", content, OwnerOnly);
            await Catch(() => folder.Store(import: import).SetAsync(Marker + "/:x", "made-up"));
            folder.Write(".env", content, OwnerOnly);
            await Catch(() =>
            {
                new ConfigurationBuilder()
                    .AddSupprocomSecrets(options =>
                    {
                        options.File.Directory = folder.Path;
                        options.File.Import = import ? SecretFileImport.JsonWithCommentsOnce : SecretFileImport.None;
                    })
                    .Build();
                return Task.CompletedTask;
            });
        }

        await Catch(() =>
        {
            SupprocomSecretDocument.Parse(content);
            return Task.CompletedTask;
        });
        await Catch(() => folder.Store().ReplaceDocumentAsync(content));

        Assert.That(errors, Is.Not.Empty);
        foreach (Exception error in errors)
            AssertDoesNotQuote(error);

        async Task Catch(Func<Task> action)
        {
            try
            {
                await action();
            }
            catch (Exception exception)
            {
                errors.Add(exception);
            }
        }
    }

    // A pasted value that wrapped onto a second line, in the eight forms that were tried on 0.1.7.
    [TestCase("Token=made-up-AAAA1111\nBBBB2222secondpart\n")]
    [TestCase("Token=made-up-AAAA1111\nBBBB2222secondpart==\n")]
    [TestCase("Token=\"made-up-AAAA1111\nBBBB2222secondpart\n")]
    [TestCase("Token='made-up-AAAA1111\nBBBB2222secondpart'\n")]
    [TestCase("Token=made-up-AAAA1111\nBBBB/2222+secondpart==\n")]
    [TestCase("Token=made-up-AAAA1111\nBBBB 2222 secondpart\n")]
    [TestCase("Token=made-up-AAAA1111\nsecondpartBBBB2222=\nsecondpartBBBB2222=\n")]
    [TestCase("Token=\"made-up-AAAA1111\"BBBB2222secondpart\n")]
    public async Task AWrappedPastedValueIsNotQuoted(string content)
    {
        using var folder = new Folder();
        folder.Write(".env", content, OwnerOnly);
        try
        {
            await folder.Store(protect: true).LoadAsync();
        }
        catch (SupprocomSecretsException error)
        {
            string text = error.ToString().Replace(folder.Path, "<folder>", StringComparison.Ordinal);
            foreach (string piece in new[] { "AAAA11", "BBBB22", "2222se", "second", "dpart" })
                Assert.That(text, Does.Not.Contain(piece).IgnoreCase);
        }
    }

    [Test]
    public void ADuplicateIsFoundByItsTwoLines()
    {
        var error = Assert.Throws<SupprocomSecretsException>(
            () => SupprocomSecretDocument.Parse("A=1\nName__x=2\n# made-up\nname__X=3\n"))!;

        Assert.That(error.Code, Is.EqualTo("DuplicateDotenvKey"));
        Assert.That(error.Message, Does.Contain("at line 4").And.Contain("at line 2"));
        Assert.That(error.Message, Does.Not.Contain("name").IgnoreCase.And.Not.Contain("__"));
    }

    private static void AssertDoesNotQuote(Exception error)
    {
        var texts = new List<string> { error.ToString() };
        for (Exception? each = error; each is not null; each = each.InnerException)
            texts.Add(each.Message);
        foreach (string text in texts)
        {
            for (int start = 0; start + 6 <= Marker.Length; start++)
            {
                Assert.That(
                    text,
                    Does.Not.Contain(Marker.Substring(start, 6)).IgnoreCase,
                    "A piece of the marker is in an exception text.");
            }
        }
    }

    // ---- helpers ----

    private static string Warning(string path) =>
        $"Supprocom.Secrets: Every account on this machine can read '{path}', and it holds settings in plain text. " +
        $"To close it: chmod o-rwx '{path.Replace("'", "'\\''")}'{Environment.NewLine}";

    private static string NotEncrypted(string path, string reason) =>
        $"Supprocom.Secrets: '{path}' holds settings in plain text and couldn't be encrypted ({reason}). " +
        $"Delete it or move it away.{Environment.NewLine}";

    private static byte[] Open(byte[] envelope)
    {
        Assert.That(envelope[0], Is.EqualTo(1));
        byte[] plain = new byte[envelope.Length - 29];
        using var aes = new AesGcm(Key, 16);
        aes.Decrypt(envelope.AsSpan(1, 12), envelope.AsSpan(13, plain.Length), envelope.AsSpan(envelope.Length - 16), plain);
        return plain;
    }

    [TestCase("file")]
    [TestCase("link")]
    public async Task NothingIsEncryptedWithAStrangersKeyWhereEverybodyCanWrite(string what)
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("The owner of a file is read on Linux.");
        using var folder = new Folder();
        using var elsewhere = new Folder();
        string path = folder.PathOf("app.key");
        string target = what == "link" ? elsewhere.PathOf("real.key") : path;
        // The legacy form, which a read would rewrite as a file of the app's own.
        string content = Convert.ToBase64String(Key);
        File.WriteAllText(target, content);
        SetMode(target, OwnerOnly);
        if (what == "link")
            File.CreateSymbolicLink(path, target);
        SetMode(folder.Path, OpenFolder | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        var linkOwner = FileInstallationKeyStore.LinkOwnerOf;
        var keyOwner = FileInstallationKeyStore.KeyOwnerOf;
        if (what == "link")
            FileInstallationKeyStore.LinkOwnerOf = each => each == path ? 4242u : linkOwner(each);
        else
            FileInstallationKeyStore.KeyOwnerOf = _ => 4242u;
        try
        {
            var store = new FileInstallationKeyStore(path);
            Assert.That(await store.ReadExistingKeyAsync(), Is.EqualTo(Key), "reading goes on");
            var error = Assert.ThrowsAsync<SupprocomSecretsException>(async () => await store.GetOrCreateKeyAsync())!;
            Assert.That(error.Code, Is.EqualTo("KeyOfAnotherAccount"));
            Assert.That(error.Message, Does.Contain(path).And.Contain("belongs to account 4242"));
            Assert.That(File.ReadAllText(target), Is.EqualTo(content));
        }
        finally
        {
            FileInstallationKeyStore.LinkOwnerOf = linkOwner;
            FileInstallationKeyStore.KeyOwnerOf = keyOwner;
        }
    }

    private static void AssumeUnix()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("Unix file modes.");
    }

    private static void AssumeUnprivilegedUnix()
    {
        AssumeUnix();
        if (Environment.IsPrivilegedProcess)
            Assert.Ignore("Root can read and write everything.");
    }

    private static void SetMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, mode);
    }

    private static void AssertMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsWindows())
            Assert.That(File.GetUnixFileMode(path), Is.EqualTo(mode), System.IO.Path.GetFileName(path));
    }

    [DllImport("libc", EntryPoint = "umask")]
    private static extern uint Umask(uint mask);

    /// <summary>Gives the key for the new .env, and fails when the copy needs it.</summary>
    private sealed class OneUseKeyStore : IInstallationKeyStore
    {
        private int _calls;

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) =>
            ++_calls == 1 ? Task.FromResult(Key.ToArray()) : throw new IOException("made-up failure");
    }

    private sealed class SwappingKeyStore : IInstallationKeyStore
    {
        public Action? Meanwhile { get; set; }

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Key.ToArray());

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
        {
            Action? action = Meanwhile;
            Meanwhile = null;
            action?.Invoke();
            return Task.FromResult(Key.ToArray());
        }
    }

    private sealed class BrokenWriter : TextWriter
    {
        public override Encoding Encoding => Encoding.UTF8;

        public override void Write(char value) => throw new IOException("closed");
    }

    /// <summary>A folder that every account can reach, unless a test closes part of it.</summary>
    private sealed class Folder : IDisposable
    {
        public Folder(string prefix = "")
        {
            // A temporary folder of the account's own is closed to others, which would hide the warning.
            string root = System.IO.Path.GetTempPath();
            if (!OperatingSystem.IsWindows())
            {
                for (string? each = System.IO.Path.TrimEndingDirectorySeparator(root); each is not null; each = System.IO.Path.GetDirectoryName(each))
                {
                    if (!File.GetUnixFileMode(each).HasFlag(UnixFileMode.OtherExecute))
                    {
                        root = "/tmp";
                        break;
                    }
                }
            }

            Path = System.IO.Path.Combine(root, prefix + "supprocom-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
            SetMode(Path, OpenFolder);
            File.WriteAllBytes(PathOf("given.key"), Key);
            SetMode(PathOf("given.key"), OwnerOnly);
        }

        public string Path { get; }

        public string PathOf(string name) => System.IO.Path.Combine(Path, name);

        public void Write(string name, string content, UnixFileMode mode)
        {
            File.WriteAllText(PathOf(name), content, new UTF8Encoding(false));
            SetMode(PathOf(name), mode);
        }

        public string[] Copies(string prefix) => Directory.GetFiles(Path, prefix + "*");

        public SupprocomSecretFileOptions Options(
            bool protect = false,
            bool import = false,
            bool recover = false,
            string keyName = "given.key") => new()
        {
            Directory = Path,
            Protection = protect ? SecretFileProtection.InstallationBoundAesGcm : SecretFileProtection.None,
            Import = import ? SecretFileImport.JsonWithCommentsOnce : SecretFileImport.None,
            Recovery = recover ? SecretFileRecovery.QuarantineAndRestoreTemplate : SecretFileRecovery.None,
            InstallationKeyPath = PathOf(keyName)
        };

        public SupprocomSecretFileStore Store(
            bool protect = false,
            bool import = false,
            bool recover = false,
            string keyName = "given.key") => new(Options(protect, import, recover, keyName), "Production");

        public async Task<string> ErrorOutputOf(Func<Task> action)
        {
            TextWriter previous = Console.Error;
            var output = new StringWriter();
            Console.SetError(output);
            try
            {
                await action();
            }
            finally
            {
                Console.SetError(previous);
            }

            // Only the lines about this folder: the writer is the whole process's.
            return string.Concat(output.ToString()
                .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line + Environment.NewLine));
        }

        public void Dispose()
        {
            if (!Directory.Exists(Path))
                return;
            foreach (string folder in Directory.GetDirectories(Path))
                SetMode(folder, OpenFolder);
            Directory.Delete(Path, recursive: true);
        }
    }
}
