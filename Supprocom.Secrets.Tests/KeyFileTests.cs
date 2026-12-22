using NUnit.Framework;

namespace Supprocom.Secrets.Tests;

/// <summary>A new key never replaces another one, and its name is on the disk before it is used.</summary>
public sealed partial class SecurityUpdateTests
{
    // The collision itself lies inside File.Move, between its check and its rename, where no hook reaches. This test
    // covers the new call; the old line is shown by two real processes forced into that order from outside.
    [Test]
    public async Task AKeyThatAnotherProcessPutThereFirstIsReadAndNotReplaced()
    {
        using var folder = new Folder();
        string path = folder.PathOf("shared.key");
        byte[] other = Enumerable.Repeat((byte)7, 32).ToArray();
        FileInstallationKeyStore.NewKeyBeforeInstallHook = target => File.WriteAllBytes(target, other);
        try
        {
            byte[] key = await new FileInstallationKeyStore(path).GetOrCreateKeyAsync();
            Assert.That(key, Is.EqualTo(other));
        }
        finally
        {
            FileInstallationKeyStore.NewKeyBeforeInstallHook = null;
        }

        Assert.That(File.ReadAllBytes(path), Is.EqualTo(other));
        Assert.That(Directory.GetFiles(folder.Path, ".supprocom-*"), Is.Empty);
    }

    [Test]
    public async Task TheKeysFoldersAreOnTheDiskBeforeTheEnvFileIsReplaced([Values] bool madeByAnotherProcess)
    {
        AssumeLinux();
        using var folder = new Folder();
        string first = System.IO.Path.Combine(folder.Path, "new1");
        string second = System.IO.Path.Combine(first, "new2");
        string keyPath = System.IO.Path.Combine(second, "app.key");
        if (madeByAnotherProcess)
        {
            Directory.CreateDirectory(second);
            File.WriteAllBytes(keyPath, Key);
        }

        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        var flushed = new List<string>();
        string[]? atTheReplacement = null;
        FileInstallationKeyStore.FlushHook = (each, error) =>
        {
            if (error == 0)
                flushed.Add(each);
            return error;
        };
        SecretFile.CreatedHook = path =>
        {
            string name = System.IO.Path.GetFileName(path);
            if (!name.StartsWith(".supprocom-key-", StringComparison.Ordinal))
                atTheReplacement ??= [.. flushed];
        };
        try
        {
            var options = folder.Options(protect: true);
            options.InstallationKeyPath = keyPath;
            var store = new SupprocomSecretFileStore(options, "Production");
            await store.LoadAsync();
            Assert.That(atTheReplacement, Is.SupersetOf(new[] { second, first, folder.Path }));

            int after = flushed.Count;
            await store.SetAsync("ApiKey", "made-up-next");
            Assert.That(flushed, Has.Count.EqualTo(after), "A later save doesn't flush again.");
        }
        finally
        {
            FileInstallationKeyStore.FlushHook = null;
            SecretFile.CreatedHook = null;
        }
    }

    [Test]
    public async Task AKeyThatThisCallCreatesIsFlushedAlsoWhenItsPathWasFlushedBefore()
    {
        AssumeLinux();
        using var folder = new Folder();
        string path = folder.PathOf("app.key");
        int flushes = 0;
        FileInstallationKeyStore.FlushHook = (each, error) =>
        {
            if (each == folder.Path)
                flushes++;
            return error;
        };
        try
        {
            var store = new FileInstallationKeyStore(path);
            await store.GetOrCreateKeyAsync();
            File.Delete(path);
            await store.GetOrCreateKeyAsync();
            await store.GetOrCreateKeyAsync();
        }
        finally
        {
            FileInstallationKeyStore.FlushHook = null;
        }

        Assert.That(flushes, Is.EqualTo(2));
    }

    [Test]
    public async Task ALinkedKeyIsReadAndWhatItLeadsToKeepsItsRights([Values] bool everyoneCanRead)
    {
        AssumeUnix();
        using var folder = new Folder();
        using var elsewhere = new Folder();
        UnixFileMode mode = everyoneCanRead ? Readable : OwnerOnly;
        string target = elsewhere.PathOf("real.key");
        File.WriteAllBytes(target, Key);
        SetMode(target, mode);
        string link = folder.PathOf("app.key");
        File.CreateSymbolicLink(link, target);

        byte[] key = [];
        string output = await folder.ErrorOutputOf(
            async () => key = await new FileInstallationKeyStore(link).GetOrCreateKeyAsync());

        Assert.That(key, Is.EqualTo(Key));
        AssertMode(target, mode);
        Assert.That(output, Is.EqualTo(everyoneCanRead
            ? $"Supprocom.Secrets: Every account on this machine can read the key '{link}'. " +
              $"To close it: chmod o-rwx '{link}'{Environment.NewLine}"
            : string.Empty));
    }

    [Test]
    public async Task AKeyFolderThatCannotBeOpenedDoesNotStopTheStart()
    {
        AssumeUnprivilegedUnix();
        using var folder = new Folder();
        string keys = folder.PathOf("keys");
        Directory.CreateDirectory(keys);
        string keyPath = System.IO.Path.Combine(keys, "app.key");
        File.WriteAllBytes(keyPath, Key);
        SetMode(keys, UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        folder.Write(".env", "ApiKey=made-up\n", OwnerOnly);
        var options = folder.Options(protect: true);
        options.InstallationKeyPath = keyPath;

        var values = await new SupprocomSecretFileStore(options, "Production").LoadAsync();

        Assert.That(values["ApiKey"], Is.EqualTo("made-up"));
        Assert.That(File.ReadAllBytes(folder.PathOf(".env"))[0], Is.EqualTo(1));
    }

    [Test]
    public async Task OnlyAnErrorOfTheDiskForTheKeysOwnFolderFails([Values] bool ownFolder)
    {
        AssumeLinux();
        using var folder = new Folder();
        string path = folder.PathOf("app.key");
        string failing = ownFolder ? folder.Path : System.IO.Path.GetDirectoryName(folder.Path)!;
        FileInstallationKeyStore.FlushHook = (each, error) => each == failing ? 5 : error;
        try
        {
            var store = new FileInstallationKeyStore(path);
            if (ownFolder)
            {
                var error = Assert.ThrowsAsync<SupprocomSecretsException>(async () => await store.GetOrCreateKeyAsync())!;
                Assert.That(error.Code, Is.EqualTo("InstallationKeyCreationFailed"));
            }
            else
            {
                Assert.That(await store.GetOrCreateKeyAsync(), Has.Length.EqualTo(32));
            }
        }
        finally
        {
            FileInstallationKeyStore.FlushHook = null;
        }
    }

    private static void AssumeLinux()
    {
        if (!OperatingSystem.IsLinux())
            Assert.Ignore("Folders are flushed on Linux only.");
    }
}
