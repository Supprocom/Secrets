using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NUnit.Framework;
using Supprocom.Secrets;

#pragma warning disable CA1416 // The Unix file modes and Windows ACL APIs are guarded by OperatingSystem checks.

namespace Supprocom.Secrets.Tests;

[TestFixture]
public sealed class SupprocomSecretsTests : AppFixture
{
    [Test]
    public async Task DotenvAndLocalOptionsProjectAtTheConfigurationRoot()
    {
        Write("""
            # ordinary values
            Api__Url=https://example.test/a=b#fragment
            Password = "  secret = # value  "
            SUPPROCOM_LOCAL_OPTIONS={
              // readable installation-local settings
              "Auth": {
                "LocalApiKey": "local-key",
              },
              "Brace": "} // # inside a string",
            }
            """);

        IReadOnlyDictionary<string, string> values = await Store().LoadAsync();

        Assert.That(values["Api:Url"], Is.EqualTo("https://example.test/a=b#fragment"));
        Assert.That(values["Password"], Is.EqualTo("  secret = # value  "));
        Assert.That(values["Auth:LocalApiKey"], Is.EqualTo("local-key"));
        Assert.That(values["Brace"], Is.EqualTo("} // # inside a string"));

        IConfiguration configuration = Start();
        Assert.That(configuration["Auth:LocalApiKey"], Is.EqualTo("local-key"));
        Assert.That(configuration["Api:Url"], Is.EqualTo("https://example.test/a=b#fragment"));
    }

    [Test]
    public async Task MissingActiveFileIsCreatedFromThePortableTemplate()
    {
        Write(".env.template", "Template__Value=from-template\n");

        IReadOnlyDictionary<string, string> values = await Store(Plain()).LoadAsync();

        Assert.That(values["Template:Value"], Is.EqualTo("from-template"));
        Assert.That(File.Exists(Env), Is.True);
        Assert.That(File.ReadAllText(Env), Is.EqualTo("Template__Value=from-template\n"));
    }

    [TestCase("SUPPROCOM_SECRET_SOURCE=failure://vault\nDatabase__Password=must-not-fallback\n", null, false, "ProviderLoadFailed")]
    [TestCase("SUPPROCOM_SECRET_SOURCE=failure://vault/application\n", "Fallback=must-not-load\n", false, "ProviderLoadFailed")]
    [TestCase("SUPPROCOM_SECRET_SOURCE=slow://vault/application\n", null, true, "ProviderTimeout")]
    public void AProviderFailureNeverFallsBackToTheFileAndIsValueFree(string env, string? template, bool slow, string code)
    {
        Write(env);
        if (template is not null)
            Write(".env.template", template);
        SupprocomSecretsOptions options = Options();
        if (slow)
            options.ProviderLoadTimeout = TimeSpan.FromMilliseconds(20);
        var provider = slow
            ? new Provider("slow", async token =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return new Dictionary<string, string>();
            })
            : new Provider("failure", _ => throw new InvalidOperationException("secret-from-provider must not appear in diagnostics"));

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => Start(options, provider))!;

        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.ToString(), Does.Not.Contain("must-not-fallback").And.Not.Contain("secret-from-provider"));
        Assert.That(Files(".unreadable-*"), Is.Empty);
        Assert.That(File.ReadAllText(Env), Does.Contain("SUPPROCOM_SECRET_SOURCE"));
    }

    [Test]
    public void ProcessEnvironmentOverridesTheFileByDefault()
    {
        Write("SUPPROCOM_TEST_PROCESS__Value=file\n");
        Variable("SUPPROCOM_TEST_PROCESS__Value", "process");

        Assert.That(Start()["SUPPROCOM_TEST_PROCESS:Value"], Is.EqualTo("process"));
    }

    [Test]
    public async Task DevelopmentOverlayAndReplacementAreDeterministic()
    {
        Write("Base=base\nShared=base\n");
        Write(".dev.env", "Shared=overlay\nDevOnly=overlay\n");

        IReadOnlyDictionary<string, string> overlay = await Store(Development(".dev.env", SecretFileComposition.Overlay)).LoadAsync();
        Assert.That(overlay["Base"], Is.EqualTo("base"));
        Assert.That(overlay["Shared"], Is.EqualTo("overlay"));

        File.Delete(DevEnv);
        Write(".env.development", "Shared=replacement\nReplacementOnly=yes\n");
        IReadOnlyDictionary<string, string> replacement =
            await Store(Development(".env.development", SecretFileComposition.Replace)).LoadAsync();
        Assert.That(replacement.ContainsKey("Base"), Is.False);
        Assert.That(replacement["Shared"], Is.EqualTo("replacement"));
    }

    [Test]
    public async Task DevelopmentTemplateConventionsAreDiscoveredWithoutOptions()
    {
        Write(".env.template", "Base=base\n");
        Write(".dev.env.template", "Dev=overlay\n");

        IReadOnlyDictionary<string, string> values = await Store(Options(environment: "Development")).LoadAsync();

        Assert.That(values["Base"], Is.EqualTo("base"));
        Assert.That(values["Dev"], Is.EqualTo("overlay"));
        Assert.That(File.Exists(DevEnv), Is.True);
    }

    [Test]
    public void FileCanExplicitlyOverrideAnEarlierEnvironmentSource()
    {
        const string key = "SUPPROCOM_TEST_FILE_WINS";
        Write($"{key}=file\n");
        Variable(key, "process");
        SupprocomSecretsOptions options = Options();
        options.FileOverridesProcessEnvironment = true;

        IConfiguration configuration = new ConfigurationBuilder().AddEnvironmentVariables().AddSupprocomSecrets(options).Build();

        Assert.That(configuration[key], Is.EqualTo("file"));
    }

    [Test]
    public async Task LocalOptionsOverlayAcrossDevelopmentFiles()
    {
        Write("""
            Ordinary=base
            SUPPROCOM_LOCAL_OPTIONS={
              "Auth": { "LocalApiKey": "base", "Tenant": "base" }
            }
            """);
        Write(".dev.env", """
            SUPPROCOM_LOCAL_OPTIONS={
              "Auth": { "LocalApiKey": "development" }
            }
            """);

        IReadOnlyDictionary<string, string> values = await Store(Development(".dev.env", SecretFileComposition.Overlay)).LoadAsync();

        Assert.That(values["Auth:LocalApiKey"], Is.EqualTo("development"));
        Assert.That(values["Auth:Tenant"], Is.EqualTo("base"));
    }

    [TestCase("SUPPROCOM_LOCAL_OPTIONS={\n  \"Secret\": \"do-not-echo\"\n}\nLater=value", "LocalOptionsMustBeFinal")]
    [TestCase("SUPPROCOM_LOCAL_OPTIONS={\n  \"Secret\": \"do-not-echo\",\n", "InvalidLocalOptions")]
    public void LocalOptionsMustBeFinalAndMalformedJsonIsValueFree(string env, string code)
    {
        Write(env);

        SupprocomSecretsException exception = FailureOf(() => Store().LoadAsync());

        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.Message, Does.Not.Contain("do-not-echo"));
    }

    [Test]
    public async Task JsonWithCommentsImportIsOneTimeAndPreservesOriginalBytes()
    {
        byte[] original = Encoding.UTF8.GetBytes("""
            {
              // existing SharpClaw document
              "Api": {
                "Url": "https://example.test",
                "Retries": 3,
                "Enabled": true,
                "Missing": null,
              },
              "Items": ["one", false, 2.50,],
              "EmptyObject": {},
              "EmptyArray": [],
              "SUPPROCOM_LOCAL_OPTIONS": {
                "CertificateAlias": "local",
              },
            }
            """);
        File.WriteAllBytes(Env, original);
        var expected = new Dictionary<string, string>
        {
            ["Api:Url"] = "https://example.test",
            ["Api:Retries"] = "3",
            ["Api:Enabled"] = "true",
            ["Api:Missing"] = "",
            ["Items:0"] = "one",
            ["Items:1"] = "false",
            ["Items:2"] = "2.50",
            ["EmptyObject"] = "",
            ["EmptyArray"] = "",
            ["CertificateAlias"] = "local"
        };

        SupprocomSecretsOptions importing = Plain();
        importing.File.Import = SecretFileImport.JsonWithCommentsOnce;
        importing.FileOverridesProcessEnvironment = true;
        AssertConfigurationProjection(Start(importing), expected);

        IReadOnlyDictionary<string, string> restartedValues = await Store(Plain()).LoadAsync();
        Assert.That(restartedValues.Keys, Is.EquivalentTo(expected.Keys));
        foreach (KeyValuePair<string, string> item in expected)
            Assert.That(restartedValues[item.Key], Is.EqualTo(item.Value), item.Key);

        SupprocomSecretsOptions restarting = Plain();
        restarting.FileOverridesProcessEnvironment = true;
        AssertConfigurationProjection(Start(restarting), expected);

        string[] preserved = Files(".pre-supprocom-import-*");
        Assert.That(preserved, Has.Length.EqualTo(1));
        Assert.That(File.ReadAllBytes(preserved[0]), Is.EqualTo(original));
        Assert.That(File.ReadAllText(Env), Does.Not.StartWith("{"));
        Assert.That(Files(".pre-supprocom-import-*"), Has.Length.EqualTo(1));
    }

    [TestCase("{\"A\":1,\"a\":null}")]
    [TestCase("{\"A\":null,\"a\":1}")]
    [TestCase("{\"A\":1,\"a\":{}}")]
    [TestCase("{\"A\":{},\"a\":1}")]
    [TestCase("{\"Parent\":{\"Value\":1},\"parent\":{\"value\":null}}")]
    [TestCase("{\"Parent\":{\"Value\":null},\"PARENT\":{\"VALUE\":1}}")]
    public void JsonImportRejectsCaseInsensitiveValueAndEmptyPathCollisions(string json)
    {
        byte[] original = Encoding.UTF8.GetBytes(json);
        File.WriteAllBytes(Env, original);
        SupprocomSecretsOptions options = Options();
        options.File.Import = SecretFileImport.JsonWithCommentsOnce;

        Assert.That(CodeOf(() => Store(options).LoadAsync()), Is.EqualTo("FlatteningCollision"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".pre-supprocom-import-*"), Is.Empty);
    }

    [Test]
    public async Task ReadAndReplaceDocumentUseTheCompleteDocumentContract()
    {
        Write("Api__Url=https://before.test\nSUPPROCOM_LOCAL_OPTIONS={\n  \"Tenant\": \"before\"\n}\n");
        SupprocomSecretFileStore store = Store(Plain());

        Assert.That(await store.ReadDocumentAsync(), Is.EqualTo("Api__Url=https://before.test\nTenant=\"before\"\n"));
        await store.ReplaceDocumentAsync("Api__Url=https://after.test\nSUPPROCOM_LOCAL_OPTIONS={\n  \"Tenant\": \"after\"\n}\n");
        Assert.That(await store.ReadDocumentAsync(), Is.EqualTo("Api__Url=https://after.test\nTenant=\"after\"\n"));

        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values["Api:Url"], Is.EqualTo("https://after.test"));
        Assert.That(values["Tenant"], Is.EqualTo("after"));
    }

    [Test]
    public async Task AtomicDocumentUpdateUsesNormalizedSnapshotAndPreservesUnrelatedSettings()
    {
        Write("Unrelated=keep\nExternalModules__0__Path=/existing/module\nExternalModules__0__Enabled=true\n");
        SupprocomSecretFileStore store = Store();
        int callbackCount = 0;

        await store.UpdateDocumentAsync(snapshot =>
        {
            callbackCount++;
            Assert.That(snapshot.Select(setting => setting.Key), Does.Contain("ExternalModules:0:Path"));
            int index = 0;
            while (snapshot.Any(setting => setting.Key.Equals($"ExternalModules:{index}:Path", StringComparison.OrdinalIgnoreCase)))
                index++;

            return [.. snapshot, new($"ExternalModules:{index}:Path", "/canonical/module"), new($"ExternalModules:{index}:Enabled", "false")];
        });

        Assert.That(callbackCount, Is.EqualTo(1));
        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values["Unrelated"], Is.EqualTo("keep"));
        Assert.That(values["ExternalModules:0:Path"], Is.EqualTo("/existing/module"));
        Assert.That(values["ExternalModules:1:Path"], Is.EqualTo("/canonical/module"));
        Assert.That(values["ExternalModules:1:Enabled"], Is.EqualTo("false"));
    }

    [Test]
    public async Task AtomicDocumentUpdateCreatesMissingActiveFromTemplate()
    {
        Write(".env.template", "Template__Value=from-template\n");
        SupprocomSecretFileStore store = Store();

        await store.UpdateDocumentAsync(snapshot =>
        {
            Assert.That(snapshot.Select(setting => setting.Key), Is.EqualTo(new[] { "Template:Value" }));
            return [.. snapshot, new("Added", "after-template")];
        });

        Assert.That(File.Exists(Env), Is.True);
        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values["Template:Value"], Is.EqualTo("from-template"));
        Assert.That(values["Added"], Is.EqualTo("after-template"));
    }

    [Test]
    public async Task AtomicDocumentUpdateCreatesMissingActiveWithoutTemplate()
    {
        SupprocomSecretFileStore store = Store();
        IReadOnlyList<SupprocomSecretSetting>? received = null;

        await store.UpdateDocumentAsync(snapshot =>
        {
            received = snapshot;
            return [new("Created", "yes")];
        });

        Assert.That(received, Is.Not.Null);
        Assert.That(received!, Is.Empty);
        Assert.That((await store.LoadAsync())["Created"], Is.EqualTo("yes"));
    }

    [Test]
    public async Task AtomicDocumentUpdateProtectsAndSurvivesRestart()
    {
        File.WriteAllBytes(KeyPath, Key);
        Write("Unrelated=keep\n");
        SupprocomSecretFileStore store = Store(Bound());

        await store.UpdateDocumentAsync(snapshot =>
            [.. snapshot, new("ExternalModules:0:Path", "/canonical/module"), new("ExternalModules:0:Enabled", "false")]);

        Assert.That(await store.GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));
        Assert.That((await store.LoadAsync())["ExternalModules:0:Enabled"], Is.EqualTo("false"));

        SupprocomSecretFileStore restarted = Store(Bound());
        Assert.That(await restarted.GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));
        IReadOnlyDictionary<string, string> values = await restarted.LoadAsync();
        Assert.That(values["Unrelated"], Is.EqualTo("keep"));
        Assert.That(values["ExternalModules:0:Path"], Is.EqualTo("/canonical/module"));
    }

    [TestCase("Throws", "InvalidOperationException")]
    [TestCase("Null", "DocumentUpdateResultMissing")]
    [TestCase("Bad Key", "InvalidDotenvKey")]
    [TestCase("Invalid Key", "InvalidDotenvKey")]
    [TestCase("Duplicate", "DuplicateDotenvKey")]
    [TestCase("SUPPROCOM_SECRET_SOURCE", "DetachedStructuredEditingUnsupported")]
    [TestCase("Cancel", "OperationCanceledException")]
    public void AFailedDocumentUpdateKeepsTheBytesAndRights(string failure, string expected)
    {
        File.WriteAllBytes(KeyPath, Key);
        foreach (SecretFileProtection? protection in new SecretFileProtection?[]
                     { null, SecretFileProtection.None, SecretFileProtection.InstallationBoundAesGcm })
        {
            File.WriteAllBytes(Env, protection == SecretFileProtection.InstallationBoundAesGcm
                ? SecretFileProtectionCodec.Encrypt("A=before\n", Key)
                : "A=before\n"u8.ToArray());
            Action assertUntouched = RestrictedEnv();
            SupprocomSecretsOptions options = Options(protection);
            options.File.InstallationKeyPath = KeyPath;
            using var cancellation = new CancellationTokenSource();
            int callbackCount = 0;

            Exception exception = Assert.CatchAsync(() => Store(options).UpdateDocumentAsync(
                snapshot =>
                {
                    callbackCount++;
                    if (failure == "Cancel")
                        cancellation.Cancel();
                    return failure switch
                    {
                        "Throws" => throw new InvalidOperationException("callback failure"),
                        "Null" => null!,
                        "Bad Key" or "Invalid Key" => [new(failure, "value")],
                        "Duplicate" => [new("A", "one"), new("a", "two")],
                        "SUPPROCOM_SECRET_SOURCE" => [new(failure, "fixture://provider")],
                        _ => snapshot
                    };
                },
                cancellation.Token))!;

            Assert.That((exception as SupprocomSecretsException)?.Code ?? exception.GetType().Name, Is.EqualTo(expected));
            Assert.That(callbackCount, Is.EqualTo(1));
            assertUntouched();
        }
    }

    [TestCase(false)]
    [TestCase(true)]
    public void AKeyThatIsGoneAtTheWriteKeepsTheBytesAndRights(bool protectedInput)
    {
        byte[] original = protectedInput ? SecretFileProtectionCodec.Encrypt("A=before\n", Key) : "A=before\n"u8.ToArray();
        File.WriteAllBytes(Env, original);
        Action assertUntouched = RestrictedEnv();
        int callbackCount = 0;

        string code = CodeOf(() => Store(Bound(new FailOnFirstWriteKeyStore())).UpdateDocumentAsync(snapshot =>
        {
            callbackCount++;
            return [.. snapshot, new("After", "must-not-commit")];
        }));

        Assert.That(code, Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(callbackCount, Is.EqualTo(1));
        if (protectedInput)
            Assert.That(SecretFileProtectionCodec.Decrypt(original, Key, Env), Does.Not.Contain("After"));
        assertUntouched();
    }

    [Test]
    public void AtomicDocumentUpdateCallbackFailureDoesNotCreateMissingActiveFile()
    {
        int callbackCount = 0;

        Assert.ThrowsAsync<InvalidOperationException>(() => Store().UpdateDocumentAsync(_ =>
        {
            callbackCount++;
            throw new InvalidOperationException("missing callback failure");
        }));

        Assert.That(callbackCount, Is.EqualTo(1));
        Assert.That(File.Exists(Env), Is.False);
        Assert.That(Files(".supprocom-*.tmp"), Is.Empty);
    }

    [TestCase("Set", "A=one\n", "A=one FromUpdate=one FromSet=two")]
    [TestCase("Delete", "DeleteMe=present\n", "FromUpdate=one")]
    [TestCase("Replace", "A=one\n", "Replacement=after")]
    [TestCase("Update", "A=one\n", "A=one FromUpdate=one Second=two")]
    public async Task AtomicUpdateSerializesWith(string competing, string initial, string expected)
    {
        Write(initial);
        SupprocomSecretFileStore store = Store();
        var entered = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool secondSawFirst = false;
        Task first = Task.Run(() => store.UpdateDocumentAsync(snapshot =>
        {
            entered.TrySetResult(null);
            release.Task.GetAwaiter().GetResult();
            return [.. snapshot, new("FromUpdate", "one")];
        }));
        Task? second = null;

        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            second = competing switch
            {
                "Set" => store.SetAsync("FromSet", "two"),
                "Delete" => store.DeleteAsync("DeleteMe"),
                "Replace" => store.ReplaceDocumentAsync("Replacement=after\n"),
                _ => store.UpdateDocumentAsync(snapshot =>
                {
                    secondSawFirst = snapshot.Any(setting => setting.Key.Equals("FromUpdate", StringComparison.OrdinalIgnoreCase));
                    return [.. snapshot, new("Second", "two")];
                })
            };
            Assert.That(await Task.WhenAny(second, Task.Delay(100)), Is.Not.SameAs(second));
        }
        finally
        {
            release.TrySetResult(null);
        }

        await first;
        await second;

        Assert.That(secondSawFirst, Is.EqualTo(competing == "Update"));
        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values.Select(value => $"{value.Key}={value.Value}"), Is.EquivalentTo(expected.Split(' ')));
    }

    [Test]
    public async Task ProtectionManagerReportsUnprotectsAndAllowsNormalReprotection()
    {
        WriteEnvelope(Key);
        SupprocomSecretsOptions options = Bound(import: SecretFileImport.JsonWithCommentsOnce);
        SupprocomSecretFileStore manager = Store(options);

        Assert.That(await manager.GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));
        await manager.UnprotectAsync();
        Assert.That(await manager.GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Plaintext));
        string plaintext = File.ReadAllText(Env);
        Assert.That(plaintext, Does.Contain("https://sharpclaw.example.test"));
        Assert.That(plaintext, Does.Not.Contain("secret"));

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();
        Assert.That(values["Api:Endpoint"], Is.EqualTo("https://sharpclaw.example.test"));
        Assert.That(await Store(options).GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));

        IReadOnlyDictionary<string, string> restarted = await Store(options).LoadAsync();
        Assert.That(restarted["Install:CertificateAlias"], Is.EqualTo("legacy-windows"));
    }

    [Test]
    public async Task ProtectionStateDoesNotReadOrCreateAnInstallationKey()
    {
        string keyPath = InApp(".missing.key");
        WriteEnvelope(null);
        var keyStore = new ThrowingKeyAccessStore();

        Assert.That(await Store(Bound(keyStore, keyPath)).GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));
        Assert.That(keyStore.GetOrCreateCalls, Is.EqualTo(0));
        Assert.That(keyStore.ReadExistingCalls, Is.EqualTo(0));
        Assert.That(File.Exists(keyPath), Is.False);
    }

    [Test]
    public void ProtectionManagerWrongValidLengthKeyLeavesCiphertextUntouched()
    {
        byte[] original = WriteEnvelope(Enumerable.Range(33, 32).Select(value => (byte)value).ToArray());

        SupprocomSecretsException exception = FailureOf(() => Store(Bound()).UnprotectAsync());

        Assert.That(exception.Code, Is.EqualTo("ProtectedDocumentAuthentication"));
        Assert.That(exception.Message, Does.Not.Contain("AQID"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".supprocom-*.tmp"), Is.Empty);
    }

    [TestCase(null, SecretFileProtection.InstallationBoundAesGcm, "ProtectionFileMissing")]
    [TestCase("A=plaintext\n", SecretFileProtection.InstallationBoundAesGcm, "ProtectionFileAlreadyPlaintext")]
    [TestCase("A=plaintext\n", SecretFileProtection.None, "ProtectionConfigurationMismatch")]
    [TestCase("\u0001\u0002\u0003", SecretFileProtection.InstallationBoundAesGcm, "InvalidProtectedDocument")]
    public async Task ProtectionManagerRejectsExplicitInvalidStatesWithoutChangingActiveBytes(
        string? content, SecretFileProtection protection, string code)
    {
        if (content is not null)
            Write(content);
        SupprocomSecretsOptions options = Options(protection);
        options.File.InstallationKeyPath = InApp("key");
        SupprocomSecretFileStore store = Store(options);

        Assert.That(CodeOf(() => store.UnprotectAsync()), Is.EqualTo(code));

        if (content is null)
        {
            Assert.That(await store.GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Missing));
            return;
        }

        if (code == "InvalidProtectedDocument")
            Assert.That(CodeOf(() => store.GetStateAsync()), Is.EqualTo(code));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(Encoding.UTF8.GetBytes(content)));
    }

    [TestCase(false, "InstallationKeyUnavailable")]
    [TestCase(true, "InvalidInstallationKey")]
    public void ProtectionManagerRejectsUnavailableOrInvalidKeysWithoutRegeneration(bool invalid, string code)
    {
        byte[] original = WriteEnvelope(invalid ? [1, 2, 3] : null);

        Assert.That(CodeOf(() => Store(Bound()).UnprotectAsync()), Is.EqualTo(code));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(File.Exists(KeyPath), Is.EqualTo(invalid));
    }

    [TestCase(false)]
    [TestCase(true)]
    public void AFailedOrCancelledUnprotectLeavesCiphertextAndNoTemporaryFile(bool cancel)
    {
        byte[] original = WriteEnvelope(Key);
        using var cancellation = new CancellationTokenSource();
        SecretFileRuntime.UnprotectBeforeInstallHook = _ =>
        {
            if (!cancel)
                return Task.FromException(new IOException("injected protection-management write failure"));
            cancellation.Cancel();
            return Task.CompletedTask;
        };

        if (cancel)
        {
            Assert.ThrowsAsync<OperationCanceledException>(() => Store(Bound()).UnprotectAsync(cancellation.Token));
        }
        else
        {
            SupprocomSecretsException exception = FailureOf(() => Store(Bound()).UnprotectAsync());
            Assert.That(exception.Code, Is.EqualTo("ProtectionUnprotectWriteFailed"));
            Assert.That(exception.Message, Does.Not.Contain("injected"));
        }

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".supprocom-*.tmp"), Is.Empty);
    }

    [Test]
    public async Task ProtectionManagerSerializesAgainstConcurrentDocumentReplacement()
    {
        WriteEnvelope(Key);
        var entered = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<object?>(TaskCreationOptions.RunContinuationsAsynchronously);
        SecretFileRuntime.UnprotectBeforeInstallHook = async token =>
        {
            entered.TrySetResult(null);
            await release.Task.WaitAsync(token);
        };
        SupprocomSecretFileStore store = Store(Bound());
        Task unprotect = store.UnprotectAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task replace = store.ReplaceDocumentAsync("Replacement=yes\n");
        await Task.Delay(50);
        Assert.That(replace.IsCompleted, Is.False);
        release.TrySetResult(null);
        await Task.WhenAll(unprotect, replace);
        SecretFileRuntime.UnprotectBeforeInstallHook = null;

        IReadOnlyDictionary<string, string> values = await Store(Bound()).LoadAsync();
        Assert.That(values["Replacement"], Is.EqualTo("yes"));
        Assert.That(await Store(Bound()).GetStateAsync(), Is.EqualTo(SecretFileProtectionState.Protected));
    }

    [TestCase(false)]
    [TestCase(true)]
    public void FailedImportPreservationLeavesActiveBytesAndNoPartialSibling(bool cancel)
    {
        byte[] original = Encoding.UTF8.GetBytes("{\"Value\":\"preserve-me\"}\n");
        File.WriteAllBytes(Env, original);
        SupprocomSecretsOptions options = Options();
        options.File.Import = SecretFileImport.JsonWithCommentsOnce;
        SecretFileRuntime.ImportPreservationBeforeInstallHook = cancel
            ? static token => Task.FromException(new OperationCanceledException("injected preservation cancellation", token))
            : static _ => Task.FromException(new IOException("injected preservation failure"));

        if (cancel)
            Assert.ThrowsAsync<OperationCanceledException>(() => Store(options).LoadAsync());
        else
            Assert.That(CodeOf(() => Store(options).LoadAsync()), Is.EqualTo("ImportPreservationFailed"));

        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".pre-supprocom-import-*"), Is.Empty);
    }

    [Test]
    public void EveryStoreOperationHonorsCallerCancellation()
    {
        Write("A=value\n");
        SupprocomSecretFileStore store = Store();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Assert.ThrowsAsync<OperationCanceledException>(() => store.LoadAsync(cancellation.Token));
        Assert.ThrowsAsync<OperationCanceledException>(() => store.SetAsync("A", "new", cancellation.Token));
        Assert.ThrowsAsync<OperationCanceledException>(() => store.DeleteAsync("A", cancellation.Token));
        Assert.ThrowsAsync<OperationCanceledException>(() => store.ReadDocumentAsync(cancellation.Token));
        Assert.ThrowsAsync<OperationCanceledException>(() => store.ReplaceDocumentAsync("A=replaced\n", cancellation.Token));
    }

    [Test]
    public void MalformedDocumentsAndFailedReadsDoNotChangeTheActiveFile()
    {
        byte[] original = Encoding.UTF8.GetBytes("not-a-valid-assignment\n");
        File.WriteAllBytes(Env, original);
        SupprocomSecretFileStore store = Store();

        Assert.That(CodeOf(() => store.LoadAsync()), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(CodeOf(() => store.ReadDocumentAsync()), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(CodeOf(() => store.SetAsync("A", "new")), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(CodeOf(() => store.DeleteAsync("A")), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));

        Assert.That(CodeOf(() => store.ReplaceDocumentAsync("not-a-valid-assignment\n")), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(CodeOf(() => store.ReplaceDocumentAsync("SUPPROCOM_SECRET_SOURCE=env://\n")), Is.EqualTo("UnnecessaryEnvSource"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));

        byte[] protectedOriginal = Encoding.UTF8.GetBytes("A=protected\n");
        File.WriteAllBytes(Env, protectedOriginal);
        SupprocomSecretFileStore protectedStore = Store(Bound(new FailingKeyStore()));
        Assert.That(CodeOf(() => protectedStore.LoadAsync()), Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(CodeOf(() => protectedStore.ReadDocumentAsync()), Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(protectedOriginal));
    }

    [Test]
    public void LocalOptionsBindThroughOrdinaryOptionsWithoutPerKeyRegistration()
    {
        Write("""
            Auth__LocalApiKey=portable
            SUPPROCOM_LOCAL_OPTIONS={
              "Auth": {
                "LocalApiKey": "installation-local",
                "Tenant": "development"
              }
            }
            """);

        using ServiceProvider services = new ServiceCollection()
            .AddOptions<AuthOptions>()
            .Bind(Start().GetSection("Auth"))
            .Services
            .BuildServiceProvider();

        AuthOptions bound = services.GetRequiredService<IOptions<AuthOptions>>().Value;
        Assert.That(bound.LocalApiKey, Is.EqualTo("installation-local"));
        Assert.That(bound.Tenant, Is.EqualTo("development"));
    }

    [Test]
    public async Task AnOldBlockBecomesOrdinaryLines()
    {
        Write("""
            # comment
            Ordinary=value
            SUPPROCOM_LOCAL_OPTIONS={
              "Enabled": true,
              "Missing": null,
              "Nested": { "Value": "before", },
              "Hosts": ["a", "b"],
            }
            """);

        await Store(Plain()).SetAsync("nested:value", "after");

        Assert.That(
            File.ReadAllText(Env),
            Is.EqualTo("# comment\nOrdinary=value\nEnabled=\"true\"\nMissing=\"\"\nNested__Value=\"after\"\nHosts__0=\"a\"\nHosts__1=\"b\"\n"));
    }

    [Test]
    public async Task ConcurrentMutationsDoNotLoseACommit()
    {
        Write("A=zero\n");
        SupprocomSecretFileStore first = Store();

        await Task.WhenAll(first.SetAsync("A", "one"), Store().SetAsync("B", "two"));

        IReadOnlyDictionary<string, string> values = await first.LoadAsync();
        Assert.That(values["A"], Is.EqualTo("one"));
        Assert.That(values["B"], Is.EqualTo("two"));
    }

    [TestCase(false)]
    [TestCase(true)]
    public async Task ReplaceIsSerializedWithSetDeleteAndProtection(bool delete)
    {
        Write("A=old\nC=kept\n");
        var keyStore = new BlockingInstallationKeyStore();
        SupprocomSecretsOptions options = Bound(keyStore);
        SupprocomSecretFileStore mutator = Store(options);

        await AssertSecondWaitsAsync(
            keyStore,
            () => delete ? mutator.DeleteAsync("A") : mutator.SetAsync("B", "from-mutation"),
            () => Store(options).ReplaceDocumentAsync("A=from-replace\n"));

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();
        Assert.That(values["A"], Is.EqualTo("from-replace"));
        Assert.That(values.ContainsKey("B"), Is.False);
    }

    [Test]
    public async Task MutationIsSerializedWithOneTimeImport()
    {
        Write("{\"Imported\":\"value\"}\n");
        var keyStore = new BlockingInstallationKeyStore();
        SupprocomSecretsOptions options = Bound(keyStore, import: SecretFileImport.JsonWithCommentsOnce);

        await AssertSecondWaitsAsync(keyStore, () => Store(options).LoadAsync(), () => Store(options).SetAsync("After", "mutation"));

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();
        Assert.That(values["Imported"], Is.EqualTo("value"));
        Assert.That(values["After"], Is.EqualTo("mutation"));
    }

    [Test]
    public async Task MutationIsSerializedWithQuarantineRecovery()
    {
        Write("not-a-valid-assignment\n");
        Write(".env.template", "Recovered=value\n");
        var keyStore = new BlockingInstallationKeyStore();
        SupprocomSecretsOptions options = Bound(keyStore, recovery: SecretFileRecovery.QuarantineAndRestoreTemplate);

        await AssertSecondWaitsAsync(keyStore, () => Store(options).LoadAsync(), () => Store(options).SetAsync("After", "mutation"));

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();
        Assert.That(values["Recovered"], Is.EqualTo("value"));
        Assert.That(values["After"], Is.EqualTo("mutation"));
        Assert.That(Files(".unreadable-*"), Has.Length.EqualTo(1));
    }

    [Test]
    public void InvalidSourceReplacementLeavesActiveBytesUntouched()
    {
        byte[] original = Encoding.UTF8.GetBytes("Existing=unchanged\n");
        File.WriteAllBytes(Env, original);

        Assert.That(CodeOf(() => Store().ReplaceDocumentAsync("SUPPROCOM_SECRET_SOURCE=env://\n")), Is.EqualTo("UnnecessaryEnvSource"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
    }

    [Test]
    public void InvalidTemplateAndImportLeaveActiveStateUntouched()
    {
        Write(".env.template", "SUPPROCOM_SECRET_SOURCE=env://\n");
        Assert.That(CodeOf(() => Store().LoadAsync()), Is.EqualTo("UnnecessaryEnvSource"));
        Assert.That(File.Exists(Env), Is.False);

        File.Delete(InApp(".env.template"));
        byte[] original = Encoding.UTF8.GetBytes("{\"SUPPROCOM_SECRET_SOURCE\":\"env://\"}");
        File.WriteAllBytes(Env, original);
        SupprocomSecretsOptions options = Options();
        options.File.Import = SecretFileImport.JsonWithCommentsOnce;

        Assert.That(CodeOf(() => Store(options).LoadAsync()), Is.EqualTo("UnnecessaryEnvSource"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".pre-supprocom-import-*"), Is.Empty);
    }

    [Test]
    public async Task ProtectedReadsAndMutationsUseCiphertextAndAtomicReplacement()
    {
        Write("ApiKey=initial\n");
        SupprocomSecretFileStore store = Store(Bound());

        Assert.That((await store.LoadAsync())["ApiKey"], Is.EqualTo("initial"));
        string protectedText = Encoding.UTF8.GetString(File.ReadAllBytes(Env));
        Assert.That(protectedText, Does.StartWith("ApiKey=\"encrypted:v1:"));
        Assert.That(protectedText, Does.Not.Contain("initial"));

        await store.SetAsync("ApiKey", "updated");
        await store.SetAsync("Another", "value");
        await store.DeleteAsync("Another");
        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values["ApiKey"], Is.EqualTo("updated"));
        Assert.That(values.ContainsKey("Another"), Is.False);
    }

    [Test]
    public async Task RecoveryQuarantinesUnreadableActiveAndRestoresTemplate()
    {
        byte[] unreadable = Encoding.UTF8.GetBytes("not-an-assignment\n");
        File.WriteAllBytes(Env, unreadable);
        Write(".env.template", "Recovered=yes\n");
        SupprocomSecretsOptions options = Plain();
        options.File.Recovery = SecretFileRecovery.QuarantineAndRestoreTemplate;

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();

        Assert.That(values["Recovered"], Is.EqualTo("yes"));
        string[] quarantined = Files(".unreadable-*");
        Assert.That(quarantined, Has.Length.EqualTo(1));
        Assert.That(File.ReadAllBytes(quarantined[0]), Is.EqualTo(unreadable));
        Assert.That(File.ReadAllText(InApp(".env.template")), Is.EqualTo("Recovered=yes\n"));
    }

    [Test]
    public void RecoveryPreparesBeforeQuarantineWhenReplacementCannotBeProtected()
    {
        byte[] original = Encoding.UTF8.GetBytes("not-an-assignment\n");
        File.WriteAllBytes(Env, original);
        Write(".env.template", "Recovered=yes\n");
        SupprocomSecretsOptions options = Bound(new FailingKeyStore(), recovery: SecretFileRecovery.QuarantineAndRestoreTemplate);

        Assert.That(CodeOf(() => Store(options).LoadAsync()), Is.EqualTo("InstallationKeyUnavailable"));
        Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        Assert.That(Files(".unreadable-*"), Is.Empty);
    }

    [Test]
    public void InstallationKeyCreationCancellationLeavesNoFinalOrTemporaryKey()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Assert.ThrowsAsync<OperationCanceledException>(() => new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync(cancellation.Token));

        Assert.That(File.Exists(KeyPath), Is.False);
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
    }

    [Test]
    public void InstallationKeyDirectoryFailureDoesNotCreateAStrandedKey()
    {
        string parent = InApp("not-a-directory");
        File.WriteAllText(parent, "occupied");

        Assert.That(
            CodeOf(() => new FileInstallationKeyStore(Path.Combine(parent, "installation.key")).GetOrCreateKeyAsync()),
            Is.EqualTo("InstallationKeyCreationFailed"));
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
    }

    [TestCase("\0\0\0\0\0")] // truncated
    [TestCase("not-base64\n")]
    [TestCase("AQIDBAUG BwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=")] // ambiguous: a space inside
    [TestCase("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")] // 31 bytes
    public void AnInstallationKeyThatIsNoKeyIsRejectedAndRemainsUntouched(string content)
    {
        byte[] original = Encoding.UTF8.GetBytes(content);
        File.WriteAllBytes(KeyPath, original);

        SupprocomSecretsException exception = FailureOf(() => new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync());

        Assert.That(exception.Code, Is.EqualTo("InvalidInstallationKey"));
        Assert.That(exception.Message.Contains(content.Trim(), StringComparison.Ordinal), Is.False);
        Assert.That(File.ReadAllBytes(KeyPath), Is.EqualTo(original));
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
    }

    [Test]
    public async Task ExistingBase64InstallationKeyMigratesToCanonicalRawBytes()
    {
        File.WriteAllText(KeyPath, $" \t{FixtureKeyBase64} \r\n");

        byte[] actual = await new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync();

        Assert.That(actual, Is.EqualTo(Key));
        Assert.That(File.ReadAllBytes(KeyPath), Is.EqualTo(Key));
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
        Assert.That(await new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync(), Is.EqualTo(Key));
    }

    [Test]
    public async Task FailedLegacyKeyMigrationLeavesTheLegacyFileAndCleansItsTemporaryFile()
    {
        File.WriteAllText(KeyPath, FixtureKeyBase64);
        byte[] original = File.ReadAllBytes(KeyPath);
        FileInstallationKeyStore.LegacyKeyMigrationBeforeInstallHook =
            static _ => Task.FromException(new OperationCanceledException("test cancellation"));

        Assert.ThrowsAsync<OperationCanceledException>(() => new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync());
        FileInstallationKeyStore.LegacyKeyMigrationBeforeInstallHook = null;

        Assert.That(File.ReadAllBytes(KeyPath), Is.EqualTo(original));
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
        Assert.That(await new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync(), Is.EqualTo(Key));
        Assert.That(File.ReadAllBytes(KeyPath), Is.EqualTo(Key));
    }

    [TestCase(true, 8)]
    [TestCase(false, 2)]
    public async Task ConcurrentInstallationKeyUsersConvergeOnOneCompleteRawKey(bool legacy, int users)
    {
        if (legacy)
            File.WriteAllText(KeyPath, $"{FixtureKeyBase64}\n");

        byte[][] keys = await Task.WhenAll(
            Enumerable.Range(0, users).Select(_ => new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync()).ToArray());

        byte[] written = File.ReadAllBytes(KeyPath);
        Assert.That(written, Has.Length.EqualTo(32));
        if (legacy)
            Assert.That(written, Is.EqualTo(Key));
        Assert.That(keys, Has.All.EqualTo(written));
        Assert.That(Files(".supprocom-key-*.tmp"), Is.Empty);
    }

    [Test]
    public async Task UnprotectPreservesRestrictiveRights()
    {
        WriteEnvelope(Key);
        Restrict(Env);
        string before = Rights(Env);

        await Store(Bound()).UnprotectAsync();

        Assert.That(Rights(Env), Is.EqualTo(before));
        if (OperatingSystem.IsWindows())
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            Assert.That(HasRuleFor(Env, identity.User!), Is.True);
            Assert.That(HasRuleFor(Env, Everyone), Is.False);
        }
        else
        {
            Assert.That(File.GetUnixFileMode(Env), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
        }
    }

    [Test]
    public async Task LegacyKeyMigrationReappliesRestrictiveUnixPermissions()
    {
        if (OperatingSystem.IsWindows())
            Assert.Ignore("The installation-key mode contract is Unix-specific.");

        File.WriteAllText(KeyPath, FixtureKeyBase64);
        File.SetUnixFileMode(KeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);

        _ = await new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync();

        Assert.That(File.GetUnixFileMode(KeyPath), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
    }

    [TestCase(false)]
    [TestCase(true)]
    public async Task AWindowsKeyThatOthersCanReadIsClosedToThem(bool legacy)
    {
        if (!OperatingSystem.IsWindows())
            Assert.Ignore("The installation-key DACL contract is Windows-specific.");

        if (legacy)
            File.WriteAllText(KeyPath, FixtureKeyBase64);
        else
            File.WriteAllBytes(KeyPath, Key);
        Restrict(KeyPath);
        var file = new FileInfo(KeyPath);
        FileSecurity rules = file.GetAccessControl();
        rules.AddAccessRule(new FileSystemAccessRule(Everyone, FileSystemRights.Read, AccessControlType.Allow));
        file.SetAccessControl(rules);

        Assert.That(await new FileInstallationKeyStore(KeyPath).GetOrCreateKeyAsync(), Is.EqualTo(Key));
        Assert.That(File.ReadAllBytes(KeyPath), Is.EqualTo(Key));
        Assert.That(HasRuleFor(KeyPath, Everyone), Is.False);
    }

    [Test]
    public async Task ManifestDiscoveryUsesOnlyTheDeclaredProviderType()
    {
        string manifest = WriteManifest("manifest", typeof(ManifestProvider));

        ISecretStoreProvider? provider = LoadProvider(manifest, "manifest");

        Assert.That(provider, Is.TypeOf<ManifestProvider>());
        ISecretStore store = await provider!.OpenAsync(new Uri("manifest://vault/application"));
        IReadOnlyDictionary<string, string> values = await store.LoadAsync();
        Assert.That(values["Manifest:Value"], Is.EqualTo("from-manifest"));
    }

    [Test]
    public void AnotherObjectUnderTheProvidersPropertyIsAnError()
    {
        var builder = new ConfigurationBuilder();
        builder.Properties["Supprocom.Secrets.ManualProviders"] = "another object";

        Assert.Throws<InvalidOperationException>(() => builder.AddSupprocomSecretsProvider(FixtureProvider()));
        Assert.Throws<InvalidOperationException>(() => builder.AddSupprocomSecrets().Build());
    }

    [TestCase("[]", "InvalidProviderManifest")]
    [TestCase("{\"version\":999999999999,\"providers\":[]}", "InvalidProviderManifest")]
    [TestCase("{\"version\":1.5,\"providers\":[]}", "InvalidProviderManifest")]
    public void MalformedProviderManifestHasPreciseValueFreeDiagnostics(string manifestText, string code)
    {
        string manifest = InApp("supprocom-secrets.providers.json");
        File.WriteAllText(manifest, manifestText);

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => LoadProvider(manifest, "manifest"))!;

        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.ToString(), Does.Not.Contain("secret-value"));
    }

    [Test]
    public void ProviderWithoutParameterlessConstructorHasPreciseDiagnostic()
    {
        string manifest = WriteManifest("ctor", typeof(NoDefaultConstructorProvider));

        SupprocomSecretsException exception = Assert.Throws<SupprocomSecretsException>(() => LoadProvider(manifest, "ctor"))!;

        Assert.That(exception.Code, Is.EqualTo("ProviderInstantiationFailed"));
        Assert.That(exception.ToString(), Does.Not.Contain("secret-value"));
    }

    [Test]
    public void FailedProtectedMutationsLeaveTheActiveDocumentUnchanged()
    {
        byte[] original = Encoding.UTF8.GetBytes("A=old\nB=kept\n");
        File.WriteAllBytes(Env, original);
        SupprocomSecretFileStore store = Store(Bound(new FailingKeyStore()));

        foreach (Func<Task> mutation in new Func<Task>[]
                 {
                     () => store.SetAsync("A", "new"),
                     () => store.DeleteAsync("A"),
                     () => store.ReplaceDocumentAsync("A=replaced\n")
                 })
        {
            Assert.That(CodeOf(mutation), Is.EqualTo("InstallationKeyUnavailable"));
            Assert.That(File.ReadAllBytes(Env), Is.EqualTo(original));
        }
    }

    [Test]
    public async Task CompatibleEncryptedJsonImportUsesTheConfiguredKey()
    {
        string keyPath = InApp("sharpclaw.key");
        File.WriteAllBytes(keyPath, Key);
        string json = """
            {
              "Api": { "Endpoint": "https://example.test", },
              "SUPPROCOM_LOCAL_OPTIONS": { "Local": "value", },
            }
            """;
        File.WriteAllBytes(Env, SecretFileProtectionCodec.Encrypt(json, Key));

        IReadOnlyDictionary<string, string> values =
            await Store(Bound(keyPath: keyPath, import: SecretFileImport.JsonWithCommentsOnce)).LoadAsync();

        Assert.That(values["Api:Endpoint"], Is.EqualTo("https://example.test"));
        Assert.That(values["Local"], Is.EqualTo("value"));
        Assert.That(File.ReadAllText(Env), Does.StartWith("Api__Endpoint=\"encrypted:v1:"));
        string preserved = Files(".pre-supprocom-import-*").Single();
        Assert.That(SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(preserved), Key, preserved), Is.EqualTo(json));
    }

    [Test]
    public async Task LegacyBase64KeyAndSharpClawEnvelopeFixtureImportToProtectedDotenv()
    {
        string keyPath = InApp("sharpclaw.key");
        File.WriteAllText(keyPath, $"\t{FixtureKeyBase64}\r\n");
        byte[] original = WriteEnvelope(null);
        SupprocomSecretsOptions options = Bound(keyPath: keyPath, import: SecretFileImport.JsonWithCommentsOnce);

        IReadOnlyDictionary<string, string> values = await Store(options).LoadAsync();

        Assert.That(values["Api:Endpoint"], Is.EqualTo("https://sharpclaw.example.test"));
        Assert.That(values["Install:CertificateAlias"], Is.EqualTo("legacy-windows"));
        Assert.That(File.ReadAllBytes(keyPath), Is.EqualTo(Key));

        Assert.That(File.ReadAllText(Env), Does.Contain("Api__Endpoint=\"encrypted:v1:").And.Contain("Install__CertificateAlias=\"encrypted:v1:"));
        string preserved = Files(".pre-supprocom-import-*").Single();
        Assert.That(
            SecretFileProtectionCodec.Decrypt(File.ReadAllBytes(preserved), Key, preserved),
            Is.EqualTo(SecretFileProtectionCodec.Decrypt(original, Key, Env)));

        IReadOnlyDictionary<string, string> restarted = await Store(options).LoadAsync();
        Assert.That(restarted["Api:Endpoint"], Is.EqualTo("https://sharpclaw.example.test"));
        Assert.That(restarted["Install:CertificateAlias"], Is.EqualTo("legacy-windows"));
    }

    [Test]
    public void ManualProviderRegistrationKeepsConsumerCodeUnchanged()
    {
        Write("""
            SUPPROCOM_SECRET_SOURCE=fixture://vault/application
            SUPPROCOM_LOCAL_OPTIONS={
              "Installation": "local"
            }
            """);
        Provider provider = FixtureProvider();

        IConfiguration configuration = Start(provider: provider);

        Assert.That(configuration["Database:Password"], Is.EqualTo("provider-value"));
        Assert.That(configuration["Installation"], Is.EqualTo("local"));
        Assert.That(provider.Opened, Is.True);
    }

    [Test]
    public async Task AtomicDocumentUpdateKeepsTheSourceLineAndConvertsTheOldBlock()
    {
        Write("SUPPROCOM_SECRET_SOURCE=fixture://provider\n");
        _ = Start(Plain(), FixtureProvider());
        Write("# vault\nSUPPROCOM_SECRET_SOURCE=fixture://provider\nPort=1\nSUPPROCOM_LOCAL_OPTIONS={\n  \"Tenant\": \"local\"\n}\n");

        await Store(Plain()).UpdateDocumentAsync(settings =>
            [.. settings.Where(setting => setting.Key != "Port"), new("Added", "yes")]);

        Assert.That(
            File.ReadAllText(Env),
            Is.EqualTo("# vault\nSUPPROCOM_SECRET_SOURCE=fixture://provider\nTenant=\"local\"\nAdded=\"yes\"\n"));
    }

    [Test]
    public void DetachedDocumentUsesRuntimeParsingAndCanonicalRoundTrip()
    {
        const string dotenv = """
            # comments and blank lines are ignored
            First=one=two
            Nested__Key = "  # = \"quoted\" \\ tail  "
            Empty=
            """;

        ParsedSecretDocument document = SecretDocumentParser.Parse(dotenv, "<detached>");

        Assert.That(document.Values.Keys, Is.EqualTo(new[] { "First", "Nested:Key", "Empty" }));
        Assert.That(document.Values["First"], Is.EqualTo("one=two"));
        Assert.That(document.Values["Nested:Key"], Is.EqualTo("  # = \"quoted\" \\ tail  "));
        Assert.That(document.Values["Empty"], Is.EqualTo(string.Empty));

        string serialized = SecretDocumentSerializer.Serialize(document.Values);
        Assert.That(serialized, Does.Contain("First=\"one=two\""));
        Assert.That(serialized, Does.Contain($"Nested__Key={EnvGrammar.WriteValue(document.Values["Nested:Key"])}"));

        ParsedSecretDocument reparsed = SecretDocumentParser.Parse(serialized, "<detached>");
        Assert.That(
            reparsed.Values.Select(item => (item.Key, item.Value)),
            Is.EqualTo(new[] { ("Empty", string.Empty), ("First", "one=two"), ("Nested:Key", "  # = \"quoted\" \\ tail  ") }));
    }

    [Test]
    public void DetachedDocumentNormalizesColonPathsAndOrdersCanonicalOutput()
    {
        KeyValuePair<string, string>[] settings = [new("z:Key", "z"), new("A:First", "a"), new("m:Middle", "m")];

        string serialized = SecretDocumentSerializer.Serialize(settings);

        Assert.That(
            serialized.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => line.TrimEnd('\r')),
            Is.EqualTo(new[] { "A__First=\"a\"", "m__Middle=\"m\"", "z__Key=\"z\"" }));
        ParsedSecretDocument reparsed = SecretDocumentParser.Parse(serialized, "<detached>");
        Assert.That(reparsed.Values.Keys, Is.EqualTo(new[] { "A:First", "m:Middle", "z:Key" }));
    }

    [Test]
    public void DetachedDocumentRejectsCaseInsensitiveDuplicatesAndInvalidAssignments()
    {
        static string Parse(string dotenv) => Code(() => SecretDocumentParser.Parse(dotenv, "<detached>"));

        Assert.That(Parse("Auth__Key=one\nauth__key=two\n"), Is.EqualTo("DuplicateDotenvKey"));
        Assert.That(
            Code(() => SecretDocumentSerializer.Serialize([new("Auth:Key", "one"), new("auth:key", "two")])),
            Is.EqualTo("DuplicateDotenvKey"));
        Assert.That(Parse("not-an-assignment"), Is.EqualTo("InvalidDotenvAssignment"));
        Assert.That(Parse("Bad:Key=value"), Is.EqualTo("InvalidDotenvKey"));
        Assert.That(Parse("Bad Key=value"), Is.EqualTo("InvalidDotenvKey"));
        Assert.That(Parse("Key=\"unterminated"), Is.EqualTo("InvalidQuotedValue"));
        Assert.That(
            Code(() => SecretDocumentParser.Parse(SecretDocumentSerializer.Serialize([new("Bad Key", "value")]), "<detached>")),
            Is.EqualTo("InvalidDotenvKey"));
    }

    [Test]
    public void DetachedDocumentRejectsReservedDirectivesWithoutLeakingValues()
    {
        const string localSecret = "detached-local-secret";
        Assert.That(
            Code(() => SecretDocumentSerializer.Serialize([new("SUPPROCOM_SECRET_SOURCE", "wincred://Supprocom/Test")])),
            Is.EqualTo("DetachedStructuredEditingUnsupported"));

        SupprocomSecretsException serializedLocal = Assert.Throws<SupprocomSecretsException>(
            () => SecretDocumentSerializer.Serialize([new("SUPPROCOM_LOCAL_OPTIONS", localSecret)]))!;
        Assert.That(serializedLocal.Code, Is.EqualTo("DetachedStructuredEditingUnsupported"));
        Assert.That(serializedLocal.Message, Does.Not.Contain(localSecret));
    }

    private const string FixtureKeyBase64 = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

    /// <summary>A document that SharpClaw encrypted with <see cref="FixtureKeyBase64"/>.</summary>
    private const string FixtureEnvelopeBase64 =
        "ARAREhMUFRYXGBkaG8nhmjikVDzDIijr7hSv9gz/5XS5o1eQ+TG8Efv6IeAFiIpSyUUM6ZlS45n65Ww2" +
        "J6zUx68lpN40HqYnSjTAlyGT1ldkAXEvbf/Y4oMROV5wUqM4Zqttke5hpCUqCJ2zND0sjyEC+avcj03g" +
        "H8le/IRXYcCoQwVaXlqIaKCzCVeuKuajVYT9xZAXDbnZHr3Mh1IBa/pBddierwNxXMkl+0IJCBELrYSl" +
        "OHPfJGav2WKyRlct8P3KPWa3C9RfBPMos59jfE+hRxCeSw==";

    private static byte[] Key => Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

    private static SecurityIdentifier Everyone => new(WellKnownSidType.WorldSid, null);

    private string KeyPath => InApp("installation.key");

    private string InApp(string name) => Path.Combine(_app, name);

    private string[] Files(string pattern) => Directory.GetFiles(_app, pattern);

    private void Write(string name, string text) => File.WriteAllText(InApp(name), text);

    /// <summary>Writes the SharpClaw document as .env, and the key file when a key is given.</summary>
    private byte[] WriteEnvelope(byte[]? key)
    {
        if (key is not null)
            File.WriteAllBytes(KeyPath, key);
        byte[] envelope = Convert.FromBase64String(FixtureEnvelopeBase64);
        File.WriteAllBytes(Env, envelope);
        return envelope;
    }

    private SupprocomSecretsOptions Plain() => Options(SecretFileProtection.None);

    private SupprocomSecretsOptions Bound(
        IInstallationKeyStore? keys = null,
        string? keyPath = null,
        SecretFileImport import = SecretFileImport.None,
        SecretFileRecovery recovery = SecretFileRecovery.None)
    {
        SupprocomSecretsOptions options = Options(SecretFileProtection.InstallationBoundAesGcm);
        options.File.InstallationKeyStore = keys;
        options.File.InstallationKeyPath = keyPath ?? (keys is null ? KeyPath : null);
        options.File.Import = import;
        options.File.Recovery = recovery;
        return options;
    }

    private SupprocomSecretsOptions Development(string name, SecretFileComposition composition)
    {
        SupprocomSecretsOptions options = Options(environment: "Development");
        options.File.DevelopmentName = name;
        options.File.DevelopmentComposition = composition;
        return options;
    }

    private SupprocomSecretFileStore Store(SupprocomSecretsOptions? options = null) => new(options ?? Options());

    private static SupprocomSecretsException FailureOf(Func<Task> action) =>
        Assert.ThrowsAsync<SupprocomSecretsException>(() => action())!;

    /// <summary>Starts the first task, which stops at the key, and the second, which must wait for the first.</summary>
    private static async Task AssertSecondWaitsAsync(BlockingInstallationKeyStore keys, Func<Task> first, Func<Task> second)
    {
        Task running = first();
        await keys.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task waiting = second();
        try
        {
            await Task.Delay(50);
            Assert.That(waiting.IsCompleted, Is.False);
        }
        finally
        {
            keys.Release.TrySetResult(null);
        }

        await Task.WhenAll(running, waiting);
    }

    /// <summary>Closes .env to others, and gives a check that its bytes and rights are still the same and no temporary file is left.</summary>
    private Action RestrictedEnv()
    {
        Restrict(Env);
        byte[] bytes = File.ReadAllBytes(Env);
        string rights = Rights(Env);
        return () =>
        {
            Assert.That(File.ReadAllBytes(Env), Is.EqualTo(bytes));
            Assert.That(Rights(Env), Is.EqualTo(rights));
            Assert.That(Files(".supprocom-*.tmp"), Is.Empty);
        };
    }

    private static void Restrict(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return;
        }

        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
    }

    private static string Rights(string path)
    {
        if (!OperatingSystem.IsWindows())
            return File.GetUnixFileMode(path).ToString();

        FileSecurity security = new FileInfo(path).GetAccessControl(AccessControlSections.Access);
        return $"{security.GetSecurityDescriptorSddlForm(AccessControlSections.Access)} {security.AreAccessRulesProtected}";
    }

    private static bool HasRuleFor(string path, SecurityIdentifier account) =>
        new FileInfo(path).GetAccessControl(AccessControlSections.Access)
            .GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Any(rule => rule.IdentityReference.Equals(account));

    private static void AssertConfigurationProjection(IConfiguration configuration, IReadOnlyDictionary<string, string> expected)
    {
        HashSet<string> actualKeys = configuration.AsEnumerable()
            .Where(item => item.Value is not null || expected.ContainsKey(item.Key))
            .Select(item => item.Key)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.That(actualKeys, Is.EquivalentTo(expected.Keys));
        foreach (KeyValuePair<string, string> item in expected)
            Assert.That(configuration[item.Key], Is.EqualTo(item.Value), item.Key);
    }

    private string WriteManifest(string scheme, Type providerType)
    {
        string manifest = InApp("supprocom-secrets.providers.json");
        File.WriteAllText(
            manifest,
            $$"""
            {
              "version": 1,
              "providers": [
                {
                  "scheme": "{{scheme}}",
                  "assembly": "{{providerType.Assembly.GetName().Name}}",
                  "providerType": "{{providerType.FullName}}"
                }
              ]
            }
            """);
        return manifest;
    }

    private static ISecretStoreProvider? LoadProvider(string manifest, string scheme) =>
        ProviderResolver.LoadFromManifest(manifest, scheme, name => Assembly.Load(new AssemblyName(name)));

    private static Provider FixtureProvider() =>
        new("fixture", _ => Task.FromResult<IReadOnlyDictionary<string, string>>(
            new Dictionary<string, string> { ["Database:Password"] = "provider-value" }));

    /// <summary>A provider that is its own store; what it loads is given.</summary>
    private sealed class Provider(string scheme, Func<CancellationToken, Task<IReadOnlyDictionary<string, string>>> load)
        : ISecretStoreProvider, ISecretStore
    {
        public string Scheme => scheme;

        public bool Opened { get; private set; }

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default)
        {
            Opened = true;
            return Task.FromResult<ISecretStore>(this);
        }

        public Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default) =>
            load(cancellationToken);

        public Task SetAsync(string key, string value, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task DeleteAsync(string key, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    public sealed class ManifestProvider : ISecretStoreProvider
    {
        public string Scheme => "manifest";

        public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) =>
            Task.FromResult<ISecretStore>(new Provider("manifest", _ => Task.FromResult<IReadOnlyDictionary<string, string>>(
                new Dictionary<string, string> { ["Manifest:Value"] = "from-manifest" })));
    }

    private sealed class FailingKeyStore : IInstallationKeyStore
    {
        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default) =>
            throw new SupprocomSecretsException("InstallationKeyUnavailable", "The test installation key is unavailable.");
    }

    /// <summary>The key can be read, and is gone when the first write asks for it.</summary>
    private sealed class FailOnFirstWriteKeyStore : IInstallationKeyStore
    {
        private int _calls;

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Interlocked.Increment(ref _calls) == 1)
                throw new SupprocomSecretsException("InstallationKeyUnavailable", "The test installation key became unavailable before commit.");

            return Task.FromResult(Key);
        }

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Key);
        }
    }

    private sealed class ThrowingKeyAccessStore : IInstallationKeyStore
    {
        public int GetOrCreateCalls { get; private set; }

        public int ReadExistingCalls { get; private set; }

        public Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default)
        {
            GetOrCreateCalls++;
            throw new InvalidOperationException("GetOrCreateKeyAsync must not run during state detection.");
        }

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
        {
            ReadExistingCalls++;
            throw new InvalidOperationException("ReadExistingKeyAsync must not run during state detection.");
        }
    }

    private sealed class BlockingInstallationKeyStore : IInstallationKeyStore
    {
        private int _calls;

        public TaskCompletionSource<object?> Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<object?> Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                Entered.TrySetResult(null);
                await Release.Task.WaitAsync(cancellationToken);
            }

            return Key;
        }

        public Task<byte[]> ReadExistingKeyAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Key);
        }
    }

    private sealed class AuthOptions
    {
        public string? LocalApiKey { get; set; }

        public string? Tenant { get; set; }
    }
}

public sealed class NoDefaultConstructorProvider : ISecretStoreProvider
{
    public NoDefaultConstructorProvider(string required) => _ = required;

    public string Scheme => "ctor";

    public Task<ISecretStore> OpenAsync(Uri source, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();
}
