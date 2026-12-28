using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Configuration;
using NUnit.Framework;
using Supprocom.Secrets.AzureKeyVault;

namespace Supprocom.Secrets.Tests;

/// <summary>The Azure adapter with Microsoft's real client, against a stand-in for the vault's HTTP answers.</summary>
[TestFixture]
[Parallelizable(ParallelScope.All)]
public sealed class AzureKeyVaultTests
{
    [TestCase("Db:Password", "Db--Password")]
    [TestCase("my-key", "my-key")]
    [TestCase("API_KEY", "API-x5F-KEY")]
    [TestCase("Logging:Overrides:Microsoft.AspNetCore", "Logging--Overrides--Microsoft-x2E-AspNetCore")]
    public void NamesMapAsDocumented(string key, string name)
    {
        Assert.That(VaultNames.ToVault(key), Is.EqualTo(name));
        Assert.That(VaultNames.ToKey(name), Is.EqualTo(key));
    }

    [Test]
    public void EveryNameComesBackUnchangedAndNoTwoShareOne()
    {
        var random = new Random(1);
        var allowed = new Regex("^[0-9A-Za-z-]+$", RegexOptions.Compiled);
        const string characters = "aZ2Ex-:_.-:x5F č";
        var seen = new Dictionary<string, string>(500_000, StringComparer.OrdinalIgnoreCase);
        var buffer = new char[8];
        for (int run = 0; run < 500_000; run++)
        {
            int length = random.Next(1, 9);
            for (int index = 0; index < length; index++)
                buffer[index] = characters[random.Next(characters.Length)];
            string key = new(buffer, 0, length);
            string name = VaultNames.ToVault(key);
            if (VaultNames.ToKey(name) != key || !allowed.IsMatch(name) ||
                (seen.TryGetValue(name, out string? other) && !other.Equals(key, StringComparison.OrdinalIgnoreCase)))
            {
                Assert.Fail($"'{key}' became '{name}'.");
            }

            seen[name] = key;
        }
    }

    [Test]
    public async Task ItSavesLoadsAndDeletesUnderTheMappedNames()
    {
        var vault = new Vault();
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        for (int index = 0; index < 60; index++)
            await store.SetAsync($"Many:{index}", $"value {index}");
        await store.SetAsync("API_KEY", "made-up");
        vault.Disabled.Add("Many--0");

        IReadOnlyDictionary<string, string> loaded = await store.LoadAsync();
        Assert.That(loaded, Has.Count.EqualTo(60), "several pages, without the disabled secret");
        Assert.That(loaded["API_KEY"], Is.EqualTo("made-up"));
        Assert.That(vault.Secrets.Keys, Does.Contain("API-x5F-KEY"));
        Assert.That(vault.Hosts, Is.EqualTo(new[] { "my-vault.vault.azure.net" }));

        await store.DeleteAsync("API_KEY");
        Assert.That(vault.Secrets.Keys, Does.Not.Contain("API-x5F-KEY"));
    }

    [Test]
    public async Task DeletingASecretThatIsNotThereIsNoError()
    {
        ISecretStore store = await OpenAsync(new Vault(), "azure-keyvault://my-vault");
        Assert.DoesNotThrowAsync(() => store.DeleteAsync("A"));
    }

    [Test]
    public async Task ADeleteReturnsOnlyWhenTheVaultNoLongerGivesTheSecretOut()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" }, StepsToDelete = 2 };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        await store.DeleteAsync("A");
        Assert.That(vault.Secrets, Is.Empty);
        Assert.That(vault.Deleted.Keys, Is.EqualTo(new[] { "A" }));
    }

    [Test]
    public async Task AnAccountThatMayNotSeeDeletedSecretsCanStillDelete()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" }, StepsToDelete = 2, Forbidden = { "getdeleted" } };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        Assert.DoesNotThrowAsync(() => store.DeleteAsync("A"));
    }

    [TestCase(401)]
    [TestCase(429)]
    public async Task AFailedWaitForADeleteIsNotCalledARefusal(int status)
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" }, StepsToDelete = 2 };
        vault.Answer = request => request.Method == HttpMethod.Get ? Error(status) : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.DeleteAsync("A"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.RequestFailed));
        Assert.That(error.Message, Does.Contain("didn't confirm").And.Contain(status.ToString()).And.Not.Contain("made-up"));
    }

    [Test]
    public async Task TheCallersTokenEndsTheWaitForADelete()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" }, StepsToDelete = int.MaxValue };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        Assert.CatchAsync<OperationCanceledException>(() => store.DeleteAsync("A", limit.Token).WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.That(limit.IsCancellationRequested);
    }

    [Test]
    public async Task MicrosoftsMostDetailedLogNeverHoldsAValue()
    {
        var log = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var listener = new Azure.Core.Diagnostics.AzureEventSourceListener(
            (_, message) => log.Enqueue(message), System.Diagnostics.Tracing.EventLevel.Verbose);
        ISecretStore store = await OpenAsync(new Vault(), "azure-keyvault://my-vault");
        await store.SetAsync("Db:Password", "made-up-secret-value");
        Assert.That((await store.LoadAsync())["Db:Password"], Is.EqualTo("made-up-secret-value"));
        Assert.That(log, Has.Some.Contains("Db--Password"), "the log was on");
        Assert.That(string.Join('\n', log), Does.Not.Contain("made-up-secret-value"));
    }

    [Test]
    public async Task AFullHostSelectsAnotherCloud()
    {
        var vault = new Vault();
        await (await OpenAsync(vault, "azure-keyvault://my-vault.vault.azure.cn")).LoadAsync();
        Assert.That(vault.Hosts, Is.EqualTo(new[] { "my-vault.vault.azure.cn" }));
        Assert.ThrowsAsync<SecretStoreException>(() => OpenAsync(vault, "azure-keyvault://my-vault/some/path"));
    }

    [TestCase(401, "ProviderSignInFailed")]
    [TestCase(403, "ProviderAccessDenied")]
    [TestCase(404, "ProviderNotFound")]
    [TestCase(400, "ProviderRequestFailed")]
    [TestCase(503, "ProviderRequestFailed")]
    public void AnAnswerWithAnErrorStopsTheStartWithItsCause(int status, string code)
    {
        SupprocomSecretsException exception = StartFails(new Vault { Failure = () => Error(status) });
        Assert.That(exception.Code, Is.EqualTo(code));
        Assert.That(exception.Message, Does.Contain("my-vault").And.Contain(status.ToString()).And.Not.Contain("text from the service"));
    }

    [Test]
    public void ThePlaceholderOfTheReadmeIsRefusedBeforeAnyRequest()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" } };
        InFolder("", directory =>
        {
            File.WriteAllText(Path.Combine(directory, ".env"), "SUPPROCOM_SECRET_SOURCE=azure-keyvault://<your-vault>\n");
            var exception = Assert.Throws<SupprocomSecretsException>(() => Start(vault, null, directory))!;
            Assert.That(exception.Code, Is.EqualTo("InvalidSecretSource"));
            Assert.That(exception.Message, Does.Contain("with your vault's name in place of <your-vault>"));
        });
        Assert.That(vault.Requests, Is.Zero);
    }

    [TestCase("")]
    [TestCase("API_KEY=made-up-old\n")]
    public void ADisabledSecretStopsTheStart(string inFile)
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a", ["API-x5F-KEY"] = "made-up-b" }, Disabled = { "API-x5F-KEY" } };
        SupprocomSecretsException exception = StartFails(vault, inFile: inFile);
        Assert.That(exception.Code, Is.EqualTo("ProviderSecretDisabled"));
        Assert.That(exception.ToString(), Does.Contain("'API-x5F-KEY' (API_KEY)").And.Contain("options.AllowDisabledProviderSecrets = true").And.Not.Contain("made-up"));
    }

    [TestCase("", null)]
    [TestCase("API_KEY=made-up-old\n", "made-up-old")]
    public void AnAllowedDisabledSecretIsNamedOnEveryStart(string inFile, string? expected)
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a", ["API-x5F-KEY"] = "made-up-b" }, Disabled = { "API-x5F-KEY" } };
        InFolder(inFile, directory =>
        {
            for (int start = 0; start < 2; start++)
            {
                var notices = new List<SupprocomSecretsNotice>();
                IConfiguration read = Start(vault, null, directory, options =>
                {
                    options.AllowDisabledProviderSecrets = true;
                    options.OnNotice = notices.Add;
                });
                Assert.That(read["A"], Is.EqualTo("made-up-a"));
                Assert.That(read["API_KEY"], Is.EqualTo(expected));
                SupprocomSecretsNotice notice = notices.Single(item => item.Code == "ProviderSecretsDisabled");
                Assert.That(notice.Keys, Is.EqualTo(new[] { "API_KEY" }));
                Assert.That(notice.Message, Does.Contain("'API-x5F-KEY' (API_KEY)").And.Not.Contain("made-up-"));
                Assert.That(notice.Message.Contains("ENVIRONMENT FILE FOR: API_KEY"), Is.EqualTo(expected is not null));
            }
        });
    }

    [Test]
    public void AnExpiredSecretAndOneThatIsNotValidYetLoadTheirRealValues()
    {
        // Key Vault still gives them out; only its list shows the dates.
        var vault = new Vault { Secrets = { ["Expired"] = "made-up-a", ["Early"] = "made-up-b" }, Expires = { ["Expired"] = 1 }, NotBefore = { ["Early"] = 4102444800 } };
        InFolder("", directory =>
        {
            IConfiguration read = Start(vault, null, directory);
            Assert.That(read["Expired"], Is.EqualTo("made-up-a"));
            Assert.That(read["Early"], Is.EqualTo("made-up-b"));
        });
    }

    [Test]
    public void ASecretDeletedBetweenListingAndReadingStopsTheStart()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a", ["Gone"] = "made-up-b" }, DeletedAfterListing = { "Gone" } };
        SupprocomSecretsException exception = StartFails(vault, inFile: "Gone=made-up-old\n");
        Assert.That(exception.Code, Is.EqualTo("ProviderSecretNotFound"));
        Assert.That(exception.ToString(), Does.Contain("there is no secret 'Gone'").And.Not.Contain("made-up-"));
    }

    [Test]
    public void OneUnreadableSecretStopsTheStartInsteadOfReturningTheOthers()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a", ["API-x5F-KEY"] = "made-up-b" }, Refused = "API-x5F-KEY" };
        SupprocomSecretsException exception = StartFails(vault);
        Assert.That(exception.Code, Is.EqualTo("ProviderAccessDenied"));
        Assert.That(exception.ToString(), Does.Contain("'API-x5F-KEY'").And.Not.Contain("made-up-"));
    }

    [TestCase(SocketError.HostNotFound, "ProviderNotFound")]
    [TestCase(SocketError.ConnectionRefused, "ProviderUnreachable")]
    public void AVaultThatCannotBeReachedIsNamed(SocketError error, string code)
    {
        var vault = new Vault { Failure = () => throw new HttpRequestException("network", new SocketException((int)error)) };
        Assert.That(StartFails(vault).Code, Is.EqualTo(code));
    }

    [Test]
    public void AFailedSignInIsNamedWithItsAzureCodeOnly()
    {
        var credential = new Credential(() => throw new AuthenticationFailedException("AADSTS7000215: Invalid client secret 'made-up' provided."));
        SupprocomSecretsException exception = StartFails(new Vault(), credential);
        Assert.That(exception.Code, Is.EqualTo("ProviderSignInFailed"));
        Assert.That(exception.ToString(), Does.Contain("AADSTS7000215").And.Not.Contain("made-up"));
    }

    [TestCase(400, SecretStoreFailure.Rejected)]
    [TestCase(409, SecretStoreFailure.Rejected)]
    [TestCase(429, SecretStoreFailure.RequestFailed)]
    [TestCase(408, SecretStoreFailure.RequestFailed)]
    [TestCase(503, SecretStoreFailure.RequestFailed)]
    [TestCase(401, SecretStoreFailure.SignInFailed)]
    [TestCase(403, SecretStoreFailure.AccessDenied)]
    [TestCase(404, SecretStoreFailure.SecretNotFound)]
    public async Task AnErrorAnswerToASaveOrDeleteSaysWhetherTheVaultRefused(int status, SecretStoreFailure failure)
    {
        var vault = new Vault { Answer = _ => Error(status) };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var errors = new List<SecretStoreException> { Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))! };
        errors.Add(Assert.ThrowsAsync<SecretStoreException>(() => store.DeleteAsync("A"))!);
        foreach (SecretStoreException error in errors)
        {
            Assert.That(error.Failure, Is.EqualTo(failure));
            if (status != 404)
                Assert.That(error.Message, Does.Contain($"{status} SomeCode"));
            Assert.That(error.Message, Does.Not.Contain("made-up").And.Not.Contain("text from the service"));
        }
    }

    [Test]
    public async Task ASaveWithoutAnAnswerIsNotCalledARefusal()
    {
        var vault = new Vault { Answer = _ => throw new HttpRequestException("network", new SocketException((int)SocketError.ConnectionReset)) };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Unreachable));
    }

    [Test]
    public async Task SavingADeletedSecretRestoresItAndSavesTheNewValue()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" }, StepsToRestore = 2 };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        await store.SetAsync("A", "made-up-new");
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-new"));
        Assert.That(vault.Deleted, Is.Empty);
    }

    [Test]
    public async Task AnAccountThatMayNotRestoreIsToldWhatToDo()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" }, Forbidden = { "recover" } };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.AccessDenied));
        Assert.That(error.Message, Is.EqualTo(
            "'A' was deleted, and Azure still keeps it. This account may not restore it, so somebody has to restore or purge it."));
        Assert.That(vault.Deleted.Keys, Is.EqualTo(new[] { "A" }));
    }

    [TestCase(400, SecretStoreFailure.Rejected)]
    [TestCase(403, SecretStoreFailure.AccessDenied)]
    [TestCase(503, SecretStoreFailure.RequestFailed)]
    public async Task ASaveThatFailsAfterRestoringSaysThatTheOldValueIsBack(int status, SecretStoreFailure failure)
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        vault.Answer = request => request.Method == HttpMethod.Put && vault.Secrets.ContainsKey("A") ? Error(status) : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(failure));
        Assert.That(error.Message, Does.Contain("was restored with its old value").And.Contain($"{status} SomeCode").And.Not.Contain("made-up"));
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-old"));
    }

    [Test]
    public async Task AFailedWaitForARestoreMeansThatTheNewValueWasNotSaved()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" }, StepsToRestore = 2 };
        vault.Answer = request => request.Method == HttpMethod.Get ? Error(429) : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Rejected));
        Assert.That(error.Message, Does.Contain("may be back").And.Not.Contain("made-up"));
    }

    [Test]
    public async Task AFailedRequestToRestoreMeansThatTheNewValueWasNotSaved()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        vault.Answer = request => request.Method == HttpMethod.Post ? Error(503) : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Rejected));
        Assert.That(error.Message, Does.Contain("The new value wasn't saved").And.Contain("503").And.Not.Contain("made-up"));
    }

    [TestCase("ObjectIsBeingDeleted", "deleting")]
    [TestCase("ObjectIsBeingRecovered", "restoring")]
    public async Task ASecretThatAzureIsStillWorkingOnIsRefused(string conflict, string doing)
    {
        var vault = new Vault { Answer = _ => Error(409, "Conflict", conflict) };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Rejected));
        Assert.That(error.Message, Is.EqualTo($"Azure is still {doing} the secret 'A'. Try again in a moment."));
    }

    [Test]
    public async Task ASecretThatWasDisabledWhenItWasDeletedIsNotSaved()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" }, Disabled = { "A" }, StepsToRestore = 1 };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Rejected));
        Assert.That(error.Message, Does.Contain("It was disabled when it was deleted, so it is disabled again. Enable it in the vault first."));
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-old"));
    }

    [Test]
    public async Task TheCallersTokenEndsTheWaitForARestore()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" }, StepsToRestore = int.MaxValue };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        Assert.CatchAsync<OperationCanceledException>(() => store.SetAsync("A", "made-up-new", limit.Token).WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.That(limit.IsCancellationRequested);
    }

    // A change that was sent more than once: the vault carried out the first attempt, and its answer was lost.

    [TestCase("403", "403")]
    [TestCase("409", "409")]
    [TestCase("400", "400")]
    [TestCase("429", "429")]
    [TestCase("sign-in", "didn't accept the sign-in")]
    [TestCase("credential", "no Azure sign-in worked")]
    [TestCase("unknown host", "there is no vault with this name")]
    public async Task ARefusedSecondAttemptOfASaveIsNotCalledRefused(string second, string named)
    {
        var vault = new Vault();
        LoseThenAnswer(vault, HttpMethod.Put, () => Refusal(second));
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault", CredentialFor(second, vault));
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!;
        AssertUnknown(error, named);
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-value"));
    }

    [TestCase("403", "403")]
    [TestCase("409", "Azure is still deleting")]
    [TestCase("400", "400")]
    [TestCase("sign-in", "didn't accept the sign-in")]
    [TestCase("credential", "no Azure sign-in worked")]
    [TestCase("unknown host", "there is no vault with this name")]
    public async Task ARefusedSecondAttemptOfADeleteIsNotCalledRefused(string second, string named)
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" } };
        LoseThenAnswer(vault, HttpMethod.Delete, () => second == "409" ? Error(409, "Conflict", "ObjectIsBeingDeleted") : Refusal(second));
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault", CredentialFor(second, vault));
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.DeleteAsync("A"))!;
        AssertUnknown(error, named);
        Assert.That(vault.Secrets, Is.Empty);
    }

    [Test]
    public async Task ASecondDeleteThatFindsNothingSucceeds()
    {
        var vault = new Vault { Secrets = { ["A"] = "made-up-a" } };
        int deletes = 0;
        vault.Loses = request => request.Method == HttpMethod.Delete && ++deletes == 1;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        Assert.DoesNotThrowAsync(() => store.DeleteAsync("A"));
        Assert.That(deletes, Is.EqualTo(2));
    }

    [TestCase("403", "403")]
    [TestCase("409", "409")]
    [TestCase("credential", "no Azure sign-in worked")]
    public async Task ARefusedSecondAttemptOfARestoreSaysThatItMayHaveBegun(string second, string named)
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        LoseThenAnswer(vault, HttpMethod.Post, () => Refusal(second));
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault", CredentialFor(second, vault));
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.Rejected));
        Assert.That(error.Message, Does.Contain(named).And.Contain("The new value wasn't saved").And.Contain("earlier attempt")
            .And.Contain("The restore may have begun, so the old value may be back in the vault.")
            .And.Not.Contain("may not restore").And.Not.Contain("made-up"));
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-old"));
    }

    [TestCase("403", "403")]
    [TestCase("400", "400")]
    [TestCase("credential", "no Azure sign-in worked")]
    public async Task ARefusedSecondAttemptOfTheSaveAfterARestoreIsNotCalledRefused(string second, string named)
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        // The first save finds the secret deleted. The one after the restore is carried out, and its answer is lost.
        int saves = 0;
        vault.Answer = request => request.Method == HttpMethod.Put && ++saves == 3 ? Refusal(second) : null;
        vault.Loses = request => request.Method == HttpMethod.Put && saves == 2;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault", CredentialFor(second, vault));
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        AssertUnknown(error, named);
        Assert.That(error.Message, Does.Contain("was restored with its old value").And.Not.Contain("is back"));
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-new"));
    }

    [TestCase(408)]
    [TestCase(503)]
    public async Task AnAttemptThatTheVaultGaveUpOnMayHaveReachedIt(int first)
    {
        int saves = 0;
        var vault = new Vault { Answer = request => Error(++saves == 1 ? first : 403) };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        AssertUnknown(Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!, "403");
    }

    [TestCase(HttpRequestError.NameResolutionError)]
    [TestCase(HttpRequestError.ConnectionError)]
    [TestCase(HttpRequestError.SecureConnectionError)]
    [TestCase(null)]
    public async Task AnAttemptThatSurelyChangedNothingLeavesTheRefusal(HttpRequestError? beforeSending)
    {
        int saves = 0;
        var vault = new Vault
        {
            Answer = _ => ++saves != 1 ? Error(403)
                : beforeSending is { } error ? throw new HttpRequestException(error, "network") : Error(429)
        };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var failure = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!;
        Assert.That(failure.Failure, Is.EqualTo(SecretStoreFailure.AccessDenied));
        Assert.That(failure.Message, Does.Not.Contain("earlier attempt"));
        Assert.That(saves, Is.EqualTo(2));
    }

    /// <summary>The errors come from .NET's own connection to this machine, not from the made-up vault.</summary>
    [TestCase(false, SecretStoreFailure.AccessDenied)]
    [TestCase(true, SecretStoreFailure.RequestFailed)]
    public async Task ARealConnectionErrorIsReadAsItArrives(bool connects, SecretStoreFailure expected)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var address = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        Thread? server = null;
        if (connects)
        {
            // Takes the request and closes the connection without an answer. A second connection is refused.
            server = new Thread(() =>
            {
                using TcpClient connection = listener.AcceptTcpClient();
                listener.Stop();
                _ = connection.GetStream().Read(new byte[4096]);
            });
            server.Start();
        }
        else
        {
            listener.Stop();
        }

        HttpRequestError? real = null;
        int saves = 0;
        var vault = new Vault
        {
            Answer = _ =>
            {
                if (++saves != 1)
                    return Error(403);
                using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false });
                try
                {
                    return client.Send(new HttpRequestMessage(HttpMethod.Post, address) { Content = new StringContent("made-up") });
                }
                catch (HttpRequestException exception)
                {
                    real = exception.HttpRequestError;
                    throw;
                }
            }
        };
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!;
        Assert.That(real, Is.EqualTo(connects ? HttpRequestError.ResponseEnded : HttpRequestError.ConnectionError));
        Assert.That(error.Failure, Is.EqualTo(expected));
        server?.Join();
    }

    [Test]
    public async Task ALostAnswerWhileLoadingOrWaitingSaysNothingAboutALaterSave()
    {
        var vault = new Vault { Secrets = { ["B"] = "made-up-b" } };
        int lists = 0;
        vault.Loses = request => request.Method == HttpMethod.Get && ++lists == 1;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        await store.LoadAsync();
        vault.Answer = _ => Error(403);
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!;
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.AccessDenied));
    }

    [Test]
    public void ASaveThroughTheLibrarySaysThatNobodyKnowsAndKeepsTheOldLine()
    {
        var vault = new Vault();
        string directory = Directory.CreateTempSubdirectory("supprocom-azure-").FullName;
        try
        {
            string file = Path.Combine(directory, ".env");
            File.WriteAllText(file, "SUPPROCOM_SECRET_SOURCE=azure-keyvault://my-vault\nDb__Password=made-up-old\n");
            IConfiguration app = Start(vault, null, directory, options => options.RemoveOverriddenLineOnSave = true);
            string before = File.ReadAllText(file);
            LoseThenAnswer(vault, HttpMethod.Put, () => Error(403));
            var error = Assert.ThrowsAsync<SupprocomSecretsException>(() => app.SaveSecretAsync("Db:Password", "made-up-new"))!;
            Assert.That(error.Code, Is.EqualTo("ProviderRequestFailed"));
            Assert.That(error.Message, Does.Contain("It isn't known whether").And.Contain("403").And.Not.Contain("made-up"));
            Assert.That(File.ReadAllText(file), Is.EqualTo(before).And.Contain("Db__Password="));
            Assert.That(vault.Secrets["Db--Password"], Is.EqualTo("made-up-new"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

    }

    [Test]
    public async Task TheAppsOwnOptionsKeepWhatTheAppSetAndGetNothingTwice()
    {
        var vault = new Vault();
        var options = new SecretClientOptions { Transport = new HttpClientTransport(new HttpClient(vault)) };
        options.Retry.MaxRetries = 1;
        options.Retry.Delay = options.Retry.MaxDelay = TimeSpan.FromMilliseconds(1);
        var own = new Counting();
        options.AddPolicy(own, HttpPipelinePosition.PerRetry);
        var address = new Uri("azure-keyvault://my-vault");
        var first = new AzureKeyVaultProvider(new Credential(() => { }), options);
        await (await first.OpenAsync(address)).SetAsync("A", "made-up-value");
        var second = new AzureKeyVaultProvider(new Credential(() => { }), options);
        ISecretStore store = await second.OpenAsync(address);
        await second.OpenAsync(address);

        int attempts = own.Attempts;
        LoseThenAnswer(vault, HttpMethod.Put, () => Error(403));
        AssertUnknown(Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-value"))!, "403");
        Assert.That(own.Attempts - attempts, Is.EqualTo(2), "the app's own policy saw both attempts");
        object? policies = typeof(ClientOptions)
            .GetProperty("Policies", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(options);
        Assert.That(((System.Collections.ICollection)policies!).Count, Is.EqualTo(2), "the app's policy and one of the adapter");
        Assert.That(options.Retry.MaxRetries, Is.EqualTo(1));
    }

    private static void LoseThenAnswer(Vault vault, HttpMethod method, Func<HttpResponseMessage> second)
    {
        int seen = 0;
        vault.Answer = request => request.Method == method && ++seen == 2 ? second() : null;
        vault.Loses = request => request.Method == method && seen == 1;
    }

    private static void AssertUnknown(SecretStoreException error, string named)
    {
        Assert.That(error.Failure, Is.EqualTo(SecretStoreFailure.RequestFailed));
        Assert.That(error.Message, Does.Contain(named).And.Contain("An earlier attempt got no clear answer.").And.Not.Contain("made-up"));
    }

    private static HttpResponseMessage Refusal(string kind)
    {
        if (kind == "unknown host")
        {
            throw new HttpRequestException(
                HttpRequestError.NameResolutionError, "network", new SocketException((int)SocketError.HostNotFound));
        }

        // With "credential", the sign-in fails before the second attempt reaches the vault.
        return Error(kind is "sign-in" or "credential" ? 401 : int.Parse(kind));
    }

    // With "credential", each token is used up at once, and no sign-in works after the lost answer.
    private static Credential CredentialFor(string kind, Vault vault) =>
        kind != "credential"
            ? new Credential(() => { })
            : new Credential(
                () =>
                {
                    if (vault.LostAnswers > 0)
                        throw new AuthenticationFailedException("made-up");
                },
                DateTimeOffset.UnixEpoch);

    // The vault may still refuse a save although the wait for the restore has ended.

    [Test]
    public async Task ASaveThatTheVaultRefusesWhileItStillRestoresIsSentAgain()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        int saves = 0;
        vault.Answer = request => request.Method == HttpMethod.Put && ++saves is 2 or 3 ? StillRestoring() : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        await store.SetAsync("A", "made-up-new");
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-new"));
        Assert.That(saves, Is.EqualTo(4));
    }

    [Test]
    public async Task TheCallersTokenEndsTheSavingAgain()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        int saves = 0;
        vault.Answer = request => request.Method == HttpMethod.Put && ++saves > 1 ? StillRestoring() : null;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        Assert.CatchAsync<OperationCanceledException>(() => store.SetAsync("A", "made-up-new", limit.Token).WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.That(limit.IsCancellationRequested);
        Assert.That(saves, Is.GreaterThan(3));
    }

    [Test]
    public async Task ALostAnswerBeforeARefusalWhileRestoringDoesNotStopTheSavingAgain()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        int saves = 0;
        vault.Answer = request => request.Method == HttpMethod.Put && ++saves == 3 ? StillRestoring() : null;
        vault.Loses = request => request.Method == HttpMethod.Put && saves == 2;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        await store.SetAsync("A", "made-up-new");
        Assert.That(vault.Secrets["A"], Is.EqualTo("made-up-new"));
        Assert.That(saves, Is.EqualTo(4));
    }

    // A lost answer in one of the tries still counts when a later one is refused.
    [Test]
    public async Task ALostAnswerInAnEarlierTryOfTheSaveAfterARestoreStillCounts()
    {
        var vault = new Vault { Deleted = { ["A"] = "made-up-old" } };
        int saves = 0;
        vault.Answer = request => request.Method != HttpMethod.Put ? null : ++saves switch
        {
            3 => StillRestoring(),
            4 => Error(403),
            _ => null
        };
        vault.Loses = request => request.Method == HttpMethod.Put && saves == 2;
        ISecretStore store = await OpenAsync(vault, "azure-keyvault://my-vault");
        var error = Assert.ThrowsAsync<SecretStoreException>(() => store.SetAsync("A", "made-up-new"))!;
        AssertUnknown(error, "403");
    }

    private static HttpResponseMessage StillRestoring() => Error(409, "Conflict", "ObjectIsBeingRecovered");

    /// <summary>
    /// The answers that the adapter acts on, as the answers that Microsoft's library tests recorded from vaults and Key
    /// Vault's documentation have them.
    /// </summary>
    [TestCase("GET secrets/A", "absent", "404 SecretNotFound")]
    [TestCase("DELETE secrets/A", "absent", "404 SecretNotFound")]
    [TestCase("GET deletedsecrets/A", "absent", "404 SecretNotFound")]
    [TestCase("POST deletedsecrets/A/recover", "absent", "404 SecretNotFound")]
    [TestCase("GET secrets/A", "disabled", "403 Forbidden SecretDisabled")]
    [TestCase("GET deletedsecrets/A", "deleted disabled", "403 Forbidden SecretDisabled")]
    [TestCase("PUT secrets/A", "reader", "403 Forbidden ForbiddenByRbac")]
    [TestCase("PUT secrets/A", "deleted", "409 Conflict ObjectIsDeletedButRecoverable")]
    [TestCase("PUT secrets/A", "being deleted", "409 Conflict ObjectIsBeingDeleted")]
    [TestCase("PUT secrets/A", "being restored", "409 Conflict ObjectIsBeingRecovered")]
    [TestCase("PUT secrets/long name", "absent", "400 BadParameter")]
    [TestCase("PUT secrets/A", "large value", "400 BadParameter")]
    [TestCase("POST deletedsecrets/A/recover", "deleted", "200 enabled")]
    [TestCase("POST deletedsecrets/A/recover", "deleted disabled", "200 disabled")]
    public async Task TheStandInAnswersAsTheVaultDoes(string request, string state, string answer)
    {
        var vault = new Vault { StepsToDelete = 2, StepsToRestore = 1 };
        using var client = new HttpClient(vault);
        if (state is "disabled" or "being deleted" or "large value" or "reader")
            vault.Secrets["A"] = "made-up-a";
        if (state is "deleted" or "deleted disabled" or "being restored")
            vault.Deleted["A"] = "made-up-a";
        if (state.EndsWith("disabled", StringComparison.Ordinal))
            vault.Disabled.Add("A");
        if (state == "being deleted")
            await SendAsync("DELETE secrets/A");
        if (state == "being restored")
            await SendAsync("POST deletedsecrets/A/recover");

        Assert.That(await SendAsync(request), Is.EqualTo(answer));

        async Task<string> SendAsync(string line)
        {
            string[] parts = line.Split(' ', 2);
            string path = parts[1].Replace("long name", new string('n', 128), StringComparison.Ordinal);
            using var message = new HttpRequestMessage(new HttpMethod(parts[0]), $"https://my-vault.vault.azure.net/{path}");
            message.Headers.Authorization = new("Bearer", state == "reader" ? ReadersToken : "made-up");
            if (message.Method == HttpMethod.Put)
                message.Content = new StringContent(JsonSerializer.Serialize(new { value = new string('v', state == "large value" ? 25 * 1024 + 1 : 25 * 1024) }));
            using HttpResponseMessage response = await client.SendAsync(message);
            using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            JsonElement root = body.RootElement;
            if (root.TryGetProperty("error", out JsonElement error))
            {
                return $"{(int)response.StatusCode} {error.GetProperty("code").GetString()}" +
                    (error.GetProperty("innererror") is { ValueKind: JsonValueKind.Object } inner ? $" {inner.GetProperty("code").GetString()}" : "");
            }

            return $"{(int)response.StatusCode} {(root.GetProperty("attributes").GetProperty("enabled").GetBoolean() ? "enabled" : "disabled")}";
        }
    }

    private static SupprocomSecretsException StartFails(Vault vault, Credential? credential = null, string inFile = "")
    {
        SupprocomSecretsException? exception = null;
        InFolder(inFile, directory => exception = Assert.Throws<SupprocomSecretsException>(() => Start(vault, credential, directory)));
        return exception!;
    }

    private static void InFolder(string inFile, Action<string> test)
    {
        string directory = Directory.CreateTempSubdirectory("supprocom-azure-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(directory, ".env"), "SUPPROCOM_SECRET_SOURCE=azure-keyvault://my-vault\n" + inFile);
            test(directory);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static IConfiguration Start(Vault vault, Credential? credential, string directory, Action<SupprocomSecretsOptions>? configure = null)
    {
        var options = new SupprocomSecretsOptions { File = { Directory = directory } };
        configure?.Invoke(options);
        return new ConfigurationBuilder()
            .AddSupprocomSecretsProvider(Provider(vault, credential))
            .AddSupprocomSecrets(options)
            .Build();
    }

    private static AzureKeyVaultProvider Provider(Vault vault, Credential? credential = null)
    {
        var options = new SecretClientOptions { Transport = new HttpClientTransport(new HttpClient(vault)) };
        options.Retry.MaxRetries = 1;
        options.Retry.Delay = options.Retry.MaxDelay = TimeSpan.FromMilliseconds(1);
        return new AzureKeyVaultProvider(credential ?? new Credential(() => { }), options);
    }

    private static Task<ISecretStore> OpenAsync(Vault vault, string source, Credential? credential = null) =>
        Provider(vault, credential).OpenAsync(new Uri(source));

    private static HttpResponseMessage Error(int status, string code = "SomeCode", string? inner = null) =>
        Json(
            new { error = new { code, message = "text from the service", innererror = inner is null ? null : new { code = inner } } },
            (HttpStatusCode)status);

    private static HttpResponseMessage Json(object content, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(content), Encoding.UTF8, "application/json") };

    private const string ReadersToken = "made-up-reader";

    private sealed class Credential(Action check, DateTimeOffset? expires = null) : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken)
        {
            check();
            return new AccessToken("made-up", expires ?? DateTimeOffset.MaxValue);
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(context, cancellationToken));
    }

    private sealed class Counting : HttpPipelineSynchronousPolicy
    {
        public int Attempts { get; private set; }

        public override void OnSendingRequest(HttpMessage message) => Attempts++;
    }

    private sealed class Vault : HttpMessageHandler
    {
        private const int PageSize = 25;

        // Key Vault's own limits for a secret's name and value.
        private const int LongestName = 127;
        private const int LargestValue = 25 * 1024;

        public SortedDictionary<string, string> Secrets { get; } = new(StringComparer.OrdinalIgnoreCase);

        public HashSet<string> Disabled { get; } = [];

        public HashSet<string> DeletedAfterListing { get; } = [];

        public Dictionary<string, long> Expires { get; } = [];

        public Dictionary<string, long> NotBefore { get; } = [];

        /// <summary>Secrets that were deleted and that the vault still keeps.</summary>
        public SortedDictionary<string, string> Deleted { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>How often a restored secret is asked for before the vault gives it out.</summary>
        public int StepsToRestore { get; init; }

        /// <summary>How often a deleted secret is asked for before the vault stops giving it out.</summary>
        public int StepsToDelete { get; init; }

        private readonly Dictionary<string, int> _deleting = [];

        /// <summary>What the signed-in account may not do.</summary>
        public HashSet<string> Forbidden { get; } = [];

        private readonly Dictionary<string, int> _restoring = [];

        public HashSet<string> Hosts { get; } = [];

        public int Requests { get; private set; }

        public string? Refused { get; init; }

        public Func<HttpResponseMessage>? Failure { get; init; }

        /// <summary>Answers a signed-in request in place of the vault, when it returns something.</summary>
        public Func<HttpRequestMessage, HttpResponseMessage?>? Answer { get; set; }

        /// <summary>The vault does what this signed-in request asks, and its answer is lost.</summary>
        public Func<HttpRequestMessage, bool>? Loses { get; set; }

        public int LostAnswers { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await HandleAsync(request, cancellationToken);
            if (request.Headers.Authorization is not null && Loses?.Invoke(request) == true)
            {
                LostAnswers++;
                throw new HttpRequestException(HttpRequestError.ResponseEnded, "network");
            }

            return response;
        }

        private async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            Uri uri = request.RequestUri!;
            if (request.Headers.Authorization is null && Failure is null)
            {
                // The client learns from this answer where to sign in.
                HttpResponseMessage challenge = Error(401);
                string cloud = uri.Host[(uri.Host.IndexOf('.') + 1)..];
                challenge.Headers.WwwAuthenticate.ParseAdd($"Bearer authorization=\"https://login.made-up.test/tenant\", resource=\"https://{cloud}\"");
                return challenge;
            }

            if (Failure is not null)
                return Failure();
            lock (Hosts)
                Hosts.Add(uri.Host);
            if (Answer?.Invoke(request) is { } answer)
                return answer;
            string body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            string[] path = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
            string name = path.ElementAtOrDefault(1) ?? "";
            // The reader's account may only list and read secrets.
            if (request.Headers.Authorization!.Parameter == ReadersToken && request.Method != HttpMethod.Get)
                return Error(403, "Forbidden", "ForbiddenByRbac");
            lock (Secrets)
            {
                if (path[0] == "deletedsecrets")
                    return ForDeleted(name, path.ElementAtOrDefault(2) == "recover");
                if (_restoring.TryGetValue(name, out int steps))
                {
                    if (request.Method == HttpMethod.Put)
                        return Error(409, "Conflict", "ObjectIsBeingRecovered");
                    if (steps > 0)
                    {
                        _restoring[name] = steps - 1;
                        return Error(404, "SecretNotFound");
                    }

                    _restoring.Remove(name);
                }

                if (request.Method == HttpMethod.Put && _deleting.ContainsKey(name))
                    return Error(409, "Conflict", "ObjectIsBeingDeleted");
                if (request.Method == HttpMethod.Get && _deleting.ContainsKey(name))
                    return Error(404, "SecretNotFound");
                if (request.Method == HttpMethod.Put && Deleted.ContainsKey(name))
                    return Error(409, "Conflict", "ObjectIsDeletedButRecoverable");
                if (request.Method == HttpMethod.Get && Disabled.Contains(name) && Secrets.ContainsKey(name))
                    return Error(403, "Forbidden", "SecretDisabled");
                if (name.Length == 0)
                {
                    int from = int.Parse(Regex.Match(uri.Query, "from=([0-9]+)") is { Success: true } match ? match.Groups[1].Value : "0");
                    return Json(new
                    {
                        // A list names each secret without a version.
                        value = Secrets.Keys.Skip(from).Take(PageSize)
                            .Select(item => new { id = $"https://{uri.Host}/secrets/{item}", attributes = Attributes(item) }),
                        nextLink = from + PageSize < Secrets.Count ? $"https://{uri.Host}/secrets?api-version=7.6&from={from + PageSize}" : null
                    });
                }

                if (DeletedAfterListing.Contains(name))
                    return Error(404, "SecretNotFound");
                if (name == Refused)
                    return Error(403, "Forbidden", "ForbiddenByRbac");
                if (request.Method == HttpMethod.Put)
                {
                    string sent = JsonDocument.Parse(body).RootElement.GetProperty("value").GetString()!;
                    if (name.Length > LongestName || Encoding.UTF8.GetByteCount(sent) > LargestValue)
                        return Error(400, "BadParameter");
                    Secrets[name] = sent;
                    Disabled.Remove(name); // A new version is enabled.
                }

                if (!Secrets.TryGetValue(name, out string? value))
                    return Error(404, "SecretNotFound");
                if (request.Method == HttpMethod.Delete)
                {
                    _deleting[name] = StepsToDelete;
                    FinishDelete(name);
                    return Json(DeletedItem(name));
                }

                return Json(new { id = Id(name), value, attributes = new { enabled = true } });
            }

            Dictionary<string, object> Attributes(string item)
            {
                var attributes = new Dictionary<string, object> { ["enabled"] = !Disabled.Contains(item) };
                if (Expires.TryGetValue(item, out long expires))
                    attributes["exp"] = expires;
                if (NotBefore.TryGetValue(item, out long notBefore))
                    attributes["nbf"] = notBefore;
                return attributes;
            }

            string Id(string item) => $"https://{uri.Host}/secrets/{item}/0123456789abcdef0123456789abcdef";

            void FinishDelete(string item)
            {
                if (_deleting[item] > 0)
                    return;
                _deleting.Remove(item);
                Deleted[item] = Secrets[item];
                Secrets.Remove(item);
            }

            HttpResponseMessage ForDeleted(string item, bool recover)
            {
                if (Forbidden.Contains(recover ? "recover" : "getdeleted"))
                    return Error(403, "Forbidden", "ForbiddenByRbac");
                if (!recover && _deleting.TryGetValue(item, out int left))
                {
                    if (left > 0)
                        _deleting[item] = left - 1;
                    FinishDelete(item);
                }

                if (!Deleted.TryGetValue(item, out string? kept))
                    return Error(404, "SecretNotFound");
                if (recover)
                {
                    Secrets[item] = kept;
                    Deleted.Remove(item);
                    _restoring[item] = StepsToRestore;
                }

                if (recover)
                    return Json(new { id = Id(item), attributes = Attributes(item) });
                return Disabled.Contains(item) ? Error(403, "Forbidden", "SecretDisabled") : Json(DeletedItem(item));
            }

            object DeletedItem(string item) => new
            {
                id = Id(item),
                recoveryId = $"https://{uri.Host}/deletedsecrets/{item}",
                deletedDate = 1793043054,
                scheduledPurgeDate = 1793647854,
                attributes = Attributes(item)
            };
        }
    }
}
