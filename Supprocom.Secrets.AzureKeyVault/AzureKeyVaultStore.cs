using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;

namespace Supprocom.Secrets.AzureKeyVault;

/// <summary>The secrets of one vault, under the names the app uses.</summary>
internal sealed partial class AzureKeyVaultStore(SecretClient client, int parallelRequests, TimeSpan pause) : ISecretStore
{
    public IReadOnlyDictionary<string, string> DisabledSecrets { get; private set; } = new Dictionary<string, string>();

    /// <summary>Loads every enabled secret and names the disabled ones. A secret that can't be read fails the whole load.</summary>
    public async Task<IReadOnlyDictionary<string, string>> LoadAsync(CancellationToken cancellationToken = default)
    {
        var names = new List<string>();
        var disabled = new List<string>();
        await RunAsync(null, async () =>
        {
            await foreach (SecretProperties secret in client.GetPropertiesOfSecretsAsync(cancellationToken).ConfigureAwait(false))
            {
                (secret.Enabled == false ? disabled : names).Add(secret.Name);
            }
        }).ConfigureAwait(false);
        DisabledSecrets = disabled.ToDictionary(VaultNames.ToKey, StringComparer.OrdinalIgnoreCase);

        var settings = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var options = new ParallelOptions { MaxDegreeOfParallelism = parallelRequests, CancellationToken = cancellationToken };
        await Parallel.ForEachAsync(names, options, async (name, token) =>
            await RunAsync(name, async () =>
            {
                KeyVaultSecret secret = await client.GetSecretAsync(name, cancellationToken: token).ConfigureAwait(false);
                settings[VaultNames.ToKey(name)] = secret.Value;
            }).ConfigureAwait(false)).ConfigureAwait(false);
        return settings;
    }

    public Task SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        string name = VaultNames.ToVault(key);
        return ChangeAsync(name, async () =>
        {
            try
            {
                await client.SetSecretAsync(name, value, cancellationToken).ConfigureAwait(false);
            }
            catch (RequestFailedException exception) when (ConflictOf(exception) == "ObjectIsDeletedButRecoverable")
            {
                await RestoreAndSetAsync(name, value, cancellationToken).ConfigureAwait(false);
            }
        });
    }

    // Azure keeps a deleted secret for a while, and its name can only be used again after restoring or purging it.
    private async Task RestoreAndSetAsync(string name, string value, CancellationToken cancellationToken)
    {
        // Until the save below, the new value hasn't been sent, so every failure means that it wasn't saved.
        RecoverDeletedSecretOperation? started = null;
        var restoring = new Attempts();
        try
        {
            await RunAsync(name, restoring, async () =>
                started = await client.StartRecoverDeletedSecretAsync(name, cancellationToken).ConfigureAwait(false)).ConfigureAwait(false);
        }
        catch (SecretStoreException exception)
        {
            string begun = restoring.Unanswered ? " The restore may have begun, so the old value may be back in the vault." : "";
            throw exception.Failure == SecretStoreFailure.AccessDenied
                ? new SecretStoreException(
                    SecretStoreFailure.AccessDenied,
                    $"'{name}' was deleted, and Azure still keeps it. This account may not restore it, so somebody has to restore or purge it.",
                    exception)
                : new SecretStoreException(
                    SecretStoreFailure.Rejected,
                    $"'{name}' was deleted, and the request to restore it failed. The new value wasn't saved: {exception.Message}{begun}",
                    exception);
        }

        RecoverDeletedSecretOperation restore = started ??
            throw new UnreachableException("The request to restore ended without an error, so it returned an operation.");
        await NextStepAsync(
            name,
            _ => SecretStoreFailure.Rejected,
            $"'{name}' was deleted, and the vault began to restore it, so its old value may be back. The new value wasn't saved",
            () => restore.WaitForCompletionAsync(cancellationToken).AsTask()).ConfigureAwait(false);
        if (restore.Value.Enabled == false)
        {
            throw new SecretStoreException(
                SecretStoreFailure.Rejected,
                $"'{name}' was deleted, and Azure still kept it, so it was restored. It was disabled when it was deleted, so it is disabled again. Enable it in the vault first.");
        }

        await NextStepAsync(
            name,
            failure => failure,
            $"'{name}' was restored with its old value, and saving the new value failed",
            () => SaveWhenRestoredAsync(name, value, cancellationToken)).ConfigureAwait(false);
    }

    // The vault can still answer that it is restoring, although the wait for that has ended: the client also takes a
    // refusal to read the secret as the end. The caller's token ends the tries, and the app's own retry delay sets the pause.
    private async Task SaveWhenRestoredAsync(string name, string value, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                await client.SetSecretAsync(name, value, cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (RequestFailedException exception) when (ConflictOf(exception) == "ObjectIsBeingRecovered")
            {
                await Task.Delay(pause, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    // A request that follows one that the vault has accepted. What its failure means depends on the step before it.
    private static async Task NextStepAsync(
        string name, Func<SecretStoreFailure, SecretStoreFailure> meaning, string done, Func<Task> request)
    {
        try
        {
            await ChangeAsync(name, request).ConfigureAwait(false);
        }
        catch (SecretStoreException exception)
        {
            throw new SecretStoreException(meaning(exception.Failure), $"{done}: {exception.Message}", exception);
        }
    }

    public Task DeleteAsync(string key, CancellationToken cancellationToken = default)
    {
        string name = VaultNames.ToVault(key);
        return ChangeAsync(name, async () =>
        {
            DeleteSecretOperation deletion;
            // UGG override: UGG3106
            // Why: a secret that the vault doesn't have is what a delete asks for, so there is nothing to report.
            try
            {
                deletion = await client.StartDeleteSecretAsync(name, cancellationToken).ConfigureAwait(false);
            }
            catch (RequestFailedException exception) when (exception is { Status: (int)HttpStatusCode.NotFound, ErrorCode: "SecretNotFound" })
            {
                return;
            }

            // Until this ends, the vault may still give the secret out.
            await NextStepAsync(
                name,
                _ => SecretStoreFailure.RequestFailed,
                $"the vault began to delete '{name}', but didn't confirm that it's done",
                () => deletion.WaitForCompletionAsync(cancellationToken).AsTask()).ConfigureAwait(false);
        });
    }

    private static Task RunAsync(string? secret, Func<Task> request) => RunAsync(secret, null, request);

    // A save or delete also says whether the vault refused it, so that the value wasn't saved or deleted.
    private static Task ChangeAsync(string secret, Func<Task> request) => RunAsync(secret, new Attempts(), request);

    /// <summary>Runs one request and names the cause when it fails. The service's own text isn't passed on.</summary>
    private static async Task RunAsync(string? secret, Attempts? attempts, Func<Task> request)
    {
        bool change = attempts is not null;
        string what = secret is null ? "listing the secrets" : $"the secret '{secret}'";
        try
        {
            using (attempts is null ? null : LostAnswerPolicy.Watch(attempts))
                await request().ConfigureAwait(false);
        }
        catch (AuthenticationFailedException exception)
        {
            throw Settle(NoSignIn(exception), attempts);
        }
        catch (RequestFailedException exception)
        {
            throw Settle(Explain(exception, secret, what, change), attempts);
        }
        // The client gave up after its retries. What the last attempt got is the answer.
        catch (AggregateException exception) when (exception.InnerExceptions is [.., AuthenticationFailedException last])
        {
            throw Settle(NoSignIn(last), attempts);
        }
        catch (AggregateException exception) when (exception.InnerExceptions.OfType<RequestFailedException>().LastOrDefault() is { } last)
        {
            throw Settle(Explain(last, secret, what, change), attempts);
        }
    }

    // After an attempt that may have reached the vault, no later answer shows that nothing was changed.
    private static SecretStoreException Settle(SecretStoreException failure, Attempts? attempts)
    {
        bool saysUnknown = failure.Failure is SecretStoreFailure.RequestFailed or SecretStoreFailure.Unreachable;
        return attempts is { Unanswered: true } && (!saysUnknown || failure.InnerException is RequestFailedException { Status: (int)HttpStatusCode.TooManyRequests })
            ? new(SecretStoreFailure.RequestFailed, $"{failure.Message} An earlier attempt got no clear answer.", failure.InnerException)
            : failure;
    }

    private static SecretStoreException NoSignIn(AuthenticationFailedException exception)
    {
        string code = EntraError().Match(exception.Message) is { Success: true } match ? $" ({match.Value})" : "";
        return new(SecretStoreFailure.SignInFailed, $"no Azure sign-in worked on this machine{code}.", exception);
    }

    private static SecretStoreException Explain(RequestFailedException exception, string? secret, string what, bool change)
    {
        string answer = $"{exception.Status}{(exception.ErrorCode is { } code ? $" {code}" : "")}";
        if (change && ConflictOf(exception) is ("ObjectIsBeingDeleted" or "ObjectIsBeingRecovered") and { } conflict)
        {
            string doing = conflict == "ObjectIsBeingDeleted" ? "deleting" : "restoring";
            return new(SecretStoreFailure.Rejected, $"Azure is still {doing} {what}. Try again in a moment.", exception);
        }

        return (HttpStatusCode)exception.Status switch
        {
            0 when HasUnknownHost(exception) =>
                new(SecretStoreFailure.NotFound, "there is no vault with this name, or this machine can't look it up.", exception),
            0 => new(SecretStoreFailure.Unreachable, "the vault didn't answer.", exception),
            HttpStatusCode.Unauthorized => new(SecretStoreFailure.SignInFailed, $"the vault didn't accept the sign-in ({answer}).", exception),
            HttpStatusCode.Forbidden => new(SecretStoreFailure.AccessDenied, $"the signed-in account has no access to {what} ({answer}).", exception),
            HttpStatusCode.NotFound when secret is not null => new(SecretStoreFailure.SecretNotFound, $"there is no secret '{secret}' in the vault.", exception),
            HttpStatusCode.NotFound => new(SecretStoreFailure.NotFound, $"there is no vault at this address ({answer}).", exception),
            // After a timeout or a retry's "too many requests", an earlier attempt may still have reached the vault.
            >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError
                and not (HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests) when change =>
                new(SecretStoreFailure.Rejected, $"the vault refused to change {what} ({answer}).", exception),
            _ => new(SecretStoreFailure.RequestFailed, $"{what} failed ({answer}).", exception)
        };
    }

    /// <summary>Key Vault names the kind of conflict only in the inner error of its answer.</summary>
    private static string? ConflictOf(RequestFailedException exception) =>
        exception.Status == (int)HttpStatusCode.Conflict && exception.GetRawResponse() is { } response &&
        ConflictCode().Match(response.Content.ToString()) is { Success: true } match
            ? match.Groups[1].Value
            : null;

    private static bool HasUnknownHost(Exception? exception)
    {
        for (; exception is not null; exception = exception.InnerException)
        {
            if (exception is SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData })
                return true;
        }

        return false;
    }

    [GeneratedRegex("""
        "code"\s*:\s*"(ObjectIs\w+)"
        """)]
    private static partial Regex ConflictCode();

    [GeneratedRegex(@"AADSTS\d+")]
    private static partial Regex EntraError();
}
