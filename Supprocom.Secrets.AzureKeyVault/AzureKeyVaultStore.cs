using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;

namespace Supprocom.Secrets.AzureKeyVault;

/// <summary>The secrets of one vault, under the names the app uses.</summary>
internal sealed partial class AzureKeyVaultStore(SecretClient client, int parallelRequests) : ISecretStore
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
        RecoverDeletedSecretOperation restore;
        try
        {
            restore = await client.StartRecoverDeletedSecretAsync(name, cancellationToken).ConfigureAwait(false);
        }
        catch (RequestFailedException exception) when (exception.Status == (int)HttpStatusCode.Forbidden)
        {
            throw new SecretStoreException(
                SecretStoreFailure.AccessDenied,
                $"'{name}' was deleted, and Azure still keeps it. This account may not restore it, so somebody has to restore or purge it.",
                exception);
        }

        await AfterAChangeAsync(
            name,
            $"'{name}' was deleted, and the vault began to restore it, so its old value may be back. The new value wasn't saved",
            () => restore.WaitForCompletionAsync(cancellationToken).AsTask()).ConfigureAwait(false);
        if (restore.Value.Enabled == false)
        {
            throw new SecretStoreException(
                SecretStoreFailure.RequestFailed,
                $"'{name}' was deleted, and Azure still kept it, so it was restored. It was disabled when it was deleted, so it is disabled again. Enable it in the vault first.");
        }

        await AfterAChangeAsync(
            name,
            $"'{name}' was restored, so its old value is back in the vault, and saving the new value failed",
            () => client.SetSecretAsync(name, value, cancellationToken)).ConfigureAwait(false);
    }

    // The vault has already changed something, so a later failure is never a refusal.
    private static async Task AfterAChangeAsync(string name, string done, Func<Task> request)
    {
        try
        {
            await ChangeAsync(name, request).ConfigureAwait(false);
        }
        catch (SecretStoreException exception)
        {
            SecretStoreFailure failure = exception.Failure == SecretStoreFailure.Rejected ? SecretStoreFailure.RequestFailed : exception.Failure;
            throw new SecretStoreException(failure, $"{done}: {exception.Message}", exception);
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
                return; // The vault has no such secret, which is what was asked for.
            }

            // Until this ends, the vault may still give the secret out.
            await AfterAChangeAsync(
                name,
                $"the vault began to delete '{name}', but didn't confirm that it's done",
                () => deletion.WaitForCompletionAsync(cancellationToken).AsTask()).ConfigureAwait(false);
        });
    }

    private static Task RunAsync(string? secret, Func<Task> request) => RunAsync(secret, false, request);

    // A save or delete also says whether the vault refused it, so that nothing was changed.
    private static Task ChangeAsync(string secret, Func<Task> request) => RunAsync(secret, true, request);

    /// <summary>Runs one request and names the cause when it fails. The service's own text isn't passed on.</summary>
    private static async Task RunAsync(string? secret, bool change, Func<Task> request)
    {
        string what = secret is null ? "listing the secrets" : $"the secret '{secret}'";
        try
        {
            await request().ConfigureAwait(false);
        }
        catch (AuthenticationFailedException exception)
        {
            string code = EntraError().Match(exception.Message) is { Success: true } match ? $" ({match.Value})" : "";
            throw new SecretStoreException(
                SecretStoreFailure.SignInFailed, $"no Azure sign-in worked on this machine{code}.", exception);
        }
        catch (RequestFailedException exception)
        {
            throw Explain(exception, secret, what, change);
        }
        catch (AggregateException exception) when (exception.InnerExceptions.OfType<RequestFailedException>().FirstOrDefault() is { } last)
        {
            throw Explain(last, secret, what, change); // The client gave up after its retries.
        }
    }

    private static SecretStoreException Explain(RequestFailedException exception, string? secret, string what, bool change)
    {
        string answer = $"{exception.Status}{(exception.ErrorCode is { } code ? $" {code}" : "")}";
        if (change && ConflictOf(exception) is "ObjectIsBeingDeleted" or "ObjectIsBeingRecovered")
        {
            string doing = ConflictOf(exception) == "ObjectIsBeingDeleted" ? "deleting" : "restoring";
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
            // A request that the vault gave up waiting for may still have reached it.
            >= HttpStatusCode.BadRequest and < HttpStatusCode.InternalServerError and not HttpStatusCode.RequestTimeout when change =>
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
