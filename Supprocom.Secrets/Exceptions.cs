namespace Supprocom.Secrets;

public sealed class SupprocomSecretsException : InvalidOperationException
{
    public SupprocomSecretsException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    public SupprocomSecretsException(string code, string message, Exception innerException)
        : base(message, innerException)
    {
        Code = code;
    }

    public string Code { get; }
}

/// <summary>Why a secret store couldn't be used.</summary>
public enum SecretStoreFailure
{
    SignInFailed,
    AccessDenied,
    NotFound,
    Unreachable,
    RequestFailed,
    SecretNotFound,

    /// <summary>The store refused to save or delete, and nothing was changed.</summary>
    Rejected
}

/// <summary>
/// Thrown by a provider adapter to say why its store can't be used. The message is shown to the user, so it must never
/// contain a secret value.
/// </summary>
public sealed class SecretStoreException(SecretStoreFailure failure, string message, Exception? innerException = null)
    : Exception(message, innerException)
{
    public SecretStoreFailure Failure { get; } = failure;
}
