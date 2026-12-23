using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Secrets;

namespace Supprocom.Secrets.AzureKeyVault;

/// <summary>What is known about the attempts of one request.</summary>
internal sealed class Attempts
{
    /// <summary>One of them may have reached the vault, and no clear answer to it arrived.</summary>
    public bool Unanswered { get; set; }
}

/// <summary>
/// Azure's client sends a request again when it gets no answer, and only the last answer comes back. This policy sees every
/// attempt and notes one that may have reached the vault without a clear answer.
/// </summary>
internal sealed class LostAnswerPolicy : HttpPipelinePolicy
{
    private const string Property = "Supprocom.Secrets.Attempts";

    private static readonly LostAnswerPolicy Instance = new();

    // The app can give the same options to several adapters. Each of them gets this policy once.
    private static readonly ConditionalWeakTable<SecretClientOptions, LostAnswerPolicy> Added = [];

    public static SecretClientOptions AddTo(SecretClientOptions options)
    {
        lock (Added)
        {
            if (Added.TryAdd(options, Instance))
                options.AddPolicy(Instance, HttpPipelinePosition.PerRetry);
        }

        return options;
    }

    /// <summary>Notes the attempts of the requests that are sent until the result is disposed.</summary>
    public static IDisposable Watch(Attempts attempts) =>
        HttpPipeline.CreateHttpMessagePropertiesScope(new Dictionary<string, object?> { [Property] = attempts });

    public override async ValueTask ProcessAsync(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline)
    {
        try
        {
            await ProcessNextAsync(message, pipeline).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            NoteError(message, exception);
            throw;
        }

        NoteAnswer(message);
    }

    public override void Process(HttpMessage message, ReadOnlyMemory<HttpPipelinePolicy> pipeline)
    {
        try
        {
            ProcessNext(message, pipeline);
        }
        catch (Exception exception)
        {
            NoteError(message, exception);
            throw;
        }

        NoteAnswer(message);
    }

    private static void NoteError(HttpMessage message, Exception exception)
    {
        for (Exception? cause = exception; cause is not null; cause = cause.InnerException)
        {
            // Nothing was sent when the name couldn't be looked up or no connection was made.
            if (cause is HttpRequestException
                {
                    HttpRequestError: HttpRequestError.NameResolutionError or HttpRequestError.ConnectionError
                        or HttpRequestError.SecureConnectionError
                })
            {
                return;
            }
        }

        Note(message);
    }

    // A timeout or a server error doesn't say whether the vault did what was asked. Any other answer does.
    private static void NoteAnswer(HttpMessage message)
    {
        if ((HttpStatusCode)message.Response.Status is HttpStatusCode.RequestTimeout or >= HttpStatusCode.InternalServerError)
            Note(message);
    }

    private static void Note(HttpMessage message)
    {
        // Without the property, nobody is watching: the app's own client, or a load.
        if (!message.TryGetProperty(Property, out object? value))
            return;
        Attempts attempts = value as Attempts ??
            throw new UnreachableException($"Only this class sets {Property}, and always to an object of its own.");
        attempts.Unanswered = true;
    }
}
