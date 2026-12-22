namespace Supprocom.Secrets;

/// <summary>Something the app's owner should know that doesn't stop the app. It never contains a value.</summary>
/// <param name="Code">A stable name for the kind of notice, such as <c>FileEncrypted</c> or <c>FileReset</c>.</param>
/// <param name="Message">What happened and what to do about it.</param>
public sealed record SupprocomSecretsNotice(string Code, string Message)
{
    /// <summary>The names of the settings concerned, if any.</summary>
    public IReadOnlyList<string> Keys { get; init; } = [];

    internal static void Write(SupprocomSecretsNotice notice) =>
        Console.Error.WriteLine($"Supprocom.Secrets: {notice.Message} ({notice.Code})");
}
