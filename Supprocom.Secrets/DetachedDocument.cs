using System.Text;

namespace Supprocom.Secrets;

/// <summary>
/// One normalized .NET configuration setting in a detached dotenv document.
/// </summary>
public sealed record SupprocomSecretSetting(string Key, string Value)
{
    // The generated ToString would put the value into every log line or message that names a setting.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Key = ").Append(Key);
        return true;
    }
}
