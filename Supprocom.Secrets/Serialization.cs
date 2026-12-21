using System.Text;

namespace Supprocom.Secrets;

/// <summary>Writes settings as a new .env document, sorted by name.</summary>
internal static class SecretDocumentSerializer
{
    public static string Serialize(IEnumerable<KeyValuePair<string, string>> values, string? sourceDirective = null)
    {
        var builder = new StringBuilder();
        foreach ((string key, string value) in Normalize(values).OrderBy(item => item.Key, StringComparer.OrdinalIgnoreCase))
            builder.Append($"{key.Replace(":", "__", StringComparison.Ordinal)}={EnvGrammar.WriteValue(value)}\n");
        if (sourceDirective is not null)
            builder.Append($"{SecretDocumentParser.SourceKey}={EnvGrammar.WriteValue(sourceDirective)}\n");
        return builder.ToString();
    }

    public static Dictionary<string, string> Normalize(IEnumerable<KeyValuePair<string, string>> values)
    {
        ArgumentNullException.ThrowIfNull(values);

        var normalized = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, string> item in values)
        {
            ArgumentNullException.ThrowIfNull(item.Key);
            ArgumentNullException.ThrowIfNull(item.Value);

            string key = SecretDocumentParser.NormalizeConfigurationKey(item.Key);
            if (SecretDocumentParser.IsReservedConfigurationKey(key))
            {
                throw new SupprocomSecretsException(
                    "DetachedStructuredEditingUnsupported",
                    "Structured settings cannot contain SUPPROCOM_SECRET_SOURCE or SUPPROCOM_LOCAL_OPTIONS.");
            }

            if (!normalized.TryAdd(key, item.Value))
            {
                throw new SupprocomSecretsException(
                    "DuplicateDotenvKey",
                    $"Duplicate configuration key '{item.Key}' in detached settings.");
            }
        }

        return normalized;
    }
}
