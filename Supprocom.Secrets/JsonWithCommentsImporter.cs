using System.Text.Json;
using UnnecessaryGuardGuard;

namespace Supprocom.Secrets;

/// <summary>Turns a JSON settings file into an ordinary .env document.</summary>
internal static class JsonWithCommentsImporter
{
    [GuardBoundary]
    public static string Import(string text, string path)
    {
        JsonElement root = SecretDocumentParser.ParseJsonObjectElement(text, path, "JsonWithCommentsOnce import");
        string? source = null;
        JsonElement? block = null;
        var settings = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (property.Name.Equals(SecretDocumentParser.SourceKey, StringComparison.OrdinalIgnoreCase))
            {
                if (source is not null)
                    throw Error("DuplicateSecretSource", path, "contains more than one SUPPROCOM_SECRET_SOURCE property.");
                if (property.Value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(property.Value.GetString()))
                    throw Error("InvalidSecretSource", path, "needs a non-empty string as SUPPROCOM_SECRET_SOURCE.");
                source = property.Value.GetString();
            }
            else if (property.Name.Equals(SecretDocumentParser.OldBlockKey, StringComparison.OrdinalIgnoreCase))
            {
                if (block is not null)
                    throw Error("DuplicateLocalOptions", path, "contains more than one SUPPROCOM_LOCAL_OPTIONS property.");
                if (property.Value.ValueKind != JsonValueKind.Object)
                    throw Error("InvalidLocalOptions", path, "needs an object as SUPPROCOM_LOCAL_OPTIONS.");
                block = property.Value;
            }
            else if (!settings.TryAdd(property.Name, property.Value))
            {
                throw Error("FlatteningCollision", path, $"contains duplicate configuration path '{property.Name}'.");
            }
        }

        Dictionary<string, string> values = SecretDocumentParser.FlattenJsonObject(
            JsonSerializer.Serialize(settings), path, "JSON import");
        if (block is { } old)
        {
            foreach ((string key, string value) in SecretDocumentParser.FlattenJsonElement(old, path, SecretDocumentParser.OldBlockKey))
                values[key] = value;
        }

        return SecretDocumentSerializer.Serialize(values, source);
    }

    private static SupprocomSecretsException Error(string code, string path, string reason) =>
        new(code, $"JSON import in '{path}' {reason}");
}
