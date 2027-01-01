using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using UnnecessaryGuardGuard;

namespace Supprocom.Secrets;

internal sealed class ParsedSecretDocument
{
    public ParsedSecretDocument(string path, string rawText)
    {
        Path = path;
        RawText = rawText;
    }

    public string Path { get; }

    public string RawText { get; }

    public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, EnvValue> Spans { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The settings of a SUPPROCOM_LOCAL_OPTIONS block, which only files from 0.1.x contain.</summary>
    public Dictionary<string, string>? OldBlock { get; set; }

    public (int First, int Last) OldBlockLines { get; set; }

    public string? SourceDirective { get; set; }

    /// <summary>
    /// The assignments in comments, such as <c>#OLD_PASSWORD=…</c> or <c>A=1 # was A=…</c>. They have no effect but may
    /// hold secrets.
    /// </summary>
    public List<(string Name, EnvValue Value)> Comments { get; } = [];
}

internal static partial class SecretDocumentParser
{
    internal const string SourceKey = "SUPPROCOM_SECRET_SOURCE";
    internal const string OldBlockKey = "SUPPROCOM_LOCAL_OPTIONS";

    private static readonly JsonDocumentOptions JsonOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = 128
    };

    private static readonly JsonReaderOptions JsonReaderOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = 128
    };

    public static ParsedSecretDocument Parse(string text, string path, bool legacy = false)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(path);

        string[] lines = SplitLines(text);
        var result = new ParsedSecretDocument(path, text);

        for (int index = 0; index < lines.Length; index++)
        {
            string line = lines[index];
            int start = line.Length - line.TrimStart().Length;
            // UGG override: UGG3105
            // Why: a blank line holds no setting.
            if (start == line.Length)
                continue;
            if (line[start] == '#')
            {
                if (ReadComment(lines, index, path, legacy) is { } comment)
                {
                    result.Comments.Add(comment);
                    index = comment.Value.LastLine;
                    start = comment.Value.End;
                }

                index = ReadMentions(lines, index, start, path, result.Comments);

                continue;
            }

            if (line.AsSpan(start).StartsWith("export", StringComparison.Ordinal) &&
                start + 6 < line.Length && line[start + 6] is ' ' or '\t')
            {
                start += 6;
            }

            int equalsIndex = line.IndexOf('=', start);
            if (equalsIndex <= start || line.AsSpan(start, equalsIndex - start).IsWhiteSpace())
                throw EnvGrammar.Error("InvalidDotenvAssignment", path, index, "Expected KEY=value.");

            string key = line[start..equalsIndex].Trim();
            ValidateKey(key, path, index);

            if (key.Equals(OldBlockKey, StringComparison.OrdinalIgnoreCase))
            {
                if (result.OldBlock is not null)
                    throw EnvGrammar.Error("DuplicateLocalOptions", path, index, $"{OldBlockKey} is already set.");

                (JsonElement block, int finalLine) = ReadLocalOptions(line[(equalsIndex + 1)..], lines, index, path);
                result.OldBlock = Flatten(block.EnumerateObject(), path, OldBlockKey);
                result.OldBlockLines = (index, finalLine);
                index = finalLine;
                continue;
            }

            EnvValue value = legacy
                ? EnvGrammar.ReadLegacyValue(lines, index, equalsIndex + 1, path)
                : EnvGrammar.ReadValue(lines, index, equalsIndex + 1, path);
            index = value.LastLine;
            ReadMentions(lines, index, value.End, path, result.Comments);

            if (key.Equals(SourceKey, StringComparison.OrdinalIgnoreCase))
            {
                if (result.SourceDirective is not null)
                    throw EnvGrammar.Error("DuplicateSecretSource", path, value.FirstLine, $"{SourceKey} is already set.");
                if (value.Text.Length == 0)
                    throw EnvGrammar.Error("EmptySecretSource", path, value.FirstLine, $"{SourceKey} is empty.");

                result.SourceDirective = value.Text;
                continue;
            }

            string configurationKey = NormalizeConfigurationKey(key);
            if (!result.Values.TryAdd(configurationKey, value.Text))
            {
                throw EnvGrammar.Error(
                    "DuplicateDotenvKey", path, value.FirstLine,
                    // Not the name: it may be a piece of a secret, such as a wrapped key that was pasted twice.
                    $"The name is already set on line {result.Spans[configurationKey].FirstLine + 1}.");
            }

            result.Spans.Add(configurationKey, value);
        }

        return result;
    }

    /// <summary>What comes before the text of a comment line; empty for any other line.</summary>
    internal static string CommentPrefix(string line)
    {
        int length = 0;
        while (length < line.Length && (line[length] == '#' || char.IsWhiteSpace(line[length])))
            length++;
        return line.AsSpan(0, length).Contains('#') ? line[..length] : "";
    }

    /// <summary>
    /// Reads a comment line as the assignment it would be without its '#', or returns <see langword="null"/> for a
    /// sentence. A quoted value may go on over the following lines if they are commented out in the same way.
    /// </summary>
    private static (string Name, EnvValue Value)? ReadComment(string[] lines, int index, string path, bool legacy)
    {
        string line = lines[index];
        string prefix = CommentPrefix(line);
        string text = line[prefix.Length..];
        int equals = text.IndexOf('=');
        if (equals < 0)
            return null;
        string key = text[..equals].Trim();
        if (key.StartsWith("export ", StringComparison.Ordinal))
            key = key[7..].TrimStart();
        if (!IsValidKey(key) || !key.Any(char.IsAsciiLetter) || key.Equals(SourceKey, StringComparison.OrdinalIgnoreCase))
            return null;

        string rest = text[(equals + 1)..].TrimEnd();
        string value = rest.TrimStart();
        if (value.Length == 0)
            return null;

        // Without a well-formed value the rest of the line is taken as it is, because it may still be a secret.
        int start = equals + 1 + rest.Length - value.Length;
        EnvValue read = (legacy ? TryRead(() => EnvGrammar.ReadLegacyValue([text], 0, equals + 1, path)) : null)
            ?? TryRead(() => EnvGrammar.ReadValue(value[0] is '"' or '\'' ? CommentBlock(lines, index, prefix) : [text], 0, equals + 1, path))
            ?? new EnvValue(value, 0, start, 0, start + value.Length);
        if (read.Text.Length == 0)
            return null;
        return (NormalizeConfigurationKey(key), new EnvValue(
            read.Text, index, read.Start + prefix.Length, index + read.LastLine, read.End + prefix.Length));
    }

    /// <summary>
    /// Reads the assignments inside a comment's text, from a column on. A value that isn't quoted goes on to the end of
    /// the line, because nothing says where a password stops. Returns the last line that belongs to the comment.
    /// </summary>
    private static int ReadMentions(string[] lines, int index, int start, string path, List<(string Name, EnvValue Value)> comments)
    {
        string prefix = CommentPrefix(lines[index]);
        while (Mention().Match(lines[index], start) is { Success: true } match)
        {
            start = match.Index + match.Length;
            string name = match.Groups["name"].Value;
            string rest = lines[index][start..].TrimEnd();
            string text = rest.TrimStart();
            if (!name.Any(char.IsLetter) || text.All(character => character is '=' or '-' or '*' or '#' or ' ') || name.Equals(SourceKey, StringComparison.OrdinalIgnoreCase))
                continue;

            int from = start + rest.Length - text.Length;
            int lastLine = index;
            start = from + text.Length;
            if (text[0] is '"' or '\'')
            {
                string[] block = prefix.Length == 0 ? [lines[index]] : CommentBlock(lines, index, prefix);
                if (TryRead(() => EnvGrammar.ReadValue(block, 0, from - prefix.Length, path)) is { } quoted)
                {
                    lastLine = index + quoted.LastLine;
                    start = quoted.End + prefix.Length;
                    text = string.Join('\n', block[..(quoted.LastLine + 1)])[(from - prefix.Length)..^(block[quoted.LastLine].Length - quoted.End)];
                }
            }

            string inner = text.Trim('"');
            comments.Add((NormalizeConfigurationKey(name), new EnvValue(
                EnvValueCipher.IsEncrypted(inner) ? inner : text, index, from, lastLine, start, IsExact: true)));
            index = lastLine;
        }

        return index;
    }

    // Not "a == b" or "a => b".
    [GeneratedRegex("""(?<![\w.-])(?<name>[\w.-]+)["'`]?[ \t]*[:+?]?=(?![=>])""")]
    private static partial Regex Mention();

    private static string[] CommentBlock(string[] lines, int index, string prefix) =>
        [.. lines.Skip(index).TakeWhile(item => item.StartsWith(prefix, StringComparison.Ordinal)).Select(item => item[prefix.Length..])];

    private static EnvValue? TryRead(Func<EnvValue> action)
    {
        try
        {
            return action();
        }
        catch (SupprocomSecretsException)
        {
            return null;
        }
    }

    [GuardBoundary]
    public static bool TryParseJsonObject(
        string text,
        string path,
        out JsonElement element)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(text, JsonOptions);
            bool isObject = document.RootElement.ValueKind == JsonValueKind.Object;
            element = isObject ? document.RootElement.Clone() : default;
            return isObject;
        }
        catch (JsonException)
        {
            element = default;
            return false;
        }
    }

    /// <summary>The members of a JSON object as settings under their configuration paths.</summary>
    [GuardBoundary]
    public static Dictionary<string, string> Flatten(IEnumerable<JsonProperty> properties, string path, string context)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in properties)
            Add(property.Name, property.Value);
        return values;

        [GuardBoundary]
        void Add(string key, JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object when element.GetPropertyCount() != 0:
                    foreach (JsonProperty property in element.EnumerateObject())
                        Add(key.Length == 0 ? property.Name : $"{key}:{property.Name}", property.Value);
                    return;
                case JsonValueKind.Array when element.GetArrayLength() != 0:
                    int index = 0;
                    foreach (JsonElement item in element.EnumerateArray())
                        Add($"{key}:{index++}", item);
                    return;
            }

            // Null and an empty object or array give an empty value.
            string value = element.ValueKind switch
            {
                JsonValueKind.String => element.GetString() ?? string.Empty,
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => element.GetRawText(),
                _ => string.Empty
            };
            string normalized = NormalizeConfigurationKey(key);
            if (!values.TryAdd(normalized, value))
                throw Error("FlatteningCollision", $"{context} in '{path}' contains duplicate configuration path '{normalized}'.");
        }
    }

    [GuardBoundary]
    private static (JsonElement Block, int FinalLine) ReadLocalOptions(
        string firstValue,
        string[] lines,
        int startLine,
        string path)
    {
        string first = firstValue.TrimStart();
        if (!first.StartsWith('{'))
        {
            throw Error(
                "InvalidLocalOptions",
                $"SUPPROCOM_LOCAL_OPTIONS in '{path}' at line {startLine + 1} must start with a JSON object.");
        }

        byte[] bytes = Encoding.UTF8.GetBytes(string.Join('\n', lines.Skip(startLine + 1).Prepend(first)));
        var reader = new Utf8JsonReader(bytes, isFinalBlock: true, new JsonReaderState(JsonReaderOptions));
        JsonElement block;
        try
        {
            block = JsonElement.ParseValue(ref reader);
        }
        catch (JsonException exception)
        {
            long line = startLine + (exception.LineNumber ?? 0) + 1;
            long column = (exception.BytePositionInLine ?? 0) + 1;
            throw Error("InvalidLocalOptions", $"JSON in '{path}' is invalid at line {line}, column {column}.");
        }

        int consumed = checked((int)reader.BytesConsumed);
        ValidateLocalOptionsSuffix(Encoding.UTF8.GetString(bytes.AsSpan(consumed)), path, startLine);

        return (block, startLine + bytes.AsSpan(0, consumed).Count((byte)'\n'));
    }

    private static void ValidateLocalOptionsSuffix(string suffix, string path, int startLine)
    {
        // The line breaks are already '\n'. Not SplitLines: it would accept a byte-order mark right behind the block.
        string[] lines = suffix.Split('\n');
        if (!string.IsNullOrWhiteSpace(lines[0]))
        {
            throw Error(
                "LocalOptionsMustBeFinal",
                $"{OldBlockKey} in '{path}' at line {startLine + 1} must be the final assignment.");
        }

        string? later = lines.Skip(1).Select(line => line.Trim()).FirstOrDefault(line => line.Length != 0 && line[0] != '#');
        if (later is null)
            return;
        if (later.Split('=', 2) is [var key, _] && key.Trim().Equals(OldBlockKey, StringComparison.OrdinalIgnoreCase))
            throw Error("DuplicateLocalOptions", $"Duplicate {OldBlockKey} assignment after its first block in '{path}'.");
        throw Error("LocalOptionsMustBeFinal", $"{OldBlockKey} in '{path}' must be the final assignment.");
    }

    internal static bool IsValidKey(string key) =>
        key.Length != 0 && key.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '.' or '-');

    private static void ValidateKey(string key, string path, int line)
    {
        // The rejected text may be part of a secret (a wrapped key, a pasted token), so it is never printed.
        if (!IsValidKey(key))
        {
            throw EnvGrammar.Error(
                "InvalidDotenvKey", path, line, "A name may contain only ASCII letters, digits, '_', '.' and '-'.");
        }
    }

    /// <summary>The lines of a document, without its byte-order mark, whatever its line endings are.</summary>
    internal static string[] SplitLines(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').TrimStart('\uFEFF').Split('\n');

    internal static string NormalizeConfigurationKey(string key) =>
        key.Replace("__", ":", StringComparison.Ordinal);

    internal static bool IsReservedConfigurationKey(string key) =>
        key.Equals(SourceKey, StringComparison.OrdinalIgnoreCase) ||
        key.Equals(OldBlockKey, StringComparison.OrdinalIgnoreCase);

    private static SupprocomSecretsException Error(string code, string message) =>
        new(code, message);
}
