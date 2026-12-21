using System.Globalization;
using System.Text;

namespace Supprocom.Secrets;

/// <summary>Reads and writes one value of an ordinary .env file. Errors name a line, never its content.</summary>
internal static class EnvGrammar
{
    /// <summary>Reads the value that starts at <paramref name="column"/>; a quoted value may end on a later line.</summary>
    public static string ReadValue(string[] lines, ref int line, int column, string path)
    {
        string text = lines[line];
        while (column < text.Length && char.IsWhiteSpace(text[column]))
            column++;

        if (column == text.Length || text[column] is not ('"' or '\''))
            return ReadUnquoted(text, column);

        int firstLine = line;
        char quote = text[column++];
        var value = new StringBuilder();
        while (true)
        {
            if (column == text.Length)
            {
                if (++line == lines.Length)
                    throw Error("InvalidQuotedValue", path, firstLine, "The quoted value is never closed.");
                value.Append('\n');
                text = lines[line];
                column = 0;
                continue;
            }

            char current = text[column++];
            if (current == quote)
                break;
            if (current == '\\' && column < text.Length)
                column += quote == '"' ? ReadEscape(text, column, value) : ReadSingleQuotedEscape(text, column, value);
            else
                value.Append(current);
        }

        string rest = text[column..].TrimStart();
        if (rest.Length != 0 && rest[0] != '#')
            throw Error("InvalidQuotedValue", path, line, "Only a comment may follow the closing quote.");
        return value.ToString();
    }

    /// <summary>Writes a value so that every common .env reader returns the same text.</summary>
    public static string WriteValue(string value)
    {
        if (value.AsSpan().IndexOfAny("\\\"$`\n\r\t") < 0)
            return $"\"{value}\"";
        if (value.AsSpan().IndexOfAny("'\r") < 0 && !value.EndsWith('\\') && !value.Contains("\\'", StringComparison.Ordinal))
            return $"'{value}'";

        var text = new StringBuilder("\"");
        foreach (char current in value)
        {
            _ = current switch
            {
                '\\' => text.Append("\\\\"),
                '"' => text.Append("\\\""),
                '$' => text.Append("\\$"),
                '\n' => text.Append("\\n"),
                '\r' => text.Append("\\r"),
                '\t' => text.Append("\\t"),
                _ => text.Append(current)
            };
        }

        return text.Append('"').ToString();
    }

    private static string ReadUnquoted(string text, int start)
    {
        for (int index = start; index < text.Length; index++)
        {
            if (text[index] == '#' && index > 0 && char.IsWhiteSpace(text[index - 1]))
                return text[start..index].Trim();
        }

        return text[start..].Trim();
    }

    private static int ReadSingleQuotedEscape(string text, int column, StringBuilder value)
    {
        if (text[column] != '\'')
        {
            value.Append('\\');
            return 0;
        }

        value.Append('\'');
        return 1;
    }

    // The JSON escapes stay, so every file written by 0.1.x reads the same. An unknown escape keeps its backslash.
    private static int ReadEscape(string text, int column, StringBuilder value)
    {
        switch (text[column])
        {
            case 'n': value.Append('\n'); return 1;
            case 'r': value.Append('\r'); return 1;
            case 't': value.Append('\t'); return 1;
            case 'b': value.Append('\b'); return 1;
            case 'f': value.Append('\f'); return 1;
            case '"' or '\\' or '/' or '$': value.Append(text[column]); return 1;
            case 'u' when column + 5 <= text.Length &&
                          ushort.TryParse(text.AsSpan(column + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort unit):
                value.Append((char)unit);
                return 5;
            default: value.Append('\\'); return 0;
        }
    }

    internal static SupprocomSecretsException Error(string code, string path, int line, string reason) =>
        new(code, $"'{path}' line {line + 1}: {reason}");
}
