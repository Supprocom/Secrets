using System.Text.RegularExpressions;

namespace Supprocom.Secrets;

/// <summary>Changes single values and leaves every other character, comments and order included, as it is.</summary>
internal static class SecretDocumentEditor
{
    /// <summary>Sets one value; <see langword="null"/> removes its assignment.</summary>
    public static string Set(string document, string path, string name, string? value) =>
        Apply(document, path, [new(name, value)]);

    /// <summary>
    /// The text without the assignment of one setting, every other character as it was, or <see langword="null"/> when
    /// it has none. A comment behind the value stays.
    /// </summary>
    public static string? Remove(string document, string path, string name)
    {
        if (!SecretDocumentParser.Parse(document, path).Spans.TryGetValue(name, out EnvValue span))
            return null;
        string text = document.TrimStart('\uFEFF');
        // Each line with its own line end, numbered as the parser numbers them.
        List<string> lines = [.. Regex.Split(text, "(?<=\n)|(?<=\r)(?!\n)")];
        string behind = lines[span.LastLine][span.End..].TrimStart(' ', '\t');
        lines.RemoveRange(span.FirstLine, span.LastLine - span.FirstLine + 1);
        if (behind.StartsWith('#'))
            lines.Insert(span.FirstLine, behind);
        return document[..^text.Length] + string.Concat(lines);
    }

    /// <summary>Sets or removes several values in one pass. New names go to the end, in the order given.</summary>
    public static string Apply(
        string document,
        string path,
        IEnumerable<KeyValuePair<string, string?>> changes)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path);
        List<string> lines = [.. SecretDocumentParser.SplitLines(document)];
        var added = new List<string>();
        var known = new List<(EnvValue Span, string? Value)>();
        foreach ((string name, string? value) in changes)
        {
            if (parsed.Spans.TryGetValue(name, out EnvValue span))
                known.Add((span, value));
            else if (value is not null)
                added.Add($"{EnvironmentName(name, path)}={EnvGrammar.WriteValue(value)}");
        }

        if (parsed.OldBlock is not null)
            known.Add((new EnvValue("", parsed.OldBlockLines.First, 0, parsed.OldBlockLines.Last, 0), null));

        Rewrite(lines, known);
        if (added.Count != 0)
        {
            if (lines is [.., ""])
                lines.RemoveAt(lines.Count - 1);
            lines.AddRange(added);
            lines.Add("");
        }

        return Join(lines, document);
    }

    /// <summary>
    /// Turns text from 0.1.x into an ordinary .env: values keep the meaning they had, and the JSON block becomes
    /// ordinary lines. Where the block and a line set the same name, the block's value stays, as in 0.1.x.
    /// </summary>
    public static string Modernize(string document, string path, bool legacy)
    {
        if (legacy)
            document = Transform(document, path, (_, value) => value, legacy: true);
        return SecretDocumentParser.Parse(document, path).OldBlock is { } block
            ? Apply(document, path, block.Select(item => new KeyValuePair<string, string?>(item.Key, item.Value)))
            : document;
    }

    /// <summary>Replaces every value, those in comments too. <see langword="null"/> leaves one as it is.</summary>
    public static string Transform(string document, string path, Func<string, string, string?> replace, bool legacy = false)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path, legacy);
        List<string> lines = [.. SecretDocumentParser.SplitLines(document)];
        var known = new List<(EnvValue Span, string? Value)>();
        foreach ((string name, EnvValue span) in parsed.Spans.Select(item => (item.Key, item.Value)).Concat(parsed.Comments))
        {
            if (replace(name, span.Text) is { } value)
                known.Add((span, value));
        }

        Rewrite(lines, known);
        return Join(lines, document);
    }

    /// <summary>The text with the byte-order mark and the line endings that the document had.</summary>
    private static string Join(List<string> lines, string document)
    {
        int first = document.IndexOf('\n');
        return (document.StartsWith('\uFEFF') ? "\uFEFF" : "") + string.Join(first > 0 && document[first - 1] == '\r' ? "\r\n" : "\n", lines);
    }

    private static void Rewrite(List<string> lines, List<(EnvValue Span, string? Value)> known)
    {
        // From the end up, so that the earlier positions stay valid.
        foreach ((EnvValue span, string? value) in known.OrderByDescending(item => item.Span.FirstLine).ThenByDescending(item => item.Span.Start))
        {
            string before = lines[span.FirstLine][..span.Start];
            string after = lines[span.LastLine][span.End..];
            lines.RemoveRange(span.FirstLine, span.LastLine - span.FirstLine + 1);
            if (value is not null)
            {
                string gap = after.StartsWith('#') ? " " : "";
                string written = span.IsExact && !EnvValueCipher.IsEncrypted(value) ? value : EnvGrammar.WriteValue(value);
                string text = before + written + gap + after;
                lines.InsertRange(span.FirstLine, text.Replace("\n", "\n" + SecretDocumentParser.CommentPrefix(before), StringComparison.Ordinal).Split('\n'));
            }
        }
    }

    private static string EnvironmentName(string name, string path)
    {
        string text = name.Replace(":", "__", StringComparison.Ordinal);
        if (!SecretDocumentParser.IsValidKey(text) || SecretDocumentParser.IsReservedConfigurationKey(text))
        {
            throw new SupprocomSecretsException(
                "InvalidDotenvKey",
                $"'{name}' can't be a name in '{path}'. A name may contain only ASCII letters, digits, '_', '.' and '-'.");
        }

        return text;
    }
}
