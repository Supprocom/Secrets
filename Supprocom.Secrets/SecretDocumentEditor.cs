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
        // Each line with its own line end, numbered as the parser numbers them.
        List<(string Body, string Ending)> lines = SplitLinesWithEndings(document);
        (string body, string ending) = lines[span.LastLine];
        string behind = body[span.End..].TrimStart(' ', '\t');
        lines.RemoveRange(span.FirstLine, span.LastLine - span.FirstLine + 1);
        if (behind.StartsWith('#'))
            lines.Insert(span.FirstLine, (behind, ending));
        // Not Join: every byte-order mark stays.
        return document[..^document.TrimStart('\uFEFF').Length] + string.Concat(lines.Select(line => line.Body + line.Ending));
    }

    /// <summary>Sets or removes several values in one pass. New names go to the end, in the order given.</summary>
    public static string Apply(
        string document,
        string path,
        IEnumerable<KeyValuePair<string, string?>> changes)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path);
        List<(string Body, string Ending)> lines = SplitLinesWithEndings(document);
        string defaultEnding = DefaultEnding(document);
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

        Rewrite(lines, known, defaultEnding);
        if (added.Count != 0)
        {
            if (lines is [.., ("", "")])
                lines.RemoveAt(lines.Count - 1);
            else if (lines.Count != 0 && lines[^1].Ending.Length == 0)
                lines[^1] = (lines[^1].Body, defaultEnding);
            foreach (string line in added)
                lines.Add((line, defaultEnding));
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
        List<(string Body, string Ending)> lines = SplitLinesWithEndings(document);
        var known = new List<(EnvValue Span, string? Value)>();
        foreach ((string name, EnvValue span) in parsed.Spans.Select(item => (item.Key, item.Value)).Concat(parsed.Comments))
        {
            if (replace(name, span.Text) is { } value)
                known.Add((span, value));
        }

        Rewrite(lines, known, DefaultEnding(document));
        return Join(lines, document);
    }

    /// <summary>The text with the byte-order mark and the line endings that the document had.</summary>
    private static string Join(List<(string Body, string Ending)> lines, string document) =>
        (document.StartsWith('\uFEFF') ? "\uFEFF" : "") + string.Concat(lines.Select(line => line.Body + line.Ending));

    private static string DefaultEnding(string document)
    {
        int first = document.IndexOf('\n');
        return first > 0 && document[first - 1] == '\r' ? "\r\n" : "\n";
    }

    private static List<(string Body, string Ending)> SplitLinesWithEndings(string text)
    {
        string content = text.TrimStart('\uFEFF');
        var lines = new List<(string Body, string Ending)>();
        int start = 0;
        for (int i = 0; i < content.Length; i++)
        {
            char c = content[i];
            if (c == '\r')
            {
                bool crlf = content.AsSpan(i).StartsWith("\r\n", StringComparison.Ordinal);
                lines.Add((content[start..i], crlf ? "\r\n" : "\r"));
                if (crlf)
                    i++;
                start = i + 1;
            }
            else if (c == '\n')
            {
                lines.Add((content[start..i], "\n"));
                start = i + 1;
            }
        }

        lines.Add((content[start..], ""));
        return lines;
    }

    private static void Rewrite(List<(string Body, string Ending)> lines, List<(EnvValue Span, string? Value)> known, string defaultEnding)
    {
        // From the end up, so that the earlier positions stay valid.
        foreach ((EnvValue span, string? value) in known.OrderByDescending(item => item.Span.FirstLine).ThenByDescending(item => item.Span.Start))
        {
            string before = lines[span.FirstLine].Body[..span.Start];
            string after = lines[span.LastLine].Body[span.End..];
            string lastEnding = lines[span.LastLine].Ending;
            lines.RemoveRange(span.FirstLine, span.LastLine - span.FirstLine + 1);
            if (value is not null)
            {
                string gap = after.StartsWith('#') ? " " : "";
                string written = span.IsExact && !EnvValueCipher.IsEncrypted(value) ? value : EnvGrammar.WriteValue(value);
                string text = before + written + gap + after;
                string[] inserted = text.Replace("\n", "\n" + SecretDocumentParser.CommentPrefix(before), StringComparison.Ordinal).Split('\n');
                var replacements = new (string Body, string Ending)[inserted.Length];
                for (int i = 0; i < inserted.Length; i++)
                    replacements[i] = (inserted[i], i == inserted.Length - 1 ? lastEnding : defaultEnding);
                lines.InsertRange(span.FirstLine, replacements);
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
