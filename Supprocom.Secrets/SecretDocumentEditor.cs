namespace Supprocom.Secrets;

/// <summary>Changes single values and leaves every other character, comments and order included, as it is.</summary>
internal static class SecretDocumentEditor
{
    /// <summary>Sets one value; <see langword="null"/> removes its assignment.</summary>
    public static string Set(string document, string path, string name, string? value) =>
        Apply(document, path, [new(name, value)]);

    /// <summary>Sets or removes several values in one pass. New names go to the end, in the order given.</summary>
    public static string Apply(
        string document,
        string path,
        IEnumerable<KeyValuePair<string, string?>> changes,
        bool legacy = false)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path, legacy);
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

        // From the last line up, so that the earlier positions stay valid.
        foreach ((EnvValue span, string? value) in known.OrderByDescending(item => item.Span.FirstLine))
        {
            string before = lines[span.FirstLine][..span.Start];
            string after = lines[span.LastLine][span.End..];
            lines.RemoveRange(span.FirstLine, span.LastLine - span.FirstLine + 1);
            if (value is not null)
            {
                string gap = after.StartsWith('#') ? " " : "";
                lines.Insert(span.FirstLine, before + EnvGrammar.WriteValue(value) + gap + after);
            }
        }

        if (added.Count != 0)
        {
            if (lines is [.., ""])
                lines.RemoveAt(lines.Count - 1);
            lines.AddRange(added);
            lines.Add("");
        }

        return string.Join('\n', lines);
    }

    /// <summary>
    /// Turns text from 0.1.x into an ordinary .env: values keep the meaning they had, and the JSON block becomes
    /// ordinary lines. Where the block and a line set the same name, the block's value stays, as in 0.1.x.
    /// </summary>
    public static string Modernize(string document, string path, bool legacy)
    {
        ParsedSecretDocument parsed = SecretDocumentParser.Parse(document, path, legacy);
        if (!legacy && parsed.OldBlock is null)
            return document;

        var changes = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (legacy)
        {
            foreach ((string name, string value) in parsed.Values)
                changes[name] = value;
        }

        foreach ((string name, string value) in parsed.OldBlock ?? [])
            changes[name] = value;
        return Apply(document, path, changes, legacy);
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
