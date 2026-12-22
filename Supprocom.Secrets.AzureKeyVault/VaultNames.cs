using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Supprocom.Secrets.AzureKeyVault;

/// <summary>
/// Maps setting names to Key Vault names, which allow only letters, digits and dashes. <c>:</c> becomes <c>--</c>, as in
/// Microsoft's own provider. Any other character becomes <c>-x</c>, its hexadecimal code and <c>-</c>.
/// </summary>
internal static partial class VaultNames
{
    public static string ToVault(string key)
    {
        var name = new StringBuilder();
        for (int index = 0; index < key.Length; index++)
        {
            char character = key[index];
            if (char.IsAsciiLetterOrDigit(character))
                name.Append(character);
            else if (character == ':')
                name.Append("--");
            else if (character == '-' && CanStay(key, index))
                name.Append('-');
            else
                name.Append("-x").Append(((int)character).ToString(character < 256 ? "X2" : "X4", CultureInfo.InvariantCulture)).Append('-');
        }

        return name.ToString();
    }

    public static string ToKey(string name)
    {
        var key = new StringBuilder();
        for (int index = 0; index < name.Length;)
        {
            if (name[index] != '-')
            {
                key.Append(name[index++]);
            }
            else if (name.AsSpan(index).StartsWith("--", StringComparison.Ordinal))
            {
                key.Append(':');
                index += "--".Length;
            }
            else if (Marker().Match(name, index) is { Success: true } marker)
            {
                key.Append((char)int.Parse(marker.Groups[1].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                index += marker.Length;
            }
            else
            {
                key.Append('-');
                index++;
            }
        }

        return key.ToString();
    }

    // A dash stays a dash unless reading it back would see "--" or a marker.
    private static bool CanStay(string key, int index) =>
        (index + 1 == key.Length || char.IsAsciiLetterOrDigit(key[index + 1])) && !LooksLikeMarker().IsMatch(key, index);

    [GeneratedRegex(@"\G-x([0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})-")]
    private static partial Regex Marker();

    [GeneratedRegex(@"\G-x([0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})[^0-9A-Za-z]")]
    private static partial Regex LooksLikeMarker();
}
