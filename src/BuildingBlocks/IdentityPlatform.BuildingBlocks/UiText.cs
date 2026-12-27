using System.Globalization;
using System.Text.RegularExpressions;

namespace IdentityPlatform.BuildingBlocks;

/// <summary>
/// Text for people, in English or Persian. English is the key: code keeps the English sentence and
/// <see cref="PersianText"/> translates it where it leaves the platform (login pages, problem details, email).
/// Logs, audit entries and OAuth error descriptions stay English.
/// </summary>
public static partial class UiText
{
    public const string English = "en";
    public const string Persian = "fa";

    public static readonly IReadOnlyList<string> Languages = [English, Persian];

    private const int MaxMatchedLength = 2000;
    private static readonly AsyncLocal<string?> Current = new();

    private static readonly (Regex Pattern, string Translation)[] Templates = PersianText.Messages
        .Where(m => Placeholder().IsMatch(m.Key))
        .OrderByDescending(m => m.Key.Length) // the most specific template wins
        .Select(m => (ToPattern(m.Key), m.Value))
        .ToArray();

    /// <summary>The language of the current request; English outside a request.</summary>
    public static string Language => Current.Value ?? English;

    public static bool IsPersian => Language == Persian;

    /// <summary>
    /// Sets the language for the rest of this request from the first list that names a supported one: ui_locales
    /// (space separated, OpenID Connect) or Accept-Language (comma separated, with weights).
    /// </summary>
    public static void Use(string? uiLocales, string? acceptLanguage = null) =>
        Current.Value = Match(uiLocales?.Split(' ')) ?? Match(ByWeight(acceptLanguage)) ?? Current.Value;

    /// <summary>
    /// Translates a finished message. Values inside it (names, limits) are recognised by the catalogue's template and
    /// kept. A message without a translation stays English.
    /// </summary>
    [return: System.Diagnostics.CodeAnalysis.NotNullIfNotNull(nameof(message))]
    public static string? T(string? message)
    {
        if (message is null || !IsPersian)
        {
            return message;
        }

        if (PersianText.Messages.TryGetValue(message, out var exact))
        {
            return exact;
        }

        if (message.Length > MaxMatchedLength)
        {
            return message;
        }

        foreach (var (pattern, translation) in Templates)
        {
            if (pattern.Match(message) is { Success: true } match)
            {
                return Placeholder().Replace(translation, p => Isolate(match.Groups["p" + p.Groups[1].Value].Value));
            }
        }

        return message;
    }

    /// <summary>Translates a template with {0}, {1}… and fills it in.</summary>
    public static string Format(string template, params object?[] values)
    {
        if (!IsPersian)
        {
            return string.Format(CultureInfo.InvariantCulture, template, values);
        }

        var texts = values.Select(v => PersianDigits(Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty)).ToArray<object?>();
        return string.Format(CultureInfo.InvariantCulture, PersianText.Messages.GetValueOrDefault(template, template), texts);
    }

    /// <summary>Numbers get Persian digits; a name is isolated so it cannot reorder the Persian sentence around it.</summary>
    private static string Isolate(string value) => IsNumber(value) ? PersianDigits(value) : $"\u2068{value}\u2069";

    private static string PersianDigits(string value) => IsNumber(value) ? string.Concat(value.Select(c => (char)('۰' + (c - '0')))) : value;

    private static bool IsNumber(string value) => value.Length > 0 && value.All(char.IsAsciiDigit);

    private static string? Match(IEnumerable<string>? tags) =>
        tags?.Select(t => t.Trim().Split('-')[0].ToLowerInvariant()).FirstOrDefault(Languages.Contains);

    private static IEnumerable<string>? ByWeight(string? acceptLanguage) =>
        acceptLanguage is null or { Length: > 500 }
            ? null
            : acceptLanguage.Split(',')
                .Select(part => part.Split(';'))
                .Select(part => (Tag: part[0], Weight: part.Length > 1 && double.TryParse(part[1].Trim().Replace("q=", string.Empty, StringComparison.OrdinalIgnoreCase),
                    NumberStyles.Float, CultureInfo.InvariantCulture, out var weight) ? weight : 1))
                .Where(t => t.Weight > 0)
                .OrderByDescending(t => t.Weight)
                .Select(t => t.Tag);

    /// <summary>"At most {0} scopes." becomes ^At most (?&lt;p0&gt;.+) scopes\.$, matched in linear time.</summary>
    private static Regex ToPattern(string template)
    {
        var pattern = new System.Text.StringBuilder("^");
        var end = 0;
        foreach (System.Text.RegularExpressions.Match placeholder in Placeholder().Matches(template))
        {
            pattern.Append(Regex.Escape(template[end..placeholder.Index])).Append(CultureInfo.InvariantCulture, $"(?<p{placeholder.Groups[1].Value}>.+)");
            end = placeholder.Index + placeholder.Length;
        }

        return new Regex(pattern.Append(Regex.Escape(template[end..])).Append('$').ToString(), RegexOptions.NonBacktracking | RegexOptions.Singleline | RegexOptions.CultureInvariant);
    }

    [GeneratedRegex(@"\{(\d)\}")]
    private static partial Regex Placeholder();
}
