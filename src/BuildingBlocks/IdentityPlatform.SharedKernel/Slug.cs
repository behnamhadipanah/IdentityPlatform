using System.Text.RegularExpressions;

namespace IdentityPlatform.SharedKernel;

public static partial class Slug
{
    [GeneratedRegex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")]
    private static partial Regex Pattern();

    public static bool IsValid(string? value) => value is not null && Pattern().IsMatch(value);

    public static Result<string> Create(string? value, string field)
    {
        var normalized = value?.Trim().ToLowerInvariant();
        return IsValid(normalized)
            ? normalized!
            : Error.Validation($"{field}.invalid", $"{field} must be 1-63 lowercase letters, digits or dashes and cannot start or end with a dash.");
    }
}
