namespace IdentityPlatform.SharedKernel;

public static class Text
{
    public static Result<string> Required(string? value, string field, int maxLength = 200)
    {
        var trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return Error.Validation($"{field}.required", $"{field} is required.");
        }

        return trimmed.Length > maxLength
            ? Error.Validation($"{field}.too_long", $"{field} must be at most {maxLength} characters.")
            : trimmed;
    }

    public static string? Optional(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
