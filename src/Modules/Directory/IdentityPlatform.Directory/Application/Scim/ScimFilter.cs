using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IdentityPlatform.Directory.Application.Scim;

/// <summary>A SCIM error (RFC 7644 section 3.12) to answer with.</summary>
public sealed class ScimException(int status, string? scimType, string detail) : Exception(detail)
{
    public int Status { get; } = status;
    public string? ScimType { get; } = scimType;

    public static ScimException InvalidFilter(string detail) => new(400, "invalidFilter", detail);
    public static ScimException InvalidPath(string detail) => new(400, "invalidPath", detail);
    public static ScimException InvalidValue(string detail) => new(400, "invalidValue", detail);
    public static ScimException InvalidSyntax(string detail) => new(400, "invalidSyntax", detail);
    public static ScimException NoTarget(string detail) => new(400, "noTarget", detail);
    public static ScimException Mutability(string detail) => new(400, "mutability", detail);
    public static ScimException Uniqueness(string detail) => new(409, "uniqueness", detail);
    public static ScimException NotFound(string detail) => new(404, null, detail);
}

/// <summary>A parsed SCIM filter (RFC 7644 section 3.4.2.2). Attribute paths are lower case, without the core schema URN.</summary>
public abstract record ScimFilter
{
    public sealed record Compare(string Path, string Op, JsonValue? Value) : ScimFilter;

    public sealed record Present(string Path) : ScimFilter;

    public sealed record And(ScimFilter Left, ScimFilter Right) : ScimFilter;

    public sealed record Or(ScimFilter Left, ScimFilter Right) : ScimFilter;

    public sealed record Not(ScimFilter Inner) : ScimFilter;

    /// <summary><c>attr[filter]</c>: some value of a multi-valued attribute matches the inner filter.</summary>
    public sealed record ValuePath(string Attribute, ScimFilter Filter) : ScimFilter;

    public static readonly IReadOnlySet<string> Operators = new HashSet<string>(StringComparer.Ordinal) { "eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le" };

    private const int MaxLength = 2000;
    private const int MaxDepth = 20;

    public static ScimFilter Parse(string text)
    {
        if (text.Length > MaxLength)
        {
            throw ScimException.InvalidFilter($"Filters are limited to {MaxLength} characters.");
        }

        var parser = new Parser(Tokenize(text));
        var filter = parser.ParseOr(0);
        if (!parser.AtEnd)
        {
            throw ScimException.InvalidFilter($"Unexpected '{parser.Peek}' in filter.");
        }

        return filter;
    }

    /// <summary>Lower case attribute path without the core schema URN of users or groups.</summary>
    public static string NormalizePath(string path)
    {
        var lower = path.ToLowerInvariant();
        foreach (var urn in new[] { ScimSchemas.CoreUser, ScimSchemas.CoreGroup })
        {
            var prefix = urn.ToLowerInvariant() + ":";
            if (lower.StartsWith(prefix, StringComparison.Ordinal))
            {
                return lower[prefix.Length..];
            }
        }

        return lower;
    }

    /// <summary>True when <paramref name="node"/> (an object, or a primitive value of a multi-valued attribute) matches.</summary>
    public bool Matches(JsonNode? node) => this switch
    {
        Compare c => Resolve(node, c.Path).Any(v => CompareValue(v, c.Op, c.Value)),
        Present p => Resolve(node, p.Path).Any(v => v is not null && !(v is JsonValue jv && jv.GetValueKind() == JsonValueKind.Null)
            && !(v is JsonArray { Count: 0 }) && !(v is JsonValue s && s.GetValueKind() == JsonValueKind.String && s.GetValue<string>().Length == 0)),
        And a => a.Left.Matches(node) && a.Right.Matches(node),
        Or o => o.Left.Matches(node) || o.Right.Matches(node),
        Not n => !n.Inner.Matches(node),
        ValuePath vp => Resolve(node, vp.Attribute).Any(vp.Filter.Matches),
        _ => false,
    };

    /// <summary>Values at a path; arrays are flattened, and a primitive answers to the path "value".</summary>
    private static IEnumerable<JsonNode?> Resolve(JsonNode? node, string path)
    {
        if (node is JsonValue && path == "value")
        {
            yield return node;
            yield break;
        }

        IEnumerable<JsonNode?> current = [node];
        foreach (var segment in SplitPath(path))
        {
            current = current.SelectMany(n => n is JsonArray array ? array.AsEnumerable() : new[] { n })
                .Select(n => n is JsonObject o ? ScimJson.Get(o, segment) : null)
                .Where(n => n is not null)
                .ToList();
        }

        foreach (var value in current)
        {
            if (value is JsonArray array)
            {
                foreach (var item in array)
                {
                    yield return item;
                }
            }
            else
            {
                yield return value;
            }
        }
    }

    /// <summary>Splits "name.givenName" or "urn:...:enterprise:2.0:User:manager.value" into attribute segments.</summary>
    public static IReadOnlyList<string> SplitPath(string path)
    {
        if (string.Equals(path, ScimSchemas.EnterpriseUser, StringComparison.OrdinalIgnoreCase))
        {
            return [path];
        }

        var lastColon = path.LastIndexOf(':');
        if (lastColon < 0)
        {
            return path.Split('.');
        }

        var urn = path[..lastColon];
        var rest = path[(lastColon + 1)..].Split('.');
        return [urn, .. rest];
    }

    private static bool CompareValue(JsonNode? actual, string op, JsonValue? expected)
    {
        if (actual is not JsonValue a)
        {
            return false;
        }

        var kind = a.GetValueKind();
        var expectedKind = expected?.GetValueKind() ?? JsonValueKind.Null;
        if (expectedKind == JsonValueKind.Null)
        {
            return op switch { "eq" => kind == JsonValueKind.Null, "ne" => kind != JsonValueKind.Null, _ => false };
        }

        if (kind is JsonValueKind.True or JsonValueKind.False)
        {
            var actualBool = kind == JsonValueKind.True;
            var expectedBool = expectedKind == JsonValueKind.True
                || (expectedKind == JsonValueKind.String && bool.TryParse(expected!.GetValue<string>(), out var b) && b);
            return op switch { "eq" => actualBool == expectedBool, "ne" => actualBool != expectedBool, _ => false };
        }

        if (kind == JsonValueKind.Number && expectedKind == JsonValueKind.Number)
        {
            var cmp = a.GetValue<decimal>().CompareTo(expected!.GetValue<decimal>());
            return Ordered(op, cmp);
        }

        var left = kind == JsonValueKind.String ? a.GetValue<string>() : a.ToJsonString();
        var right = expectedKind == JsonValueKind.String ? expected!.GetValue<string>() : expected!.ToJsonString();
        return op switch
        {
            "eq" => string.Equals(left, right, StringComparison.OrdinalIgnoreCase),
            "ne" => !string.Equals(left, right, StringComparison.OrdinalIgnoreCase),
            "co" => left.Contains(right, StringComparison.OrdinalIgnoreCase),
            "sw" => left.StartsWith(right, StringComparison.OrdinalIgnoreCase),
            "ew" => left.EndsWith(right, StringComparison.OrdinalIgnoreCase),
            _ => Ordered(op, string.Compare(left, right, StringComparison.OrdinalIgnoreCase)),
        };
    }

    private static bool Ordered(string op, int cmp) => op switch
    {
        "eq" => cmp == 0,
        "ne" => cmp != 0,
        "gt" => cmp > 0,
        "ge" => cmp >= 0,
        "lt" => cmp < 0,
        "le" => cmp <= 0,
        _ => false,
    };

    // ---------- Lexer and parser ----------

    private enum TokenKind
    {
        Word,
        String,
        Open,
        Close,
        OpenBracket,
        CloseBracket,
    }

    private sealed record Token(TokenKind Kind, string Text);

    private static List<Token> Tokenize(string text)
    {
        var tokens = new List<Token>();
        var i = 0;
        while (i < text.Length)
        {
            var c = text[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
            }
            else if (c is '(' or ')' or '[' or ']')
            {
                tokens.Add(new Token(c switch { '(' => TokenKind.Open, ')' => TokenKind.Close, '[' => TokenKind.OpenBracket, _ => TokenKind.CloseBracket }, c.ToString()));
                i++;
            }
            else if (c == '"')
            {
                var sb = new StringBuilder("\"");
                i++;
                var closed = false;
                while (i < text.Length)
                {
                    var ch = text[i++];
                    sb.Append(ch);
                    if (ch == '\\' && i < text.Length)
                    {
                        sb.Append(text[i++]);
                    }
                    else if (ch == '"')
                    {
                        closed = true;
                        break;
                    }
                }

                if (!closed)
                {
                    throw ScimException.InvalidFilter("Unterminated string in filter.");
                }

                tokens.Add(new Token(TokenKind.String, sb.ToString()));
            }
            else
            {
                var start = i;
                while (i < text.Length && !char.IsWhiteSpace(text[i]) && text[i] is not ('(' or ')' or '[' or ']' or '"'))
                {
                    i++;
                }

                tokens.Add(new Token(TokenKind.Word, text[start..i]));
            }
        }

        return tokens;
    }

    private sealed class Parser(List<Token> tokens)
    {
        private int position;

        public bool AtEnd => position >= tokens.Count;

        public string Peek => AtEnd ? "end" : tokens[position].Text;

        public ScimFilter ParseOr(int depth)
        {
            var left = ParseAnd(depth);
            while (IsKeyword("or"))
            {
                position++;
                left = new Or(left, ParseAnd(depth));
            }

            return left;
        }

        private ScimFilter ParseAnd(int depth)
        {
            var left = ParseUnary(depth);
            while (IsKeyword("and"))
            {
                position++;
                left = new And(left, ParseUnary(depth));
            }

            return left;
        }

        private ScimFilter ParseUnary(int depth)
        {
            if (depth > MaxDepth)
            {
                throw ScimException.InvalidFilter("Filter is nested too deeply.");
            }

            if (IsKeyword("not"))
            {
                position++;
                Expect(TokenKind.Open);
                var inner = ParseOr(depth + 1);
                Expect(TokenKind.Close);
                return new Not(inner);
            }

            if (Is(TokenKind.Open))
            {
                position++;
                var inner = ParseOr(depth + 1);
                Expect(TokenKind.Close);
                return inner;
            }

            var path = Next(TokenKind.Word, "an attribute path");
            if (!IsAttributePath(path))
            {
                throw ScimException.InvalidFilter($"'{path}' is not an attribute path.");
            }

            var attribute = NormalizePath(path);
            if (Is(TokenKind.OpenBracket))
            {
                position++;
                var inner = ParseOr(depth + 1);
                Expect(TokenKind.CloseBracket);
                return new ValuePath(attribute, inner);
            }

            var op = Next(TokenKind.Word, "an operator").ToLowerInvariant();
            if (op == "pr")
            {
                return new Present(attribute);
            }

            if (!Operators.Contains(op))
            {
                throw ScimException.InvalidFilter($"Unknown operator '{op}'.");
            }

            if (AtEnd)
            {
                throw ScimException.InvalidFilter("A comparison needs a value.");
            }

            var token = tokens[position++];
            return new Compare(attribute, op, ParseValue(token));
        }

        private static JsonValue? ParseValue(Token token)
        {
            if (token.Kind == TokenKind.String)
            {
                try
                {
                    return JsonValue.Create(JsonSerializer.Deserialize<string>(token.Text));
                }
                catch (JsonException)
                {
                    throw ScimException.InvalidFilter("Invalid string in filter.");
                }
            }

            if (token.Kind != TokenKind.Word)
            {
                throw ScimException.InvalidFilter($"Unexpected '{token.Text}' in filter.");
            }

            switch (token.Text.ToLowerInvariant())
            {
                case "true": return JsonValue.Create(true);
                case "false": return JsonValue.Create(false);
                case "null": return null;
            }

            return decimal.TryParse(token.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number)
                ? JsonValue.Create(number)
                : throw ScimException.InvalidFilter($"'{token.Text}' is not a valid value; quote strings.");
        }

        private static bool IsAttributePath(string text) =>
            text.Length is > 0 and <= 300 && char.IsLetter(text[0]) && text.All(ch => char.IsLetterOrDigit(ch) || ch is '_' or '-' or '$' or ':' or '.');

        private bool Is(TokenKind kind) => !AtEnd && tokens[position].Kind == kind;

        private bool IsKeyword(string keyword) => Is(TokenKind.Word) && string.Equals(tokens[position].Text, keyword, StringComparison.OrdinalIgnoreCase);

        private void Expect(TokenKind kind)
        {
            if (!Is(kind))
            {
                throw ScimException.InvalidFilter($"Unexpected '{Peek}' in filter.");
            }

            position++;
        }

        private string Next(TokenKind kind, string what)
        {
            if (!Is(kind))
            {
                throw ScimException.InvalidFilter($"Expected {what}, found '{Peek}'.");
            }

            return tokens[position++].Text;
        }
    }
}
