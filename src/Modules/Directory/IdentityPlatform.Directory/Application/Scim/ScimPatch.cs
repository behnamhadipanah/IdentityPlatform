using System.Text.Json;
using System.Text.Json.Nodes;

namespace IdentityPlatform.Directory.Application.Scim;

/// <summary>
/// Applies a SCIM PatchOp request (RFC 7644 section 3.5.2) to the JSON form of a resource. Operation names are
/// case-insensitive, and a few widespread client habits are accepted: "True"/"False" strings, a value on remove
/// (removes the listed members), and attribute paths as keys of a path-less value.
/// </summary>
public static class ScimPatch
{
    private const int MaxOperations = 1000;

    /// <summary>A parsed operation path: attribute segments, an optional value filter on the last one, then an optional sub-attribute.</summary>
    public sealed record PatchPath(IReadOnlyList<string> Segments, ScimFilter? Filter, string? SubAttribute);

    public static void Apply(JsonObject resource, JsonObject request)
    {
        var schemas = ScimJson.Get(request, "schemas") as JsonArray;
        if (schemas is null || !schemas.Any(s => s is JsonValue v && v.GetValueKind() == JsonValueKind.String
            && string.Equals(v.GetValue<string>(), ScimSchemas.PatchOp, StringComparison.OrdinalIgnoreCase)))
        {
            throw ScimException.InvalidSyntax($"A PATCH request needs the schema {ScimSchemas.PatchOp}.");
        }

        if (ScimJson.Get(request, "Operations") is not JsonArray operations || operations.Count == 0)
        {
            throw ScimException.InvalidSyntax("A PATCH request needs at least one operation.");
        }

        if (operations.Count > MaxOperations)
        {
            throw ScimException.InvalidSyntax($"At most {MaxOperations} operations per request.");
        }

        foreach (var node in operations)
        {
            if (node is not JsonObject operation)
            {
                throw ScimException.InvalidSyntax("Each operation must be an object.");
            }

            var op = (ScimJson.String(ScimJson.Get(operation, "op"), "op") ?? string.Empty).ToLowerInvariant();
            if (op is not ("add" or "replace" or "remove"))
            {
                throw ScimException.InvalidSyntax($"Unknown operation '{op}'.");
            }

            var path = ScimJson.String(ScimJson.Get(operation, "path"), "path");
            var value = ScimJson.Get(operation, "value")?.DeepClone();
            if (string.IsNullOrWhiteSpace(path))
            {
                if (op == "remove")
                {
                    throw ScimException.NoTarget("A remove operation needs a path.");
                }

                if (value is not JsonObject values)
                {
                    throw ScimException.InvalidValue("An operation without a path needs an object value.");
                }

                foreach (var (key, item) in values.ToList())
                {
                    if (IsReadOnly(key))
                    {
                        continue;
                    }

                    if (string.Equals(key, ScimSchemas.EnterpriseUser, StringComparison.OrdinalIgnoreCase) && item is JsonObject extension)
                    {
                        foreach (var (subKey, subValue) in extension.ToList())
                        {
                            ApplyOne(resource, op, ParsePath($"{ScimSchemas.EnterpriseUser}:{subKey}"), subValue?.DeepClone());
                        }

                        continue;
                    }

                    ApplyOne(resource, op, ParsePath(key), item?.DeepClone());
                }

                continue;
            }

            ApplyOne(resource, op, ParsePath(path), value);
        }
    }

    public static PatchPath ParsePath(string path)
    {
        var text = path.Trim();
        var open = text.IndexOf('[', StringComparison.Ordinal);
        if (open < 0)
        {
            var segments = ScimFilter.SplitPath(ScimFilter.NormalizePath(text));
            return segments.Any(s => s.Length == 0) ? throw ScimException.InvalidPath($"Invalid path '{path}'.") : new PatchPath(segments, null, null);
        }

        var close = text.LastIndexOf(']');
        if (close < open)
        {
            throw ScimException.InvalidPath($"Invalid path '{path}'.");
        }

        var attribute = ScimFilter.SplitPath(ScimFilter.NormalizePath(text[..open]));
        ScimFilter filter;
        try
        {
            filter = ScimFilter.Parse(text[(open + 1)..close]);
        }
        catch (ScimException e)
        {
            throw ScimException.InvalidPath($"Invalid filter in path '{path}': {e.Message}");
        }

        var rest = text[(close + 1)..];
        string? sub = null;
        if (rest.Length > 0)
        {
            if (!rest.StartsWith('.') || rest.Length == 1)
            {
                throw ScimException.InvalidPath($"Invalid path '{path}'.");
            }

            sub = rest[1..].ToLowerInvariant();
        }

        return new PatchPath(attribute, filter, sub);
    }

    private static bool IsReadOnly(string key) =>
        key.Equals("id", StringComparison.OrdinalIgnoreCase) || key.Equals("meta", StringComparison.OrdinalIgnoreCase)
        || key.Equals("schemas", StringComparison.OrdinalIgnoreCase);

    private static void ApplyOne(JsonObject resource, string op, PatchPath path, JsonNode? value)
    {
        if (IsReadOnly(path.Segments[0]))
        {
            throw ScimException.Mutability($"'{path.Segments[0]}' cannot be changed.");
        }

        var container = resource;
        for (var i = 0; i < path.Segments.Count - 1; i++)
        {
            var next = ScimJson.Get(container, path.Segments[i]);
            if (next is not JsonObject child)
            {
                if (op == "remove")
                {
                    return;
                }

                child = new JsonObject();
                ScimJson.Set(container, path.Segments[i], child);
            }

            container = child;
        }

        var name = path.Segments[^1];
        if (path.Filter is null)
        {
            ApplyToAttribute(container, op, name, value);
            return;
        }

        var array = ScimJson.Get(container, name) as JsonArray;
        var matches = array?.Where(path.Filter.Matches).ToList() ?? [];
        if (matches.Count == 0)
        {
            if (op == "remove")
            {
                return;
            }

            // e.g. replace emails[type eq "work"].value on a user without such an email: add one.
            var created = NewElementFor(path.Filter) ?? throw ScimException.NoTarget($"No value of '{name}' matches the filter.");
            if (array is null)
            {
                array = new JsonArray();
                ScimJson.Set(container, name, array);
            }

            array.Add(created);
            matches = [created];
        }

        foreach (var match in matches)
        {
            if (path.SubAttribute is { } sub)
            {
                if (match is not JsonObject element)
                {
                    throw ScimException.InvalidPath($"'{name}' has no sub-attribute '{sub}'.");
                }

                ApplyToAttribute(element, op, sub, value?.DeepClone());
            }
            else if (op == "remove")
            {
                array!.Remove(match);
            }
            else if (match is JsonObject element && value is JsonObject replacement)
            {
                foreach (var (key, item) in replacement)
                {
                    ScimJson.Set(element, key, item?.DeepClone());
                }
            }
            else
            {
                throw ScimException.InvalidValue($"Values of '{name}' are replaced with an object.");
            }
        }
    }

    private static void ApplyToAttribute(JsonObject container, string op, string name, JsonNode? value)
    {
        var current = ScimJson.Get(container, name);
        switch (op)
        {
            case "remove":
                if (value is JsonArray toRemove && current is JsonArray existing)
                {
                    // Not in RFC 7644, but sent by common clients: remove the listed values.
                    foreach (var item in toRemove)
                    {
                        var key = ElementKey(item);
                        foreach (var match in existing.Where(e => key is not null && ElementKey(e) == key).ToList())
                        {
                            existing.Remove(match);
                        }
                    }
                }
                else
                {
                    ScimJson.Remove(container, name);
                }

                break;
            case "add" when current is JsonArray array:
                foreach (var item in value is JsonArray items ? items.ToList() : [value])
                {
                    var key = ElementKey(item);
                    if (key is null || !array.Any(e => ElementKey(e) == key))
                    {
                        if (item?.Parent is JsonArray parent)
                        {
                            parent.Remove(item);
                        }

                        array.Add(item);
                    }
                }

                break;
            case "add" or "replace" when current is JsonObject complex && value is JsonObject values:
                foreach (var (key, item) in values.ToList())
                {
                    values.Remove(key);
                    ScimJson.Set(complex, key, item);
                }

                break;
            default:
                ScimJson.Set(container, name, value);
                break;
        }
    }

    /// <summary>Identity of a multi-valued attribute value: its "value" sub-attribute, or the value itself.</summary>
    private static string? ElementKey(JsonNode? node) => node switch
    {
        JsonObject o => ScimJson.Get(o, "value") is JsonValue v ? v.ToJsonString().ToLowerInvariant() : o.ToJsonString(),
        JsonValue v => v.ToJsonString().ToLowerInvariant(),
        _ => null,
    };

    /// <summary>For a filter made only of "eq" comparisons joined by "and", a new element that matches it.</summary>
    private static JsonObject? NewElementFor(ScimFilter filter)
    {
        var element = new JsonObject();
        return Collect(filter, element) ? element : null;

        static bool Collect(ScimFilter f, JsonObject target) => f switch
        {
            ScimFilter.And a => Collect(a.Left, target) && Collect(a.Right, target),
            ScimFilter.Compare { Op: "eq" } c when !c.Path.Contains('.', StringComparison.Ordinal) => Add(target, c.Path, c.Value),
            _ => false,
        };

        static bool Add(JsonObject target, string name, JsonValue? value)
        {
            target[name] = value?.DeepClone();
            return true;
        }
    }
}
