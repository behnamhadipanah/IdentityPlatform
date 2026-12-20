using System.Text.Json.Nodes;

namespace IdentityPlatform.Directory.Application.Scim;

/// <summary>Schema URNs and the discovery documents of RFC 7643 sections 5-7.</summary>
public static class ScimSchemas
{
    public const string CoreUser = "urn:ietf:params:scim:schemas:core:2.0:User";
    public const string CoreGroup = "urn:ietf:params:scim:schemas:core:2.0:Group";
    public const string EnterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    public const string ListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public const string PatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
    public const string Error = "urn:ietf:params:scim:api:messages:2.0:Error";
    public const string ServiceProviderConfigSchema = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
    public const string ResourceTypeSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
    public const string SchemaSchema = "urn:ietf:params:scim:schemas:core:2.0:Schema";

    /// <summary>Most resources returned in one page.</summary>
    public const int MaxResults = 200;

    /// <summary>Largest request body read.</summary>
    public const int MaxPayloadBytes = 1024 * 1024;

    /// <summary>Most members a group can have through SCIM.</summary>
    public const int MaxGroupMembers = 10_000;

    /// <summary>Enterprise extension attributes kept as user attributes of the same name.</summary>
    public static readonly IReadOnlyList<string> EnterpriseAttributes = ["employeeNumber", "costCenter", "organization", "division", "department"];

    public static JsonObject ServiceProviderConfig(string baseUrl) => new()
    {
        ["schemas"] = new JsonArray(ServiceProviderConfigSchema),
        ["documentationUri"] = "https://datatracker.ietf.org/doc/html/rfc7644",
        ["patch"] = new JsonObject { ["supported"] = true },
        ["bulk"] = new JsonObject { ["supported"] = false, ["maxOperations"] = 0, ["maxPayloadSize"] = 0 },
        ["filter"] = new JsonObject { ["supported"] = true, ["maxResults"] = MaxResults },
        ["changePassword"] = new JsonObject { ["supported"] = true },
        ["sort"] = new JsonObject { ["supported"] = false },
        ["etag"] = new JsonObject { ["supported"] = false },
        ["authenticationSchemes"] = new JsonArray(new JsonObject
        {
            ["type"] = "oauthbearertoken",
            ["name"] = "OAuth Bearer Token",
            ["description"] = "An access token of a confidential client from the client_credentials grant, with the 'scim' scope.",
            ["specUri"] = "https://datatracker.ietf.org/doc/html/rfc6750",
            ["primary"] = true,
        }),
        ["meta"] = Meta("ServiceProviderConfig", $"{baseUrl}/ServiceProviderConfig"),
    };

    public static IReadOnlyList<JsonObject> ResourceTypes(string baseUrl) =>
    [
        new JsonObject
        {
            ["schemas"] = new JsonArray(ResourceTypeSchema),
            ["id"] = "User",
            ["name"] = "User",
            ["endpoint"] = "/Users",
            ["description"] = "User account",
            ["schema"] = CoreUser,
            ["schemaExtensions"] = new JsonArray(new JsonObject { ["schema"] = EnterpriseUser, ["required"] = false }),
            ["meta"] = Meta("ResourceType", $"{baseUrl}/ResourceTypes/User"),
        },
        new JsonObject
        {
            ["schemas"] = new JsonArray(ResourceTypeSchema),
            ["id"] = "Group",
            ["name"] = "Group",
            ["endpoint"] = "/Groups",
            ["description"] = "Group of users",
            ["schema"] = CoreGroup,
            ["schemaExtensions"] = new JsonArray(),
            ["meta"] = Meta("ResourceType", $"{baseUrl}/ResourceTypes/Group"),
        },
    ];

    public static IReadOnlyList<JsonObject> All(string baseUrl) =>
    [
        Schema(baseUrl, CoreUser, "User", "User Account",
        [
            Attr("userName", required: true, uniqueness: "server"),
            Complex("name", "The components of the user's name.",
            [
                Attr("formatted", mutability: "readOnly"),
                Attr("familyName"),
                Attr("givenName"),
            ]),
            Attr("displayName"),
            Attr("title"),
            Attr("active", type: "boolean"),
            Attr("password", mutability: "writeOnly", returned: "never"),
            Complex("emails", "Email address. One address is kept: the primary, or else the first.",
            [
                Attr("value", required: true),
                Attr("type", canonical: ["work", "home", "other"]),
                Attr("primary", type: "boolean"),
            ], multiValued: true),
            Complex("groups", "Groups the user belongs to. Change them through the Group resource.",
            [
                Attr("value", mutability: "readOnly"),
                Attr("$ref", type: "reference", mutability: "readOnly", referenceTypes: ["Group"]),
                Attr("display", mutability: "readOnly"),
            ], multiValued: true, mutability: "readOnly"),
        ]),
        Schema(baseUrl, EnterpriseUser, "EnterpriseUser", "Enterprise User",
            EnterpriseAttributes.Select(name => Attr(name)).ToList()),
        Schema(baseUrl, CoreGroup, "Group", "Group",
        [
            Attr("displayName", required: true, uniqueness: "server"),
            Complex("members", "Users in the group.",
            [
                Attr("value", mutability: "immutable"),
                Attr("$ref", type: "reference", mutability: "immutable", referenceTypes: ["User"]),
                Attr("display", mutability: "readOnly"),
                Attr("type", mutability: "immutable", canonical: ["User"]),
            ], multiValued: true),
        ]),
    ];

    public static JsonObject Meta(string resourceType, string location) => new() { ["resourceType"] = resourceType, ["location"] = location };

    private static JsonObject Schema(string baseUrl, string id, string name, string description, IReadOnlyList<JsonObject> attributes) => new()
    {
        ["schemas"] = new JsonArray(SchemaSchema),
        ["id"] = id,
        ["name"] = name,
        ["description"] = description,
        ["attributes"] = new JsonArray(attributes.Select(a => (JsonNode)a).ToArray()),
        ["meta"] = Meta("Schema", $"{baseUrl}/Schemas/{id}"),
    };

    private static JsonObject Attr(
        string name, string type = "string", bool required = false, string mutability = "readWrite", string returned = "default",
        string uniqueness = "none", IReadOnlyList<string>? canonical = null, IReadOnlyList<string>? referenceTypes = null)
    {
        var attribute = new JsonObject
        {
            ["name"] = name,
            ["type"] = type,
            ["multiValued"] = false,
            ["description"] = name,
            ["required"] = required,
            ["caseExact"] = false,
            ["mutability"] = mutability,
            ["returned"] = returned,
            ["uniqueness"] = uniqueness,
        };
        if (canonical is not null)
        {
            attribute["canonicalValues"] = new JsonArray(canonical.Select(c => (JsonNode)JsonValue.Create(c)!).ToArray());
        }

        if (referenceTypes is not null)
        {
            attribute["referenceTypes"] = new JsonArray(referenceTypes.Select(c => (JsonNode)JsonValue.Create(c)!).ToArray());
        }

        return attribute;
    }

    private static JsonObject Complex(string name, string description, IReadOnlyList<JsonObject> subAttributes, bool multiValued = false, string mutability = "readWrite") => new()
    {
        ["name"] = name,
        ["type"] = "complex",
        ["multiValued"] = multiValued,
        ["description"] = description,
        ["required"] = false,
        ["mutability"] = mutability,
        ["returned"] = "default",
        ["uniqueness"] = "none",
        ["subAttributes"] = new JsonArray(subAttributes.Select(a => (JsonNode)a).ToArray()),
    };
}

/// <summary>Case-insensitive access to SCIM JSON attributes (attribute names are case-insensitive, RFC 7643 section 2.1).</summary>
public static class ScimJson
{
    public static JsonNode? Get(JsonObject obj, string name)
    {
        foreach (var (key, value) in obj)
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        return null;
    }

    public static string? KeyOf(JsonObject obj, string name) =>
        obj.Select(p => p.Key).FirstOrDefault(k => string.Equals(k, name, StringComparison.OrdinalIgnoreCase));

    public static void Set(JsonObject obj, string name, JsonNode? value)
    {
        var key = KeyOf(obj, name);
        if (key is not null)
        {
            obj.Remove(key);
        }

        obj[key ?? name] = value;
    }

    public static bool Remove(JsonObject obj, string name)
    {
        var key = KeyOf(obj, name);
        return key is not null && obj.Remove(key);
    }

    /// <summary>A string value, or null when absent or null. Numbers and booleans are not strings.</summary>
    public static string? String(JsonNode? node, string attribute)
    {
        if (node is null || (node is JsonValue v && v.GetValueKind() == System.Text.Json.JsonValueKind.Null))
        {
            return null;
        }

        if (node is JsonValue value && value.GetValueKind() == System.Text.Json.JsonValueKind.String)
        {
            return value.GetValue<string>();
        }

        throw ScimException.InvalidValue($"'{attribute}' must be a string.");
    }

    /// <summary>A boolean, also from "True"/"False" strings (sent by some provisioning clients).</summary>
    public static bool? Bool(JsonNode? node, string attribute)
    {
        if (node is null || (node is JsonValue n && n.GetValueKind() == System.Text.Json.JsonValueKind.Null))
        {
            return null;
        }

        if (node is JsonValue value)
        {
            switch (value.GetValueKind())
            {
                case System.Text.Json.JsonValueKind.True: return true;
                case System.Text.Json.JsonValueKind.False: return false;
                case System.Text.Json.JsonValueKind.String when bool.TryParse(value.GetValue<string>(), out var parsed): return parsed;
            }
        }

        throw ScimException.InvalidValue($"'{attribute}' must be a boolean.");
    }

    public static JsonObject Error(int status, string? scimType, string detail)
    {
        var error = new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.Error),
            ["status"] = status.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["detail"] = detail,
        };
        if (scimType is not null)
        {
            error["scimType"] = scimType;
        }

        return error;
    }
}
