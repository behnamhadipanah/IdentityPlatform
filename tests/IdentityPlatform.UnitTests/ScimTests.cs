using System.Text.Json.Nodes;
using IdentityPlatform.Directory.Application.Scim;

namespace IdentityPlatform.UnitTests;

public sealed class ScimFilterTests
{
    [Fact]
    public void And_binds_tighter_than_or_and_not_needs_parentheses()
    {
        var filter = ScimFilter.Parse("userName eq \"a\" or title pr and not (active eq false)");
        var or = Assert.IsType<ScimFilter.Or>(filter);
        Assert.Equal(new ScimFilter.Compare("username", "eq", JsonValue.Create("a")).ToString(), or.Left.ToString());
        var and = Assert.IsType<ScimFilter.And>(or.Right);
        Assert.IsType<ScimFilter.Present>(and.Left);
        Assert.IsType<ScimFilter.Not>(and.Right);
    }

    [Fact]
    public void Core_schema_urns_are_stripped_and_names_lowered()
    {
        var compare = Assert.IsType<ScimFilter.Compare>(ScimFilter.Parse("urn:ietf:params:scim:schemas:core:2.0:User:name.familyName EQ \"x\""));
        Assert.Equal("name.familyname", compare.Path);
        Assert.Equal("eq", compare.Op);
    }

    [Theory]
    [InlineData("userName eq")]
    [InlineData("userName xx \"a\"")]
    [InlineData("(userName eq \"a\"")]
    [InlineData("userName eq \"a")]
    [InlineData("userName eq bare")]
    [InlineData("\"a\" eq userName")]
    public void Malformed_filters_are_invalidFilter(string text)
    {
        var e = Assert.Throws<ScimException>(() => ScimFilter.Parse(text));
        Assert.Equal("invalidFilter", e.ScimType);
    }

    [Fact]
    public void Deep_nesting_is_refused()
    {
        var text = string.Concat(Enumerable.Repeat("not (", 30)) + "id pr" + new string(')', 30);
        Assert.Equal("invalidFilter", Assert.Throws<ScimException>(() => ScimFilter.Parse(text)).ScimType);
    }

    [Fact]
    public void Value_filters_match_json_case_insensitively()
    {
        var user = JsonNode.Parse("""
            {"userName":"Bjensen","active":true,"emails":[{"value":"b@example.com","type":"work"},{"value":"b@home.example","type":"home"}],
             "meta":{"lastModified":"2026-01-02T00:00:00Z"}}
            """);
        Assert.True(ScimFilter.Parse("username eq \"bjensen\"").Matches(user));
        Assert.True(ScimFilter.Parse("emails[type eq \"home\" and value ew \".example\"]").Matches(user));
        Assert.False(ScimFilter.Parse("emails[type eq \"other\"]").Matches(user));
        Assert.True(ScimFilter.Parse("emails.value co \"home\"").Matches(user));
        Assert.True(ScimFilter.Parse("active eq \"True\"").Matches(user));
        Assert.True(ScimFilter.Parse("meta.lastModified gt \"2025-12-31T00:00:00Z\"").Matches(user));
        Assert.False(ScimFilter.Parse("title pr").Matches(user));
        Assert.True(ScimFilter.Parse("not (title pr)").Matches(user));
    }
}

public sealed class ScimPatchTests
{
    private static JsonObject User() => JsonNode.Parse("""
        {"userName":"bjensen","name":{"givenName":"Barbara","familyName":"Jensen"},"active":true,
         "emails":[{"value":"b@example.com","type":"work","primary":true}],"members":[{"value":"1"},{"value":"2"}]}
        """)!.AsObject();

    private static JsonObject Request(params string[] operations) =>
        JsonNode.Parse($$"""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{{string.Join(',', operations)}}]}""")!.AsObject();

    [Fact]
    public void Replace_with_a_sub_attribute_path_keeps_the_other_sub_attributes()
    {
        var user = User();
        ScimPatch.Apply(user, Request("""{"op":"replace","path":"name.givenName","value":"Babs"}"""));
        Assert.Equal("Babs", ScimJson.Get(user["name"]!.AsObject(), "givenName")!.GetValue<string>());
        Assert.Equal("Jensen", user["name"]!["familyName"]!.GetValue<string>());
    }

    [Fact]
    public void Add_appends_new_values_and_skips_existing_ones()
    {
        var user = User();
        ScimPatch.Apply(user, Request("""{"op":"add","path":"members","value":[{"value":"2"},{"value":"3"}]}"""));
        Assert.Equal(["1", "2", "3"], user["members"]!.AsArray().Select(m => m!["value"]!.GetValue<string>()).ToArray());
    }

    [Fact]
    public void Remove_takes_a_filtered_path_or_a_list_of_values()
    {
        var user = User();
        ScimPatch.Apply(user, Request("""{"op":"remove","path":"members[value eq \"1\"]"}"""));
        Assert.Equal(["2"], user["members"]!.AsArray().Select(m => m!["value"]!.GetValue<string>()).ToArray());
        ScimPatch.Apply(user, Request("""{"op":"Remove","path":"members","value":[{"value":"2"}]}"""));
        Assert.Empty(user["members"]!.AsArray());
    }

    [Fact]
    public void Replace_on_a_filtered_path_without_a_match_adds_a_value()
    {
        var user = User();
        ScimPatch.Apply(user, Request("""{"op":"replace","path":"emails[type eq \"home\"].value","value":"b@home.example"}"""));
        var emails = user["emails"]!.AsArray();
        Assert.Equal(2, emails.Count);
        Assert.Equal("home", emails[1]!["type"]!.GetValue<string>());
        Assert.Equal("b@home.example", emails[1]!["value"]!.GetValue<string>());
    }

    [Fact]
    public void A_path_less_value_applies_each_key_as_a_path()
    {
        var user = User();
        ScimPatch.Apply(user, Request(
            """{"op":"Replace","value":{"active":false,"name.familyName":"Doe","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"}}}"""));
        Assert.False(user["active"]!.GetValue<bool>());
        Assert.Equal("Doe", user["name"]!["familyName"]!.GetValue<string>());
        var enterprise = ScimJson.Get(user, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User")!.AsObject();
        Assert.Equal("R&D", ScimJson.Get(enterprise, "department")!.GetValue<string>());
    }

    [Theory]
    [InlineData("""{"schemas":[],"Operations":[{"op":"add","path":"title","value":"x"}]}""", "invalidSyntax")]
    [InlineData("""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"move","path":"title"}]}""", "invalidSyntax")]
    [InlineData("""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove"}]}""", "noTarget")]
    [InlineData("""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"meta","value":{}}]}""", "mutability")]
    [InlineData("""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"emails[type eq","value":"x"}]}""", "invalidPath")]
    public void Bad_requests_name_the_scim_error(string request, string scimType)
    {
        var e = Assert.Throws<ScimException>(() => ScimPatch.Apply(User(), JsonNode.Parse(request)!.AsObject()));
        Assert.Equal(scimType, e.ScimType);
    }
}
