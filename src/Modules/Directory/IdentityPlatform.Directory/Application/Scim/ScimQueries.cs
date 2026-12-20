using System.Globalization;
using System.Linq.Expressions;
using System.Text.Json;
using System.Text.Json.Nodes;
using IdentityPlatform.Directory.Domain;
using IdentityPlatform.Directory.Infrastructure;

namespace IdentityPlatform.Directory.Application.Scim;

/// <summary>
/// Turns SCIM filters into database predicates over the attributes that are stored as columns. Filtering on any
/// other attribute is answered with invalidFilter rather than scanning the realm.
/// </summary>
public static class ScimQueries
{
    private static readonly System.Reflection.MethodInfo ToLower = typeof(string).GetMethod(nameof(string.ToLower), Type.EmptyTypes)!;
    private static readonly System.Reflection.MethodInfo Contains = typeof(string).GetMethod(nameof(string.Contains), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo StartsWith = typeof(string).GetMethod(nameof(string.StartsWith), [typeof(string)])!;
    private static readonly System.Reflection.MethodInfo EndsWith = typeof(string).GetMethod(nameof(string.EndsWith), [typeof(string)])!;

    public static Expression<Func<User, bool>> ForUsers(ScimFilter filter) => filter switch
    {
        ScimFilter.And a => Combine(ForUsers(a.Left), ForUsers(a.Right), Expression.AndAlso),
        ScimFilter.Or o => Combine(ForUsers(o.Left), ForUsers(o.Right), Expression.OrElse),
        ScimFilter.Not n => Negate(ForUsers(n.Inner)),
        ScimFilter.ValuePath { Attribute: "emails" } vp => ForUsers(EmailValueFilter(vp.Filter)),
        ScimFilter.Present p => p.Path switch
        {
            "id" or "username" or "active" or "meta.created" or "meta.lastmodified" => _ => true,
            "externalid" => u => u.ExternalId != null,
            "emails" or "emails.value" => u => u.Email != null,
            "name.givenname" => u => u.FirstName != null,
            "name.familyname" => u => u.LastName != null,
            "name" => u => u.FirstName != null || u.LastName != null,
            _ => throw Unsupported(p.Path),
        },
        ScimFilter.Compare c => c.Path switch
        {
            "id" => IdCompare<User>(u => u.Id, c),
            "username" => StringCompare<User>(u => u.Username, c, lowerValue: true, lowerColumn: false),
            "externalid" => StringCompare<User>(u => u.ExternalId, c, lowerValue: false, lowerColumn: false),
            "emails" or "emails.value" => StringCompare<User>(u => u.Email, c, lowerValue: true, lowerColumn: false),
            "name.givenname" => StringCompare<User>(u => u.FirstName, c, lowerValue: true, lowerColumn: true),
            "name.familyname" => StringCompare<User>(u => u.LastName, c, lowerValue: true, lowerColumn: true),
            "active" => BoolCompare<User>(u => u.Enabled, c),
            "meta.created" => DateCompare<User>(u => u.CreatedAt, c),
            "meta.lastmodified" => DateCompare<User>(u => u.UpdatedAt, c),
            _ => throw Unsupported(c.Path),
        },
        _ => throw Unsupported(filter.ToString()),
    };

    public static Expression<Func<Group, bool>> ForGroups(ScimFilter filter, DirectoryDbContext db) => filter switch
    {
        ScimFilter.And a => Combine(ForGroups(a.Left, db), ForGroups(a.Right, db), Expression.AndAlso),
        ScimFilter.Or o => Combine(ForGroups(o.Left, db), ForGroups(o.Right, db), Expression.OrElse),
        ScimFilter.Not n => Negate(ForGroups(n.Inner, db)),
        ScimFilter.ValuePath { Attribute: "members" } vp => ForGroups(Prefix(vp.Filter, "members"), db),
        ScimFilter.Present p => p.Path switch
        {
            "id" or "displayname" or "meta.created" or "meta.lastmodified" => _ => true,
            "externalid" => g => g.ExternalId != null,
            "members" or "members.value" => g => db.GroupMemberships.Any(m => m.GroupId == g.Id),
            _ => throw Unsupported(p.Path),
        },
        ScimFilter.Compare c => c.Path switch
        {
            "id" => IdCompare<Group>(g => g.Id, c),
            "displayname" => StringCompare<Group>(g => g.Name, c, lowerValue: true, lowerColumn: true),
            "externalid" => StringCompare<Group>(g => g.ExternalId, c, lowerValue: false, lowerColumn: false),
            "meta.created" => DateCompare<Group>(g => g.CreatedAt, c),
            "meta.lastmodified" => DateCompare<Group>(g => g.UpdatedAt, c),
            "members" or "members.value" => MemberCompare(c, db),
            _ => throw Unsupported(c.Path),
        },
        _ => throw Unsupported(filter.ToString()),
    };

    private static ScimException Unsupported(string path) => ScimException.InvalidFilter($"Filtering on '{path}' is not supported.");

    /// <summary>
    /// A user keeps one email, returned as the primary work address, so inside emails[...] "type" and "primary" are
    /// checked against those fixed values and "value" against the address.
    /// </summary>
    private static ScimFilter EmailValueFilter(ScimFilter filter) => filter switch
    {
        ScimFilter.And a => new ScimFilter.And(EmailValueFilter(a.Left), EmailValueFilter(a.Right)),
        ScimFilter.Or o => new ScimFilter.Or(EmailValueFilter(o.Left), EmailValueFilter(o.Right)),
        ScimFilter.Not n => new ScimFilter.Not(EmailValueFilter(n.Inner)),
        ScimFilter.Compare { Path: "value" } c => c with { Path = "emails.value" },
        ScimFilter.Present { Path: "value" } => new ScimFilter.Present("emails.value"),
        ScimFilter.Compare { Path: "type" or "primary" } c => Constant(new JsonObject { ["type"] = "work", ["primary"] = true }, c),
        _ => throw Unsupported($"emails[{filter}]"),
    };

    /// <summary>A comparison whose outcome does not depend on the row: "id pr" or "not (id pr)".</summary>
    private static ScimFilter Constant(JsonObject fixedValues, ScimFilter.Compare compare) =>
        compare.Matches(fixedValues) ? new ScimFilter.Present("id") : new ScimFilter.Not(new ScimFilter.Present("id"));

    private static ScimFilter Prefix(ScimFilter filter, string attribute) => filter switch
    {
        ScimFilter.And a => new ScimFilter.And(Prefix(a.Left, attribute), Prefix(a.Right, attribute)),
        ScimFilter.Or o => new ScimFilter.Or(Prefix(o.Left, attribute), Prefix(o.Right, attribute)),
        ScimFilter.Not n => new ScimFilter.Not(Prefix(n.Inner, attribute)),
        ScimFilter.Compare c => c with { Path = $"{attribute}.{c.Path}" },
        ScimFilter.Present p => p with { Path = $"{attribute}.{p.Path}" },
        _ => throw Unsupported($"{attribute}[{filter}]"),
    };

    private static Expression<Func<Group, bool>> MemberCompare(ScimFilter.Compare c, DirectoryDbContext db)
    {
        if (c.Op is not ("eq" or "ne"))
        {
            throw ScimException.InvalidFilter("Members are compared with eq or ne.");
        }

        var id = Guid.TryParse(StringValue(c), out var parsed) ? parsed : Guid.Empty;
        Expression<Func<Group, bool>> member = g => db.GroupMemberships.Any(m => m.GroupId == g.Id && m.UserId == id);
        return c.Op == "eq" ? member : Negate(member);
    }

    private static Expression<Func<T, bool>> IdCompare<T>(Expression<Func<T, Guid>> selector, ScimFilter.Compare c)
    {
        if (c.Op is not ("eq" or "ne"))
        {
            throw ScimException.InvalidFilter("Ids are compared with eq or ne.");
        }

        var id = Guid.TryParse(StringValue(c), out var parsed) ? parsed : Guid.Empty;
        var body = Expression.Equal(selector.Body, Parameter(id));
        return Expression.Lambda<Func<T, bool>>(c.Op == "eq" ? body : Expression.Not(body), selector.Parameters);
    }

    private static Expression<Func<T, bool>> BoolCompare<T>(Expression<Func<T, bool>> selector, ScimFilter.Compare c)
    {
        var value = c.Value?.GetValueKind() switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String when bool.TryParse(c.Value!.GetValue<string>(), out var b) => b,
            _ => throw ScimException.InvalidFilter($"'{c.Path}' is compared with true or false."),
        };
        if (c.Op is not ("eq" or "ne"))
        {
            throw ScimException.InvalidFilter($"'{c.Path}' is compared with eq or ne.");
        }

        var body = Expression.Equal(selector.Body, Expression.Constant(c.Op == "eq" ? value : !value));
        return Expression.Lambda<Func<T, bool>>(body, selector.Parameters);
    }

    private static Expression<Func<T, bool>> DateCompare<T>(Expression<Func<T, DateTimeOffset>> selector, ScimFilter.Compare c)
    {
        if (!DateTimeOffset.TryParse(StringValue(c), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var value))
        {
            throw ScimException.InvalidFilter($"'{c.Path}' is compared with a date-time.");
        }

        var right = Parameter(value.ToUniversalTime());
        Expression body = c.Op switch
        {
            "eq" => Expression.Equal(selector.Body, right),
            "ne" => Expression.NotEqual(selector.Body, right),
            "gt" => Expression.GreaterThan(selector.Body, right),
            "ge" => Expression.GreaterThanOrEqual(selector.Body, right),
            "lt" => Expression.LessThan(selector.Body, right),
            "le" => Expression.LessThanOrEqual(selector.Body, right),
            _ => throw ScimException.InvalidFilter($"'{c.Op}' does not apply to dates."),
        };
        return Expression.Lambda<Func<T, bool>>(body, selector.Parameters);
    }

    private static Expression<Func<T, bool>> StringCompare<T>(Expression<Func<T, string?>> selector, ScimFilter.Compare c, bool lowerValue, bool lowerColumn)
    {
        if (c.Value is null)
        {
            var isNull = Expression.Equal(selector.Body, Expression.Constant(null, typeof(string)));
            return c.Op switch
            {
                "eq" => Expression.Lambda<Func<T, bool>>(isNull, selector.Parameters),
                "ne" => Expression.Lambda<Func<T, bool>>(Expression.Not(isNull), selector.Parameters),
                _ => throw ScimException.InvalidFilter($"'{c.Op}' does not apply to null."),
            };
        }

        var text = StringValue(c);
        if (lowerValue)
        {
            text = text.ToLowerInvariant();
        }

        var column = lowerColumn ? Expression.Call(selector.Body, ToLower) : selector.Body;
        var value = Parameter(text);
        var notNull = Expression.NotEqual(selector.Body, Expression.Constant(null, typeof(string)));
        Expression body = c.Op switch
        {
            "eq" => Expression.AndAlso(notNull, Expression.Equal(column, value)),
            "ne" => Expression.OrElse(Expression.Not(notNull), Expression.NotEqual(column, value)),
            "co" => Expression.AndAlso(notNull, Expression.Call(column, Contains, value)),
            "sw" => Expression.AndAlso(notNull, Expression.Call(column, StartsWith, value)),
            "ew" => Expression.AndAlso(notNull, Expression.Call(column, EndsWith, value)),
            _ => throw ScimException.InvalidFilter($"'{c.Op}' is not supported on '{c.Path}'."),
        };
        return Expression.Lambda<Func<T, bool>>(body, selector.Parameters);
    }

    private static string StringValue(ScimFilter.Compare c) => c.Value?.GetValueKind() switch
    {
        JsonValueKind.String => c.Value.GetValue<string>(),
        null => throw ScimException.InvalidFilter($"'{c.Path}' needs a value."),
        _ => c.Value.ToJsonString(),
    };

    /// <summary>A value EF Core sends as a query parameter rather than inlining it.</summary>
    private static Expression Parameter<TValue>(TValue value)
    {
        var holder = new Holder<TValue>(value);
        return Expression.Property(Expression.Constant(holder), nameof(Holder<TValue>.Value));
    }

    private sealed class Holder<TValue>(TValue value)
    {
        public TValue Value { get; } = value;
    }

    private static Expression<Func<T, bool>> Combine<T>(
        Expression<Func<T, bool>> left, Expression<Func<T, bool>> right, Func<Expression, Expression, BinaryExpression> join)
    {
        var parameter = left.Parameters[0];
        var rightBody = new Rebind(right.Parameters[0], parameter).Visit(right.Body);
        return Expression.Lambda<Func<T, bool>>(join(left.Body, rightBody), parameter);
    }

    private static Expression<Func<T, bool>> Negate<T>(Expression<Func<T, bool>> inner) =>
        Expression.Lambda<Func<T, bool>>(Expression.Not(inner.Body), inner.Parameters);

    private sealed class Rebind(ParameterExpression from, ParameterExpression to) : ExpressionVisitor
    {
        protected override Expression VisitParameter(ParameterExpression node) => node == from ? to : base.VisitParameter(node);
    }
}
