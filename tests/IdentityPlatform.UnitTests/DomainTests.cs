using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Domain;
using IdentityPlatform.Directory.Domain;
using IdentityPlatform.Sessions.Domain;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Domain;

namespace IdentityPlatform.UnitTests;

public class SlugTests
{
    [Theory]
    [InlineData("acme")]
    [InlineData("acme-01")]
    [InlineData("a")]
    public void Accepts_valid_slugs(string slug) => Assert.True(Slug.Create(slug, "slug").IsSuccess);

    [Theory]
    [InlineData("")]
    [InlineData("-acme")]
    [InlineData("acme-")]
    [InlineData("ac me")]
    [InlineData("acme_corp")]
    [InlineData(null)]
    public void Rejects_invalid_slugs(string? slug) => Assert.True(Slug.Create(slug, "slug").IsFailure);

    [Fact]
    public void Normalises_to_lower_case() => Assert.Equal("acme", Slug.Create(" ACME ", "slug").Value);
}

public class TenantTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    [Fact]
    public void Disabled_tenant_cannot_be_reactivated()
    {
        var tenant = Tenant.Create("acme", "Acme", Now).Value;
        Assert.True(tenant.ChangeStatus(TenantStatus.Disabled, Now).IsSuccess);
        Assert.False(tenant.AcceptsAuthentication);
        Assert.True(tenant.ChangeStatus(TenantStatus.Active, Now).IsFailure);
    }

    [Fact]
    public void Suspended_tenant_does_not_accept_authentication()
    {
        var tenant = Tenant.Create("acme", "Acme", Now).Value;
        tenant.ChangeStatus(TenantStatus.Suspended, Now);
        Assert.False(tenant.AcceptsAuthentication);
    }

    [Fact]
    public void Realm_settings_are_validated()
    {
        var realm = Realm.Create(Guid.NewGuid(), "main", "Main", Now).Value;
        Assert.True(realm.Update(null, new RealmSettings { AccessTokenLifetimeSeconds = 5 }, Now).IsFailure);
        Assert.True(realm.Update(null, new RealmSettings { PasswordMinLength = 4 }, Now).IsFailure);
        Assert.True(realm.Update(null, new RealmSettings { SsoSessionIdleSeconds = 3600, SsoSessionMaxSeconds = 600 }, Now).IsFailure);
        Assert.True(realm.Update("Renamed", new RealmSettings(), Now).IsSuccess);
    }
}

public class ClientTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static Client.Settings With(IReadOnlyList<string>? redirects = null, IReadOnlyList<string>? grants = null) =>
        new(null, redirects ?? ["https://app.example.com/callback"], null, grants, null, null, null);

    [Theory]
    [InlineData("https://app.example.com/callback")]
    [InlineData("http://localhost:4200/callback")]
    [InlineData("http://127.0.0.1:5000/cb")]
    [InlineData("com.example.app:/oauth2redirect")]
    public void Accepts_safe_redirect_uris(string uri) => Assert.True(Client.ValidateRedirectUri(uri).IsSuccess);

    [Theory]
    [InlineData("http://app.example.com/callback")]
    [InlineData("https://*.example.com/callback")]
    [InlineData("https://app.example.com/callback#frag")]
    [InlineData("/relative")]
    [InlineData("javascript:alert(1)")]
    [InlineData("")]
    public void Rejects_unsafe_redirect_uris(string uri) => Assert.True(Client.ValidateRedirectUri(uri).IsFailure);

    [Theory]
    [InlineData("implicit")]
    [InlineData("password")]
    [InlineData("urn:ietf:params:oauth:grant-type:device_code")]
    public void Rejects_unsupported_grants(string grant) =>
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With(grants: [grant]), Now).IsFailure);

    [Fact]
    public void Public_client_cannot_use_client_credentials() =>
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With(grants: [GrantTypes.ClientCredentials]), Now).IsFailure);

    [Fact]
    public void Authorization_code_client_needs_a_redirect_uri() =>
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With(redirects: []), Now).IsFailure);

    [Fact]
    public void Redirect_matching_is_exact()
    {
        var client = Client.Register(Scope, "app", ClientType.Public, With(), Now).Value.ToDescriptor();
        Assert.True(client.HasRedirectUri("https://app.example.com/callback"));
        Assert.False(client.HasRedirectUri("https://app.example.com/callback/"));
        Assert.False(client.HasRedirectUri("https://app.example.com/callback?x=1"));
        Assert.False(client.HasRedirectUri("https://APP.example.com/callback"));
    }

    [Fact]
    public void Audience_defaults_to_client_id()
    {
        var client = Client.Register(Scope, "app", ClientType.Public, With(), Now).Value.ToDescriptor();
        Assert.Equal(["app"], client.Audiences);
    }

    [Fact]
    public void User_attribute_claims_are_kept_on_the_descriptor()
    {
        var client = Client.Register(Scope, "app", ClientType.Public, With() with { UserAttributeClaims = ["flonixo_user_id", "flonixo_user_id"] }, Now).Value.ToDescriptor();
        Assert.Equal(["flonixo_user_id"], client.UserAttributeClaims);
    }

    [Fact]
    public void User_id_claim_is_validated_and_can_be_cleared()
    {
        var client = Client.Register(Scope, "app", ClientType.Public, With() with { UserIdClaim = "flonixo_user_id" }, Now).Value;
        Assert.Equal("flonixo_user_id", client.ToDescriptor().UserIdClaim);
        Assert.True(client.Apply(With() with { UserIdClaim = "" }, Now).IsSuccess);
        Assert.Null(client.UserIdClaim);
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With() with { UserIdClaim = "sub" }, Now).IsFailure);
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With() with { UserIdClaim = "x", UserAttributeClaims = ["x"] }, Now).IsFailure);
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("roles")]
    [InlineData("amr")]
    [InlineData("1bad")]
    [InlineData("has space")]
    public void Reserved_or_malformed_user_attribute_claims_are_rejected(string claim) =>
        Assert.True(Client.Register(Scope, "app", ClientType.Public, With() with { UserAttributeClaims = [claim] }, Now).IsFailure);

    [Fact]
    public void Client_secret_hash_round_trips_and_rejects_wrong_secret()
    {
        var secret = Clients.Application.ClientSecrets.Generate();
        var hash = Clients.Application.ClientSecrets.Hash(secret);
        Assert.True(Clients.Application.ClientSecrets.Verify(secret, hash));
        Assert.False(Clients.Application.ClientSecrets.Verify(secret + "x", hash));
        Assert.False(Clients.Application.ClientSecrets.Verify(secret, null));
    }
}

public class DirectoryTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    [Fact]
    public void Usernames_and_emails_are_normalised()
    {
        var user = User.Create(Scope, "Alice", new User.Profile("Alice@Example.com", true, null, null, null), Now).Value;
        Assert.Equal("alice", user.Username);
        Assert.Equal("alice@example.com", user.Email);
        Assert.True(user.EmailVerified);
    }

    [Fact]
    public void Changing_email_clears_verification()
    {
        var user = User.Create(Scope, "alice", new User.Profile("a@example.com", true, null, null, null), Now).Value;
        user.Update(new User.Profile("b@example.com", null, null, null, null), Now);
        Assert.False(user.EmailVerified);
    }

    [Theory]
    [InlineData("not an email")]
    [InlineData("a@")]
    public void Rejects_invalid_email(string email) =>
        Assert.True(User.Create(Scope, "alice", new User.Profile(email, null, null, null, null), Now).IsFailure);

    [Fact]
    public void Credential_locks_after_max_failures_and_unlocks_after_timeout()
    {
        var credential = new PasswordCredential(Guid.NewGuid(), "hash", Now);
        credential.RegisterFailure(3, TimeSpan.FromMinutes(5), Now);
        credential.RegisterFailure(3, TimeSpan.FromMinutes(5), Now);
        Assert.False(credential.IsLocked(Now));
        credential.RegisterFailure(3, TimeSpan.FromMinutes(5), Now);
        Assert.True(credential.IsLocked(Now));
        Assert.False(credential.IsLocked(Now.AddMinutes(6)));
    }
}

public class SessionTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    [Fact]
    public void Session_expires_on_idle_absolute_and_revocation()
    {
        var session = new UserSession(Scope, Guid.NewGuid(), TimeSpan.FromMinutes(30), TimeSpan.FromHours(10), ["pwd"], null, null, Now);
        Assert.True(session.IsActive(Now.AddMinutes(29)));
        Assert.False(session.IsActive(Now.AddMinutes(31)));

        session.Touch(Now.AddHours(9.9));
        Assert.True(session.IsActive(Now.AddHours(9.95)));
        Assert.False(session.IsActive(Now.AddHours(10)));

        session.Revoke("test", Now);
        Assert.False(session.IsActive(Now));
    }
}

public class RoleGraphTests
{
    private static readonly Guid A = Guid.NewGuid(), B = Guid.NewGuid(), C = Guid.NewGuid(), D = Guid.NewGuid();

    private static Dictionary<Guid, List<Guid>> Graph() => new() { [A] = [B], [B] = [C, D] };

    [Fact]
    public void Expand_follows_composites_transitively() =>
        Assert.Equal(new HashSet<Guid> { A, B, C, D }, IdentityPlatform.AccessControl.Domain.RoleGraph.Expand([A], Graph()));

    [Fact]
    public void Cycles_and_self_links_are_detected()
    {
        Assert.True(IdentityPlatform.AccessControl.Domain.RoleGraph.WouldCreateCycle(C, A, Graph()));
        Assert.True(IdentityPlatform.AccessControl.Domain.RoleGraph.WouldCreateCycle(A, A, Graph()));
        Assert.False(IdentityPlatform.AccessControl.Domain.RoleGraph.WouldCreateCycle(A, D, Graph()));
        Assert.False(IdentityPlatform.AccessControl.Domain.RoleGraph.WouldCreateCycle(D, C, Graph()));
    }
}
