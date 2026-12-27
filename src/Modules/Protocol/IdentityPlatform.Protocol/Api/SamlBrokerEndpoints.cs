using System.Security.Cryptography;
using System.Text;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Protocol.Application;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// The SAML side of identity brokering. The external IdP posts its Response to <c>/broker/{alias}/endpoint</c>
/// (the ACS URL). That POST is cross-site, so the SameSite=Lax broker cookie is not sent with it; the endpoint then
/// answers with a page that posts the same fields again from this origin, where the cookie is sent. Only then is the
/// response checked against the request this browser started (RelayState = state, InResponseTo = request ID).
/// </summary>
internal static partial class OidcEndpoints
{
    private const string ResubmitField = "ip_resubmit";

    private static async Task<IResult> BrokerSamlDescriptorAsync(HttpContext http, string alias, IIdentityBroker broker, IRealmKeyStore keys, CancellationToken ct)
    {
        var realm = http.Realm();
        if (await broker.FindProviderAsync(realm.Scope, alias, ct) is not { Type: IdentityProviderTypes.Saml })
        {
            return Results.NotFound();
        }

        var certificates = await keys.GetPublicCertificatesAsync(realm.Scope, ct);
        try
        {
            http.Response.Headers.CacheControl = "public, max-age=300";
            return Results.Content(SamlMessages.ServiceProviderMetadata(realm.Issuer, BrokerRedirectUri(realm, alias), true, certificates),
                "application/samlmetadata+xml; charset=utf-8");
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private static async Task<IResult> BrokerSamlCallbackAsync(HttpContext http, string alias, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        if (!http.Request.HasFormContentType)
        {
            return MessageView(http, "Cannot sign in", "Unsupported request.", StatusCodes.Status400BadRequest);
        }

        var form = await http.Request.ReadFormAsync(ct);
        var samlResponse = form["SAMLResponse"].ToString();
        var relayState = form["RelayState"].ToString();
        if (samlResponse.Length is 0 or > BuildingBlocks.Saml.MaxMessageBytes * 2 || relayState.Length > 500)
        {
            return MessageView(http, "Cannot sign in", "The identity provider's response is missing or not valid.", StatusCodes.Status400BadRequest);
        }

        var cookies = services.GetRequiredService<BrokerCookies>();
        var state = cookies.Read<BrokerState>(http, BrokerCookies.StateCookie);
        if (state is null && form[ResubmitField] != "1")
        {
            var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["SAMLResponse"] = samlResponse, [ResubmitField] = "1" };
            if (relayState.Length > 0)
            {
                fields["RelayState"] = relayState;
            }

            var issuerPath = new Uri(realm.Issuer).AbsolutePath;
            return new SamlPostResult(LoginPages.SamlPost(
                $"{issuerPath}{Broker}/{Uri.EscapeDataString(alias)}/endpoint", fields, $"{issuerPath}{SamlPath}/autopost.js", "Finishing your sign-in."));
        }

        cookies.Clear(http, realm, BrokerCookies.StateCookie);
        if (state is null || state.TenantId != realm.TenantId || state.RealmId != realm.RealmId || state.Alias != alias
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(relayState), Encoding.UTF8.GetBytes(state.State)))
        {
            return MessageView(http, "Sign-in expired", "Your sign-in took too long or was started in another browser. Go back to the application and try again.",
                StatusCodes.Status400BadRequest);
        }

        var parameters = state.Parameters;
        UiText.Use(parameters.GetValueOrDefault("ui_locales"));
        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        var broker = services.GetRequiredService<IIdentityBroker>();
        var provider = await broker.FindProviderAsync(realm.Scope, alias, ct);
        if (provider is not { Type: IdentityProviderTypes.Saml })
        {
            return Notice(http, realm, parameters, "This sign-in option is no longer available.");
        }

        var identity = await broker.CompleteSamlAsync(realm.Scope, alias,
            new SamlBrokerCallback(samlResponse, BrokerRedirectUri(realm, alias), realm.Issuer, BrokerLoginRequest.SamlRequestIdFor(state.Nonce)), ct);
        return await FinishBrokerAsync(http, realm, request, parameters, provider, identity, ct);
    }
}
