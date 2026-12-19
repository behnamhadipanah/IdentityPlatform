using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Protocol.Application;

public static class OidcScopes
{
    public const string OpenId = "openid";
    public const string Profile = "profile";
    public const string Email = "email";
    public const string Groups = "groups";

    public static readonly string[] Standard = [OpenId, Profile, Email, Groups];
}

public static class OAuthErrors
{
    public const string InvalidRequest = "invalid_request";
    public const string InvalidClient = "invalid_client";
    public const string InvalidGrant = "invalid_grant";
    public const string UnauthorizedClient = "unauthorized_client";
    public const string UnsupportedGrantType = "unsupported_grant_type";
    public const string UnsupportedResponseType = "unsupported_response_type";
    public const string InvalidScope = "invalid_scope";
    public const string AccessDenied = "access_denied";
    public const string LoginRequired = "login_required";
    public const string InvalidToken = "invalid_token";
    public const string TemporarilyUnavailable = "temporarily_unavailable";
}

/// <summary>PKCE (RFC 7636). Only S256 is accepted; "plain" is rejected.</summary>
public static partial class Pkce
{
    [GeneratedRegex("^[A-Za-z0-9\\-._~]{43,128}$")]
    private static partial Regex VerifierPattern();

    [GeneratedRegex("^[A-Za-z0-9\\-_]{43}$")]
    private static partial Regex ChallengePattern();

    public static bool IsValidChallenge(string? challenge) => challenge is not null && ChallengePattern().IsMatch(challenge);

    public static string ComputeChallenge(string verifier) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    public static bool Verify(string? verifier, string challenge)
    {
        if (verifier is null || !VerifierPattern().IsMatch(verifier))
        {
            return false;
        }

        var computed = Encoding.ASCII.GetBytes(ComputeChallenge(verifier));
        return CryptographicOperations.FixedTimeEquals(computed, Encoding.ASCII.GetBytes(challenge));
    }
}

/// <summary>Opaque high-entropy handles (codes, refresh tokens). Only their SHA-256 is persisted.</summary>
public static class OpaqueHandle
{
    public static string Create() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public static byte[] Hash(string handle) => SHA256.HashData(Encoding.UTF8.GetBytes(handle));
}
