using System.Security.Cryptography.X509Certificates;
using IdentityPlatform.SharedKernel;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Keys.Contracts;

/// <summary>Per-realm signing keys. Private key material never leaves the Keys module except as signing credentials.</summary>
public interface IRealmKeyStore
{
    /// <summary>Returns the active signing key of the realm, creating one if the realm has none.</summary>
    Task<SigningCredentials> GetSigningCredentialsAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>Public keys that tokens of the realm may be signed with (active and passive).</summary>
    Task<IReadOnlyList<SecurityKey>> GetValidationKeysAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>
    /// The active key as a self-signed X.509 certificate with its private key, for XML signatures (SAML). The
    /// certificate is created once per key and kept, so relying parties can pin it.
    /// </summary>
    Task<X509Certificate2> GetSigningCertificateAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>Certificates (public only) of the published keys, active first, for SAML metadata (rollover).</summary>
    Task<IReadOnlyList<X509Certificate2>> GetPublicCertificatesAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>Public JWKs for the JWKS endpoint.</summary>
    Task<IReadOnlyList<JsonWebKey>> GetPublicJwksAsync(RealmScope scope, CancellationToken cancellationToken);
}
