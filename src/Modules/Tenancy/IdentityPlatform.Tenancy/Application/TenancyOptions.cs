namespace IdentityPlatform.Tenancy.Application;

public sealed class PlatformOptions
{
    public const string Section = "IdentityPlatform";

    /// <summary>Canonical external base URL, for example https://id.example.com. Issuers are built from this, never from the Host header.</summary>
    public string PublicBaseUrl { get; set; } = "http://localhost:8080";
}
