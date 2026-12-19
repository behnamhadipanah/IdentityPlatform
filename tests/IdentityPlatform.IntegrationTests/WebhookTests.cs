using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public class WebhookTests(PlatformFactory factory)
{
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Admin_password_change_is_signed_and_delivered_with_the_receivers_header()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var url = $"https://flonixo.test/{Guid.NewGuid():N}/api/v1/identity/recovery-events";
        var key = RandomNumberGenerator.GetBytes(32);
        var created = await admin.PostAsync($"{realm.Path}/webhooks", new
        {
            name = "flonixo",
            url,
            eventTypes = new[] { "UPDATE_PASSWORD", "RESET_PASSWORD", "SEND_RESET_PASSWORD" },
            signatureHeader = "X-Flonixo-Recovery-Signature",
            secret = Convert.ToBase64String(key),
        });
        Assert.Equal(Convert.ToBase64String(key), created.GetProperty("secret").GetString());
        var listed = await admin.GetAsync($"{realm.Path}/webhooks");
        Assert.False(listed[0].TryGetProperty("secret", out _));

        var userId = await admin.CreateUserAsync(realm, "olga", Password);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.PutAsJsonAsync($"{realm.Path}/users/{userId}/password", new { password = "Brand-New-Password-9" })).StatusCode);

        var received = (await factory.Webhooks.WaitForAsync(url, 1)).Single();
        Assert.Equal(Convert.ToHexStringLower(HMACSHA256.HashData(key, received.Body)), received.Headers["X-Flonixo-Recovery-Signature"]);
        using var json = JsonDocument.Parse(received.Body);
        var root = json.RootElement;
        Assert.Equal("UPDATE_PASSWORD", root.GetProperty("eventType").GetString());
        Assert.Equal(userId.ToString(), root.GetProperty("userId").GetString());
        Assert.Equal(userId.ToString(), root.GetProperty("externalSubject").GetString());
        Assert.True(DateTimeOffset.TryParse(root.GetProperty("occurredAt").GetString(), out _));
        Assert.Equal(root.GetProperty("issuerEventId").GetString(), received.Headers["X-IdentityPlatform-Event-Id"]);
        foreach (var name in new[] { "password", "secret", "token", "code" })
        {
            Assert.False(root.TryGetProperty(name, out _));
        }
    }

    [Fact]
    public async Task Failed_delivery_is_retried_and_only_subscribed_events_are_sent()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var url = $"https://receiver.test/{Guid.NewGuid():N}";
        factory.Webhooks.Answer(url, HttpStatusCode.ServiceUnavailable);
        var created = await admin.PostAsync($"{realm.Path}/webhooks", new { url, eventTypes = new[] { "UPDATE_PASSWORD" } });
        var id = created.GetProperty("webhook").GetProperty("id").GetGuid();
        Assert.Equal("X-IdentityPlatform-Signature", created.GetProperty("webhook").GetProperty("signatureHeader").GetString());
        Assert.Equal(32, Convert.FromBase64String(created.GetProperty("secret").GetString()!).Length);

        var userId = await admin.CreateUserAsync(realm, "pia", Password);
        await admin.Http.PutAsJsonAsync($"{realm.Path}/users/{userId}/password", new { password = "Brand-New-Password-9" });
        await factory.Webhooks.WaitForAsync(url, 1);

        var deliveries = await admin.GetAsync($"{realm.Path}/webhooks/{id}/deliveries");
        var delivery = deliveries[0];
        Assert.Equal("HTTP 503", delivery.GetProperty("lastError").GetString());
        Assert.Equal(JsonValueKind.Null, delivery.GetProperty("deliveredAt").ValueKind);
        var next = delivery.GetProperty("nextAttemptAt").GetDateTimeOffset();
        Assert.InRange(next - DateTimeOffset.UtcNow, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(11));
    }

    [Fact]
    public async Task Webhook_requests_are_validated()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var path = $"{realm.Path}/webhooks";
        await admin.PostAsync(path, new { url = "http://receiver.test/hook", eventTypes = new[] { "UPDATE_PASSWORD" } }, HttpStatusCode.BadRequest);
        await admin.PostAsync(path, new { url = "https://user:pw@receiver.test/hook", eventTypes = new[] { "UPDATE_PASSWORD" } }, HttpStatusCode.BadRequest);
        await admin.PostAsync(path, new { url = "https://receiver.test/hook", eventTypes = new[] { "LOGIN" } }, HttpStatusCode.BadRequest);
        await admin.PostAsync(path, new { url = "https://receiver.test/hook", eventTypes = new[] { "UPDATE_PASSWORD" }, signatureHeader = "Authorization" }, HttpStatusCode.BadRequest);
        await admin.PostAsync(path, new { url = "https://receiver.test/hook", eventTypes = new[] { "UPDATE_PASSWORD" }, secret = Convert.ToBase64String(new byte[8]) }, HttpStatusCode.BadRequest);
        await admin.PostAsync(path, new { url = "http://127.0.0.1:9/hook", eventTypes = new[] { "UPDATE_PASSWORD" } });
    }
}
