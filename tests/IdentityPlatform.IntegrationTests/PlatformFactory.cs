using System.Collections.Concurrent;
using IdentityPlatform.BuildingBlocks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Mvc.Testing;
using Testcontainers.PostgreSql;

namespace IdentityPlatform.IntegrationTests;

/// <summary>
/// Runs the real host against a real PostgreSQL. Uses Testcontainers by default; set IDP_TEST_CONNECTION to use
/// an existing server instead (the database is created by migrations).
/// </summary>
public sealed class PlatformFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminCliSecret = "integration-test-admin-cli-secret-0123456789";
    public const string AdminPassword = "Integration-Admin-Pass-1";

    private PostgreSqlContainer? _container;
    private string _connectionString = string.Empty;

    public async Task InitializeAsync()
    {
        var external = Environment.GetEnvironmentVariable("IDP_TEST_CONNECTION");
        if (!string.IsNullOrEmpty(external))
        {
            _connectionString = external;
            return;
        }

        _container = new PostgreSqlBuilder("postgres:17-alpine").Build();
        await _container.StartAsync();
        _connectionString = _container.GetConnectionString();
    }

    async Task IAsyncLifetime.DisposeAsync()
    {
        await DisposeAsync();
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:IdentityPlatform", _connectionString);
        builder.UseSetting("IdentityPlatform:PublicBaseUrl", "http://localhost");
        builder.UseSetting("Bootstrap:AdminUsername", "admin");
        builder.UseSetting("Bootstrap:AdminPassword", AdminPassword);
        builder.UseSetting("Bootstrap:AdminCliSecret", AdminCliSecret);
        builder.UseSetting("RateLimiting:ProtocolPermitsPerMinute", "10000");
        builder.UseSetting("RateLimiting:ScimPermitsPerMinute", "10000");
        builder.UseSetting("Webhooks:PollMilliseconds", "100");
        builder.UseSetting("Audit:IntegrityKey", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("integration-test-audit-key-0123456789")));
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IEmailSender>(Emails);
            services.AddHttpClient(IdentityPlatform.Events.Application.WebhookDispatcher.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => new WebhookReceiver.Handler(Webhooks));
            // Identity brokering tests use another realm of this host as the external provider.
            services.AddHttpClient(IdentityPlatform.Federation.Application.FederationService.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => Server.CreateHandler());
        });
    }

    /// <summary>Every webhook request the host sent, newest last.</summary>
    public WebhookReceiver Webhooks { get; } = new();

    /// <summary>Every email the host "sent", newest last.</summary>
    public CapturingEmailSender Emails { get; } = new();

    public HttpClient Browser() => CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
}

public sealed class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _sent = new();

    public IReadOnlyList<EmailMessage> Sent => _sent.ToArray();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        _sent.Enqueue(message);
        return Task.CompletedTask;
    }

    public EmailMessage LastTo(string address) => Sent.Last(m => m.To == address);
}

/// <summary>Stands in for applications receiving webhooks: records requests and answers per URL.</summary>
public sealed class WebhookReceiver
{
    private readonly ConcurrentQueue<Received> _received = new();
    private readonly ConcurrentDictionary<string, System.Net.HttpStatusCode> _answers = new(StringComparer.Ordinal);

    public sealed record Received(string Url, IReadOnlyDictionary<string, string> Headers, byte[] Body)
    {
        public string Text => System.Text.Encoding.UTF8.GetString(Body);
    }

    public IReadOnlyList<Received> For(string url) => _received.Where(r => r.Url == url).ToArray();

    /// <summary>The status code this URL answers with (200 unless set).</summary>
    public void Answer(string url, System.Net.HttpStatusCode status) => _answers[url] = status;

    /// <summary>Waits until <paramref name="url"/> has received at least <paramref name="count"/> requests.</summary>
    public async Task<IReadOnlyList<Received>> WaitForAsync(string url, int count, int timeoutSeconds = 15)
    {
        var deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
        while (DateTime.UtcNow < deadline)
        {
            var list = For(url);
            if (list.Count >= count)
            {
                return list;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"{url} received {For(url).Count} of {count} webhook requests.");
    }

    public sealed class Handler(WebhookReceiver receiver) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken);
            var headers = request.Headers.Concat(request.Content?.Headers ?? Enumerable.Empty<KeyValuePair<string, IEnumerable<string>>>())
                .ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
            var url = request.RequestUri!.ToString();
            receiver._received.Enqueue(new Received(url, headers, body));
            return new HttpResponseMessage(receiver._answers.TryGetValue(url, out var status) ? status : System.Net.HttpStatusCode.OK);
        }
    }
}

[CollectionDefinition(Name)]
public sealed class PlatformCollection : ICollectionFixture<PlatformFactory>
{
    public const string Name = "platform";
}
