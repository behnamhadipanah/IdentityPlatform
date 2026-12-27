using System.Net;
using System.Net.Mail;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.BuildingBlocks;

public sealed record EmailMessage(string To, string Subject, string TextBody);

/// <summary>Sends transactional mail (email verification, later password reset).</summary>
public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken);
}

public sealed class SmtpOptions
{
    public const string Section = "Email:Smtp";

    /// <summary>When empty, mail is not sent: it is logged (with its body only in Development).</summary>
    public string? Host { get; set; }
    public int Port { get; set; } = 587;
    public bool EnableSsl { get; set; } = true;
    public string? Username { get; set; }
    public string? Password { get; set; }
    public string From { get; set; } = "no-reply@identityplatform.local";
}

public static class EmailServiceCollectionExtensions
{
    public static IServiceCollection AddEmail(this IServiceCollection services, Microsoft.Extensions.Configuration.IConfiguration configuration)
    {
        services.Configure<SmtpOptions>(configuration.GetSection(SmtpOptions.Section));
        services.AddSingleton<IEmailSender>(sp =>
        {
            var options = sp.GetRequiredService<IOptions<SmtpOptions>>();
            return string.IsNullOrWhiteSpace(options.Value.Host)
                ? new LoggingEmailSender(sp.GetRequiredService<ILogger<LoggingEmailSender>>(), sp.GetRequiredService<IHostEnvironment>())
                : new SmtpEmailSender(options);
        });
        return services;
    }
}

public sealed class SmtpEmailSender(IOptions<SmtpOptions> options) : IEmailSender
{
    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        var o = options.Value;
        using var client = new SmtpClient(o.Host, o.Port) { EnableSsl = o.EnableSsl, DeliveryMethod = SmtpDeliveryMethod.Network };
        if (!string.IsNullOrEmpty(o.Username))
        {
            client.Credentials = new NetworkCredential(o.Username, o.Password);
        }

        using var mail = new MailMessage(o.From, message.To, message.Subject, message.TextBody)
        {
            SubjectEncoding = System.Text.Encoding.UTF8,
            BodyEncoding = System.Text.Encoding.UTF8,
        };
        await client.SendMailAsync(mail, cancellationToken);
    }
}

/// <summary>Used when no SMTP host is configured. Never logs a body (it holds one-time links) outside Development.</summary>
public sealed partial class LoggingEmailSender(ILogger<LoggingEmailSender> logger, IHostEnvironment environment) : IEmailSender
{
    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        if (environment.IsDevelopment())
        {
            LogWithBody(logger, message.Subject, message.TextBody);
        }
        else
        {
            LogWithoutBody(logger, message.Subject);
        }

        return Task.CompletedTask;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Email not sent (no SMTP host configured). Subject: {Subject}\n{Body}")]
    private static partial void LogWithBody(ILogger logger, string subject, string body);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Email not sent: configure Email:Smtp:Host. Subject: {Subject}")]
    private static partial void LogWithoutBody(ILogger logger, string subject);
}
