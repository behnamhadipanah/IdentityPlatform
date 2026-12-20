using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IdentityPlatform.Audit.Domain;

namespace IdentityPlatform.Audit.Application;

public sealed class AuditOptions
{
    public const string Section = "Audit";

    /// <summary>
    /// Base64 key (at least 32 bytes) for the HMAC of the hash chain. Without it the chain uses plain SHA-256, which still
    /// shows accidental changes, but anyone who can write to the database could rebuild it.
    /// </summary>
    public string? IntegrityKey { get; set; }
}

/// <summary>The tamper-evident hash chain over audit events.</summary>
internal static class AuditChain
{
    public const int MinimumKeyBytes = 32;

    /// <summary>Same lock id for every writer, so chained inserts are serialized across instances.</summary>
    public const long AdvisoryLockId = 0x4155_4449_545F_4348; // "AUDIT_CH"

    /// <summary>PostgreSQL keeps microseconds; the hash must cover the value that is read back.</summary>
    public static DateTimeOffset Truncate(DateTimeOffset value) =>
        new(value.UtcTicks - value.UtcTicks % 10, TimeSpan.Zero);

    public static byte[]? ParseKey(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            return null;
        }

        var key = Convert.FromBase64String(base64);
        if (key.Length < MinimumKeyBytes)
        {
            throw new InvalidOperationException($"Audit:IntegrityKey must be at least {MinimumKeyBytes} bytes (base64).");
        }

        return key;
    }

    /// <summary>A stable serialization: fixed field order, UTC times in microseconds, details sorted by key.</summary>
    public static string Canonical(AuditEvent e)
    {
        using var stream = new MemoryStream();
        using (var json = new Utf8JsonWriter(stream))
        {
            json.WriteStartArray();
            json.WriteNumberValue(e.Sequence);
            json.WriteStringValue(e.Id);
            json.WriteStringValue(Truncate(e.OccurredAt).ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture));
            WriteNullable(json, e.TenantId?.ToString());
            WriteNullable(json, e.RealmId?.ToString());
            json.WriteStringValue(e.ActorType);
            json.WriteStringValue(e.ActorId);
            json.WriteStringValue(e.Action);
            json.WriteStringValue(e.Outcome);
            WriteNullable(json, e.TargetType);
            WriteNullable(json, e.TargetId);
            WriteNullable(json, e.CorrelationId);
            json.WriteStartObject();
            foreach (var pair in e.Details.OrderBy(p => p.Key, StringComparer.Ordinal))
            {
                json.WritePropertyName(pair.Key);
                WriteNullable(json, pair.Value);
            }

            json.WriteEndObject();
            json.WriteEndArray();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    public static string ComputeHash(byte[]? key, string previousHash, AuditEvent e)
    {
        var data = Encoding.UTF8.GetBytes(previousHash + "\n" + Canonical(e));
        var hash = key is null ? SHA256.HashData(data) : HMACSHA256.HashData(key, data);
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>Checks one event against the one before it; null when it is intact.</summary>
    public static string? Check(byte[]? key, long expectedSequence, string expectedPrevious, AuditEvent e)
    {
        if (e.Hash is null)
        {
            return "Event has no hash although chained events precede it.";
        }

        if (e.Sequence != expectedSequence)
        {
            return $"Expected sequence {expectedSequence} but found {e.Sequence}: events were removed or inserted.";
        }

        if (!string.Equals(e.PreviousHash, expectedPrevious, StringComparison.Ordinal))
        {
            return "Previous hash does not match the event before it.";
        }

        var computed = ComputeHash(key, expectedPrevious, e);
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(computed), Encoding.ASCII.GetBytes(e.Hash))
            ? null
            : "Hash does not match the event's content: the event was changed.";
    }

    private static void WriteNullable(Utf8JsonWriter json, string? value)
    {
        if (value is null)
        {
            json.WriteNullValue();
        }
        else
        {
            json.WriteStringValue(value);
        }
    }
}
