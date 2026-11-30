using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Tiresias.Audit;

/// <param name="Line">The 1-based line of the <see cref="AuditKind.Anchor"/> record.</param>
/// <param name="AnchoredLine">The last line the token covers: it and every line before it existed no later than <paramref name="Time"/>. 0 is the empty log.</param>
/// <param name="Signer">The verified TSA certificate's subject.</param>
/// <param name="Thumbprint">The verified TSA certificate's SHA-256 thumbprint.</param>
public sealed record AnchorCheck(int Line, int? AnchoredLine, DateTimeOffset? Time, string? Signer, string? Error, string? Thumbprint = null)
{
    public bool IsValid => Error is null;
}

/// <summary>
/// RFC 3161 anchors over the audit log's head. The hash chain proves order; a token from a trusted
/// TSA over a head proves that head, and so every line up to it, existed no later than the token's
/// time. The TSA is sent only the head hash itself as the message imprint (SHA-256 already), never
/// a line.
/// </summary>
public static class AuditAnchors
{
    const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    const string TimeStampingEku = "1.3.6.1.5.5.7.3.8";

    /// <summary>What to ask the TSA to timestamp for <paramref name="head"/>, as a SHA-256 hash.</summary>
    public static byte[] Imprint(string head) => Convert.FromHexString(head);

    /// <summary>
    /// Whether <paramref name="token"/> is a validly signed RFC 3161 token over <paramref name="head"/>
    /// whose signing certificate chains to <paramref name="trustedRoots"/> (or the OS trust store when <c>null</c>).
    /// </summary>
    public static (DateTimeOffset? Time, string? Signer, string? Thumbprint, string? Error) Check(byte[] token, string head, X509Certificate2Collection? trustedRoots = null)
    {
        if (!Rfc3161TimestampToken.TryDecode(token, out var decoded, out _))
            return (null, null, null, "not an RFC 3161 timestamp token");
        var info = decoded.TokenInfo;
        if (info.HashAlgorithmId.Value != Sha256Oid)
            return (null, null, null, $"imprint uses {info.HashAlgorithmId.Value}, not SHA-256");
        var imprint = Imprint(head);
        if (!info.GetMessageHash().Span.SequenceEqual(imprint))
            return (null, null, null, "the token is for another head");
        if (!decoded.VerifySignatureForHash(imprint, HashAlgorithmName.SHA256, out var signer, extraCandidates: null) || signer is null)
            return (null, null, null, "the token's signature does not verify");
        using (signer)
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = info.Timestamp.UtcDateTime;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid(TimeStampingEku));
            foreach (var extra in decoded.AsSignedCms().Certificates)
                chain.ChainPolicy.ExtraStore.Add(extra);
            if (trustedRoots is not null)
            {
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(trustedRoots);
            }
            if (!chain.Build(signer))
                return (null, null, null, "the TSA certificate does not chain to a trusted root");
            return (info.Timestamp, signer.Subject, signer.GetCertHashString(HashAlgorithmName.SHA256), null);
        }
    }

    /// <summary>Checks every anchor in the log at <paramref name="path"/> against the hash-linked lines before it.</summary>
    public static IReadOnlyList<AnchorCheck> Verify(string path, X509Certificate2Collection? trustedRoots = null)
    {
        var heads = new Dictionary<string, int>(StringComparer.Ordinal) { [AuditLog.Genesis] = 0 };
        var checks = new List<AnchorCheck>();
        var prev = AuditLog.Genesis;
        var chainBroken = false;
        var lastAnchored = -1;
        DateTimeOffset? lastTime = null;
        var number = 0;
        foreach (var line in File.ReadLines(path))
        {
            number++;
            if (!chainBroken && !HasPrevHash(line, prev))
                chainBroken = true;
            if (Anchor(line) is { } evidence)
            {
                if (chainBroken)
                    checks.Add(new(number, null, null, null, "audit log hash chain is broken before this anchor"));
                else
                {
                    var check = VerifyOne(number, evidence, heads, trustedRoots);
                    if (check.IsValid && check.AnchoredLine is { } anchored && check.Time is { } time)
                    {
                        if (anchored <= lastAnchored)
                            check = check with { Error = "anchor does not advance past an earlier anchor" };
                        else if (lastTime is { } earlier && time < earlier)
                            check = check with { Error = "anchor timestamp moves backward" };
                        else
                        {
                            lastAnchored = anchored;
                            lastTime = time;
                        }
                    }
                    checks.Add(check);
                }
            }
            prev = AuditLog.Hash(line);
            if (!chainBroken)
                heads.TryAdd(prev, number);
        }
        return checks;
    }

    static bool HasPrevHash(string line, string expected)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty("prevHash", out var prop) && prop.GetString() == expected;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    static AnchorCheck VerifyOne(int number, string evidence, Dictionary<string, int> heads, X509Certificate2Collection? trustedRoots)
    {
        byte[] token;
        try
        {
            token = Convert.FromBase64String(evidence);
        }
        catch (FormatException)
        {
            return new(number, null, null, null, "evidence is not base64");
        }
        if (!Rfc3161TimestampToken.TryDecode(token, out var decoded, out _))
            return new(number, null, null, null, "not an RFC 3161 timestamp token");

        var head = Convert.ToHexStringLower(decoded.TokenInfo.GetMessageHash().Span);
        if (!heads.TryGetValue(head, out var anchored))
            return new(number, null, null, null, "the token covers no earlier head of this log");
        var (time, signer, thumbprint, error) = Check(token, head, trustedRoots);
        return new(number, anchored, time, signer, error, thumbprint);
    }

    static string? Anchor(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            return root.TryGetProperty("kind", out var kind) && kind.GetString() == nameof(AuditKind.Anchor)
                ? root.TryGetProperty("evidence", out var e) ? e.GetString() ?? "" : ""
                : null;
        }
        catch (JsonException)
        {
            return null; // AuditLog.Verify reports the broken line.
        }
    }
}
