using System.Security.Cryptography;
using NSec.Cryptography;

namespace YubiVault.Core.Age;

/// <summary>
/// An age identity (private key) and its recipient (public key). Two kinds, as in age 1.3:
/// <list type="bullet">
/// <item>post-quantum hybrid (ML-KEM-768 + X25519), written as <c>AGE-SECRET-KEY-PQ-1…</c>, recipient
/// <c>age1pq1…</c>: safe against an attacker who stores backups today and gets a quantum computer later;</item>
/// <item>X25519, written as <c>AGE-SECRET-KEY-1…</c>, recipient <c>age1…</c>: older, readable by any age
/// version, but a quantum computer could open what was encrypted to it.</item>
/// </list>
/// See https://age-encryption.org/v1.
/// </summary>
public sealed class AgeIdentity : IDisposable
{
    const string SecretHrp = "age-secret-key-";
    const string RecipientHrp = "age";
    const string HybridSecretHrp = "age-secret-key-pq-";
    const string HybridRecipientHrp = "age1pq";
    static readonly KeyAgreementAlgorithm X25519 = KeyAgreementAlgorithm.X25519;

    readonly Key? _key;
    readonly byte[]? _seed;
    readonly MlKem768X25519.PrivateKey? _hybrid;

    AgeIdentity(Key key) => _key = key;

    AgeIdentity(byte[] seed)
    {
        _seed = seed;
        _hybrid = MlKem768X25519.FromSeed(seed);
    }

    /// <summary>True for a post-quantum hybrid identity (<c>AGE-SECRET-KEY-PQ-1…</c>).</summary>
    public bool IsPostQuantum => _hybrid is not null;

    internal Key? Key => _key;

    internal MlKem768X25519.PrivateKey? Hybrid => _hybrid;

    /// <summary>The X25519 public key, as the bytes that go into a stanza's HKDF salt (X25519 identities only).</summary>
    internal byte[] PublicKeyBytes => _key?.PublicKey.Export(KeyBlobFormat.RawPublicKey)
                                      ?? throw new InvalidOperationException("Not an X25519 identity.");

    /// <summary>The recipient to give to whoever encrypts for this identity (<c>age -r age1…</c>).</summary>
    public string Recipient => _hybrid is not null
        ? Bech32.Encode(HybridRecipientHrp, _hybrid.PublicKey)
        : Bech32.Encode(RecipientHrp, PublicKeyBytes);

    /// <summary>
    /// A recipient shortened for display (a post-quantum one is about 1,960 characters): its start
    /// and end around an ellipsis. Copy the full recipient; this is only to recognise it.
    /// </summary>
    public static string Abbreviate(string recipient) =>
        recipient.Length <= 80 ? recipient : $"{recipient[..24]}…{recipient[^12..]}";

    /// <summary>
    /// Creates a new random identity: post-quantum hybrid by default, X25519 when
    /// <paramref name="postQuantum"/> is false (for servers with age older than 1.3).
    /// </summary>
    public static AgeIdentity Generate(bool postQuantum = true) => postQuantum
        ? new(RandomNumberGenerator.GetBytes(MlKem768X25519.SeedSize))
        : new(Key.Create(X25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport }));

    /// <summary>Reads an identity written as <c>AGE-SECRET-KEY-PQ-1…</c> or <c>AGE-SECRET-KEY-1…</c>.</summary>
    /// <exception cref="FormatException">The text is not an age identity.</exception>
    public static AgeIdentity Parse(string text)
    {
        text = text.Trim();
        var decoded = Bech32.Decode(text);
        if (decoded is not { } d || text != text.ToUpperInvariant() || d.Data.Length != 32 || d.Hrp is not (SecretHrp or HybridSecretHrp))
            throw new FormatException("This is not an age identity (AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1...).");
        if (d.Hrp == HybridSecretHrp)
            return new(d.Data);
        try
        {
            return new(Key.Import(X25519, d.Data, KeyBlobFormat.RawPrivateKey,
                new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport }));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d.Data);
        }
    }

    /// <summary>
    /// Every identity in an age identity file: lines that start with <c>AGE-SECRET-KEY-</c>;
    /// comments (<c>#</c>) and blank lines are skipped.
    /// </summary>
    /// <exception cref="FormatException">A line is neither a comment nor an identity, or there is none.</exception>
    public static List<AgeIdentity> ParseFile(string text)
    {
        var result = new List<AgeIdentity>();
        try
        {
            foreach (string raw in text.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                result.Add(Parse(line));
            }
        }
        catch
        {
            foreach (var identity in result)
                identity.Dispose();
            throw;
        }
        if (result.Count == 0)
            throw new FormatException("No age identity (AGE-SECRET-KEY-...) in this file.");
        return result;
    }

    /// <summary>The identity file text that age-keygen writes: two comment lines and the key.</summary>
    public string ToIdentityFile(DateTime createdUtc)
    {
        byte[] raw = _seed is not null ? (byte[])_seed.Clone() : _key!.Export(KeyBlobFormat.RawPrivateKey);
        try
        {
            return $"# created: {createdUtc:yyyy-MM-ddTHH:mm:ssZ}\n# public key: {Recipient}\n"
                   + Bech32.Encode(_seed is not null ? HybridSecretHrp : SecretHrp, raw).ToUpperInvariant() + "\n";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public void Dispose()
    {
        _key?.Dispose();
        _hybrid?.Dispose();
        if (_seed is not null)
            CryptographicOperations.ZeroMemory(_seed);
    }
}
