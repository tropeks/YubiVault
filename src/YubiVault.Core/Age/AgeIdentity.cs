using System.Security.Cryptography;
using NSec.Cryptography;

namespace YubiVault.Core.Age;

/// <summary>
/// An age X25519 identity (private key), written as <c>AGE-SECRET-KEY-1…</c>, and its
/// recipient (public key), written as <c>age1…</c>. See https://age-encryption.org/v1.
/// </summary>
public sealed class AgeIdentity : IDisposable
{
    const string SecretHrp = "age-secret-key-";
    const string RecipientHrp = "age";
    static readonly KeyAgreementAlgorithm X25519 = KeyAgreementAlgorithm.X25519;

    readonly Key _key;

    AgeIdentity(Key key) => _key = key;

    internal Key Key => _key;

    /// <summary>The public key, as the bytes that go into a stanza's HKDF salt.</summary>
    internal byte[] PublicKeyBytes => _key.PublicKey.Export(KeyBlobFormat.RawPublicKey);

    /// <summary>The recipient to give to whoever encrypts for this identity (<c>age -r age1…</c>).</summary>
    public string Recipient => Bech32.Encode(RecipientHrp, PublicKeyBytes);

    /// <summary>Creates a new random identity.</summary>
    public static AgeIdentity Generate() =>
        new(Key.Create(X25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport }));

    /// <summary>Reads an identity written as <c>AGE-SECRET-KEY-1…</c>.</summary>
    /// <exception cref="FormatException">The text is not an age X25519 identity.</exception>
    public static AgeIdentity Parse(string text)
    {
        var decoded = Bech32.Decode(text.Trim());
        if (decoded is not { } d || d.Hrp != SecretHrp || d.Data.Length != 32 || text.Trim() != text.Trim().ToUpperInvariant())
            throw new FormatException("This is not an age identity (AGE-SECRET-KEY-1...).");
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
    /// Every identity in an age identity file: lines that start with <c>AGE-SECRET-KEY-1</c>;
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
            throw new FormatException("No age identity (AGE-SECRET-KEY-1...) in this file.");
        return result;
    }

    /// <summary>The identity file text that age-keygen writes: two comment lines and the key.</summary>
    public string ToIdentityFile(DateTime createdUtc)
    {
        byte[] raw = _key.Export(KeyBlobFormat.RawPrivateKey);
        try
        {
            return $"# created: {createdUtc:yyyy-MM-ddTHH:mm:ssZ}\n# public key: {Recipient}\n"
                   + Bech32.Encode(SecretHrp, raw).ToUpperInvariant() + "\n";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public void Dispose() => _key.Dispose();
}
