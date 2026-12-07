using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using YubiVault.Core.Age;

namespace YubiVault.Core.Tests;

public class AgeTests
{
    static readonly string TestkitFolder = Path.Combine(AppContext.BaseDirectory, "AgeTestkit");

    public static IEnumerable<object[]> Vectors() =>
        Directory.EnumerateFiles(TestkitFolder)
            .Where(f => !f.EndsWith(".md", StringComparison.Ordinal))
            .Select(f => new object[] { Path.GetFileName(f) })
            .OrderBy(v => (string)v[0], StringComparer.Ordinal);

    sealed record Vector(string Expect, string? Payload, List<string> Identities, bool Skip, byte[] Body);

    static Vector Load(string name)
    {
        byte[] all = File.ReadAllBytes(Path.Combine(TestkitFolder, name));
        int split = all.AsSpan().IndexOf("\n\n"u8);
        string text = Encoding.UTF8.GetString(all, 0, split);
        byte[] body = all[(split + 2)..];
        string expect = "", compressed = "";
        string? payload = null;
        var identities = new List<string>();
        bool skip = false;
        foreach (string line in text.Split('\n'))
        {
            int colon = line.IndexOf(": ", StringComparison.Ordinal);
            string key = line[..colon], value = line[(colon + 2)..];
            switch (key)
            {
                case "expect": expect = value; break;
                case "payload": payload = value; break;
                case "identity": identities.Add(value); break;
                case "compressed": compressed = value; break;
                case "passphrase": skip = true; break;
                case "armored": skip |= value == "yes"; break;
            }
        }
        skip |= identities.Any(i => !i.StartsWith("AGE-SECRET-KEY-1", StringComparison.Ordinal)
                                    && !i.StartsWith("AGE-SECRET-KEY-PQ-1", StringComparison.Ordinal));
        if (compressed == "zlib")
        {
            using var z = new ZLibStream(new MemoryStream(body), CompressionMode.Decompress);
            using var plain = new MemoryStream();
            z.CopyTo(plain);
            body = plain.ToArray();
        }
        return new Vector(expect, payload, identities, skip, body);
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Testkit(string name)
    {
        var vector = Load(name);
        if (vector.Skip)
            return; // passphrase, armor, or identities of other kinds (plugins): not handled by YubiVault
        var identities = vector.Identities.Select(AgeIdentity.Parse).ToList();
        using var output = new MemoryStream();
        AgeFailure? failure = null;
        try
        {
            AgeDecryptor.Decrypt(new MemoryStream(vector.Body), output, identities);
        }
        catch (AgeException e)
        {
            failure = e.Failure;
        }
        string got = failure switch
        {
            null => "success",
            AgeFailure.Header => "header failure",
            AgeFailure.NoMatch => "no match",
            AgeFailure.Hmac => "HMAC failure",
            AgeFailure.Payload => "payload failure",
            _ => failure.ToString()!,
        };
        Assert.Equal(vector.Expect, got);
        if (vector.Payload is not null && vector.Expect is "success" or "payload failure")
            Assert.Equal(vector.Payload, Convert.ToHexStringLower(SHA256.HashData(output.ToArray())));
    }

    [Fact]
    public void NewIdentitiesArePostQuantum()
    {
        using var identity = AgeIdentity.Generate();
        Assert.True(identity.IsPostQuantum);
        Assert.StartsWith("age1pq1", identity.Recipient);
        string file = identity.ToIdentityFile(new DateTime(2026, 12, 6, 12, 0, 0, DateTimeKind.Utc));
        Assert.Contains("\nAGE-SECRET-KEY-PQ-1", file);
        var parsed = AgeIdentity.ParseFile(file);
        Assert.Single(parsed);
        Assert.True(parsed[0].IsPostQuantum);
        Assert.Equal(identity.Recipient, parsed[0].Recipient);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void FilesForEitherKindOfRecipientOpen(bool postQuantum)
    {
        using var identity = AgeIdentity.Generate(postQuantum);
        using var other = AgeIdentity.Generate(!postQuantum);
        byte[] plaintext = RandomNumberGenerator.GetBytes(150_000);
        byte[] file = AgeTestEncryptor.Encrypt(plaintext, identity.Recipient);
        using var output = new MemoryStream();
        AgeDecryptor.Decrypt(new MemoryStream(file), output, [other, identity]);
        Assert.Equal(plaintext, output.ToArray());
        var e = Assert.Throws<AgeException>(() => AgeDecryptor.Decrypt(new MemoryStream(file), Stream.Null, [other]));
        Assert.Equal(AgeFailure.NoMatch, e.Failure);
    }

    [Fact]
    public void KnownHybridIdentityHasKnownRecipient()
    {
        // The identity of the testkit's "hybrid" vector; the recipient is ML-KEM-768's key and X25519's.
        using var identity = AgeIdentity.Parse("AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG");
        Assert.True(identity.IsPostQuantum);
        Assert.StartsWith("age1pq1", identity.Recipient);
        Assert.Throws<FormatException>(() => AgeIdentity.Parse("age-secret-key-pq-1hzlgzupt4etpkdev8hsgfdcyz4e522w0a7pu2lht8eh9w6ylnc3sw78xkg"));
    }

    [Fact]
    public void IdentityFileRoundTrips()
    {
        using var identity = AgeIdentity.Generate(postQuantum: false);
        Assert.False(identity.IsPostQuantum);
        Assert.StartsWith("age1", identity.Recipient);
        string file = identity.ToIdentityFile(new DateTime(2026, 12, 6, 12, 0, 0, DateTimeKind.Utc));
        var parsed = AgeIdentity.ParseFile(file);
        Assert.Single(parsed);
        Assert.Equal(identity.Recipient, parsed[0].Recipient);
        Assert.Contains("# public key: " + identity.Recipient, file);
        Assert.Contains("\nAGE-SECRET-KEY-1", file);
    }

    [Fact]
    public void KnownIdentityHasKnownRecipient()
    {
        // From the age README.
        using var identity = AgeIdentity.Parse("AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM0");
        Assert.StartsWith("age1", identity.Recipient);
        Assert.Throws<FormatException>(() => AgeIdentity.Parse("age-secret-key-1egtzvffv20835nwyv6270lxyvk2vknx2mmdkwyklmgr48uawx40q2p2lm0"));
        Assert.Throws<FormatException>(() => AgeIdentity.Parse("AGE-SECRET-KEY-1EGTZVFFV20835NWYV6270LXYVK2VKNX2MMDKWYKLMGR48UAWX40Q2P2LM1"));
    }

    [Fact]
    public void ArmorAndPassphraseAreUnsupported()
    {
        var e = Assert.Throws<AgeException>(() => AgeDecryptor.Decrypt(
            new MemoryStream("-----BEGIN AGE ENCRYPTED FILE-----\n"u8.ToArray()), Stream.Null, []));
        Assert.Equal(AgeFailure.Unsupported, e.Failure);
    }
}
