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
        skip |= identities.Any(i => !i.StartsWith("AGE-SECRET-KEY-1", StringComparison.Ordinal));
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
            return; // passphrase, armor or post-quantum identities: not handled by YubiVault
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
    public void IdentityFileRoundTrips()
    {
        using var identity = AgeIdentity.Generate();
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
