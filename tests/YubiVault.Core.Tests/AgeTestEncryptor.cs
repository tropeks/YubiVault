using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;
using YubiVault.Core.Age;

namespace YubiVault.Core.Tests;

/// <summary>A minimal age v1 encryptor (X25519 and mlkem768x25519 recipients), to make test files for a recipient.</summary>
static class AgeTestEncryptor
{
    public static byte[] Encrypt(byte[] plaintext, string recipient)
    {
        var decoded = typeof(YubiVault.Core.Age.AgeIdentity).Assembly.GetType("YubiVault.Core.Age.Bech32")!
            .GetMethod("Decode")!.Invoke(null, [recipient])!;
        var (hrp, theirPublic) = (ValueTuple<string, byte[]>)decoded;

        var chacha = AeadAlgorithm.ChaCha20Poly1305;
        byte[] fileKey = RandomNumberGenerator.GetBytes(16);
        static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=');
        string stanza;
        if (hrp == "age1pq")
        {
            var (enc, sealedKey) = MlKem768X25519.SealBase(theirPublic, "age-encryption.org/mlkem768x25519"u8, [], fileKey);
            stanza = $"-> mlkem768x25519 {B64(enc)}\n{B64(sealedKey)}";
        }
        else
        {
            var x25519 = KeyAgreementAlgorithm.X25519;
            using var ephemeral = Key.Create(x25519);
            byte[] share = ephemeral.PublicKey.Export(KeyBlobFormat.RawPublicKey);
            using var secret = x25519.Agree(ephemeral, PublicKey.Import(x25519, theirPublic, KeyBlobFormat.RawPublicKey))!;
            byte[] wrapKey = KeyDerivationAlgorithm.HkdfSha256.DeriveBytes(secret, [.. share, .. theirPublic],
                "age-encryption.org/v1/X25519"u8, 32);
            using var wrap = Key.Import(chacha, wrapKey, KeyBlobFormat.RawSymmetricKey);
            stanza = $"-> X25519 {B64(share)}\n{B64(chacha.Encrypt(wrap, new byte[12], [], fileKey))}";
        }
        string header = $"age-encryption.org/v1\n{stanza}\n---";
        byte[] hmacKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, [], "header"u8.ToArray());
        byte[] mac = HMACSHA256.HashData(hmacKey, Encoding.ASCII.GetBytes(header));

        var output = new MemoryStream();
        output.Write(Encoding.ASCII.GetBytes(header + " " + B64(mac) + "\n"));
        byte[] nonce = RandomNumberGenerator.GetBytes(16);
        output.Write(nonce);
        byte[] payloadKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, nonce, "payload"u8.ToArray());
        using var key = Key.Import(chacha, payloadKey, KeyBlobFormat.RawSymmetricKey);
        const int chunk = 64 * 1024;
        int chunks = Math.Max(1, (plaintext.Length + chunk - 1) / chunk);
        for (int i = 0; i < chunks; i++)
        {
            var n = new byte[12];
            BinaryPrimitives.WriteUInt64BigEndian(n.AsSpan(3, 8), (ulong)i);
            n[11] = i == chunks - 1 ? (byte)1 : (byte)0;
            int start = i * chunk;
            output.Write(chacha.Encrypt(key, n, [], plaintext.AsSpan(start, Math.Min(chunk, plaintext.Length - start))));
        }
        return output.ToArray();
    }
}
