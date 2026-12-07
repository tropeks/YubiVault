using System.Buffers.Binary;
using System.Security.Cryptography;
using NSec.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace YubiVault.Core.Age;

/// <summary>
/// The MLKEM768-X25519 hybrid KEM (draft-irtf-cfrg-concrete-hybrid-kems, the X-Wing construction)
/// and the HPKE base mode around it (RFC 9180 with draft-ietf-hpke-pq: KEM 0x647a, HKDF-SHA256,
/// ChaCha20-Poly1305), as age's post-quantum recipient type uses them. An attacker has to break
/// both ML-KEM-768 and X25519 to learn the shared secret, so it holds against a quantum computer
/// and against a flaw in the new lattice algorithm alike.
/// </summary>
/// <remarks>
/// ML-KEM, SHA3 and SHAKE come from BouncyCastle, in managed code, because the operating system's
/// versions are missing on Android, on macOS and on older Windows and Linux.
/// </remarks>
static class MlKem768X25519
{
    public const int SeedSize = 32;
    public const int MlKemPublicKeySize = 1184;
    public const int MlKemCiphertextSize = 1088;
    public const int X25519Size = 32;
    public const int PublicKeySize = MlKemPublicKeySize + X25519Size;   // 1216
    public const int CiphertextSize = MlKemCiphertextSize + X25519Size; // 1120

    static readonly byte[] Label = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]; // \.//^\
    static readonly KeyAgreementAlgorithm X25519 = KeyAgreementAlgorithm.X25519;
    static readonly NSec.Cryptography.ChaCha20Poly1305 ChaCha = AeadAlgorithm.ChaCha20Poly1305;

    // "HPKE" | KEM 0x647a | KDF 0x0001 (HKDF-SHA256) | AEAD 0x0003 (ChaCha20-Poly1305)
    static readonly byte[] HpkeSuite = [.. "HPKE"u8, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03];

    /// <summary>A decapsulation key expanded from its 32-byte seed.</summary>
    public sealed class PrivateKey : IDisposable
    {
        internal readonly MLKemPrivateKeyParameters MlKem;
        internal readonly Key X25519Key;

        /// <summary>ML-KEM-768 encapsulation key followed by the X25519 public key.</summary>
        public byte[] PublicKey { get; }

        internal PrivateKey(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != SeedSize)
                throw new ArgumentException("The seed must be 32 bytes.", nameof(seed));
            byte[] expanded = Shake256(seed, 96);
            byte[] mlkemSeed = expanded[..64];
            try
            {
                MlKem = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, mlkemSeed);
                X25519Key = Key.Import(X25519, expanded.AsSpan(64, 32), KeyBlobFormat.RawPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expanded);
                CryptographicOperations.ZeroMemory(mlkemSeed);
            }
            PublicKey = [.. MlKem.GetPublicKeyEncoded(), .. X25519Key.PublicKey.Export(KeyBlobFormat.RawPublicKey)];
        }

        public void Dispose() => X25519Key.Dispose();
    }

    public static PrivateKey FromSeed(ReadOnlySpan<byte> seed) => new(seed);

    /// <summary>
    /// The shared secret for <paramref name="ciphertext"/>; null if its X25519 part is a low-order
    /// point, which makes X25519 output all zeros.
    /// </summary>
    public static byte[]? Decapsulate(PrivateKey key, ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length != CiphertextSize)
            throw new ArgumentException("The ciphertext must be 1120 bytes.", nameof(ciphertext));
        byte[] ctM = ciphertext[..MlKemCiphertextSize].ToArray();
        ReadOnlySpan<byte> ctX = ciphertext[MlKemCiphertextSize..];

        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(key.MlKem);
        byte[] ssM = new byte[32];
        decapsulator.Decapsulate(ctM, 0, ctM.Length, ssM, 0, ssM.Length);

        byte[]? ssX = X25519Raw(key.X25519Key, ctX);
        try
        {
            return ssX is null ? null : Combine(ssM, ssX, ctX, key.PublicKey.AsSpan(MlKemPublicKeySize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssM);
            if (ssX is not null)
                CryptographicOperations.ZeroMemory(ssX);
        }
    }

    /// <summary>Encapsulates to <paramref name="publicKey"/>; returns the ciphertext and the shared secret.</summary>
    public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize)
            throw new ArgumentException("The public key must be 1216 bytes.", nameof(publicKey));
        var pkM = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, publicKey[..MlKemPublicKeySize].ToArray());
        ReadOnlySpan<byte> pkX = publicKey[MlKemPublicKeySize..];

        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(new Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom(pkM, new SecureRandom()));
        byte[] ctM = new byte[MlKemCiphertextSize];
        byte[] ssM = new byte[32];
        encapsulator.Encapsulate(ctM, 0, ctM.Length, ssM, 0, ssM.Length);

        using var ephemeral = Key.Create(X25519, new KeyCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        byte[] ctX = ephemeral.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        byte[] ssX = X25519Raw(ephemeral, pkX)
                     ?? throw new CryptographicException("The recipient's X25519 key is a low-order point.");
        try
        {
            return ([.. ctM, .. ctX], Combine(ssM, ssX, ctX, pkX));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssM);
            CryptographicOperations.ZeroMemory(ssX);
        }
    }

    // ---- HPKE base mode, single message (RFC 9180 sections 5.1 and 5.2) ----

    /// <summary>HPKE SealBase: returns enc and the ciphertext of <paramref name="plaintext"/>.</summary>
    public static (byte[] Enc, byte[] Ciphertext) SealBase(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
    {
        var (enc, secret) = Encapsulate(publicKey);
        try
        {
            using var key = KeySchedule(secret, info, out byte[] nonce);
            return (enc, ChaCha.Encrypt(key, nonce, aad, plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>HPKE OpenBase; null if the ciphertext does not open.</summary>
    /// <exception cref="CryptographicException">enc's X25519 part is a low-order point.</exception>
    public static byte[]? OpenBase(PrivateKey privateKey, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext)
    {
        byte[] secret = Decapsulate(privateKey, enc)
                        ?? throw new CryptographicException("The X25519 share is a low-order point.");
        try
        {
            using var key = KeySchedule(secret, info, out byte[] nonce);
            if (ciphertext.Length < ChaCha.TagSize)
                return null;
            var plaintext = new byte[ciphertext.Length - ChaCha.TagSize];
            return ChaCha.Decrypt(key, nonce, aad, ciphertext, plaintext) ? plaintext : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    static Key KeySchedule(byte[] sharedSecret, ReadOnlySpan<byte> info, out byte[] baseNonce)
    {
        byte[] pskIdHash = LabeledExtract([], "psk_id_hash"u8, []);
        byte[] infoHash = LabeledExtract([], "info_hash"u8, info);
        byte[] context = [0x00, .. pskIdHash, .. infoHash]; // mode_base
        byte[] secret = LabeledExtract(sharedSecret, "secret"u8, []);
        byte[] key = LabeledExpand(secret, "key"u8, context, 32);
        baseNonce = LabeledExpand(secret, "base_nonce"u8, context, 12);
        try
        {
            return Key.Import(ChaCha, key, KeyBlobFormat.RawSymmetricKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    static byte[] LabeledExtract(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> ikm) =>
        HKDF.Extract(HashAlgorithmName.SHA256, [.. "HPKE-v1"u8, .. HpkeSuite, .. label, .. ikm], salt.ToArray());

    static byte[] LabeledExpand(byte[] prk, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, int length)
    {
        byte[] labeledInfo = [0, 0, .. "HPKE-v1"u8, .. HpkeSuite, .. label, .. info];
        BinaryPrimitives.WriteUInt16BigEndian(labeledInfo, (ushort)length);
        return HKDF.Expand(HashAlgorithmName.SHA256, prk, length, labeledInfo);
    }

    // ---- Building blocks ----

    static byte[] Combine(ReadOnlySpan<byte> ssM, ReadOnlySpan<byte> ssX, ReadOnlySpan<byte> ctX, ReadOnlySpan<byte> pkX)
    {
        var sha3 = new Sha3Digest(256);
        foreach (byte[] part in new[] { ssM.ToArray(), ssX.ToArray(), ctX.ToArray(), pkX.ToArray(), Label })
            sha3.BlockUpdate(part, 0, part.Length);
        var result = new byte[32];
        sha3.DoFinal(result, 0);
        return result;
    }

    static byte[] Shake256(ReadOnlySpan<byte> input, int length)
    {
        var shake = new ShakeDigest(256);
        byte[] data = input.ToArray();
        shake.BlockUpdate(data, 0, data.Length);
        CryptographicOperations.ZeroMemory(data);
        var output = new byte[length];
        shake.OutputFinal(output, 0, length);
        return output;
    }

    /// <summary>Raw X25519 output, or null if it is all zeros (a low-order public key).</summary>
    static byte[]? X25519Raw(Key privateKey, ReadOnlySpan<byte> publicKey)
    {
        if (!PublicKey.TryImport(X25519, publicKey, KeyBlobFormat.RawPublicKey, out var other) || other is null)
            return null;
        using var shared = X25519.Agree(privateKey, other,
            new SharedSecretCreationParameters { ExportPolicy = KeyExportPolicies.AllowPlaintextExport });
        return shared?.Export(SharedSecretBlobFormat.RawSharedSecret);
    }
}
