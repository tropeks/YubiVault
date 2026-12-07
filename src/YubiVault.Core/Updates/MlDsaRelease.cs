using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace YubiVault.Core.Updates;

/// <summary>
/// ML-DSA-65 (FIPS 204, pure, empty context) for the release checksum list, the post-quantum half of
/// the update signature: a release is accepted only if both this and the Ed25519 signature check out,
/// so forging one needs a break of both. The private key is kept as its 32-byte seed. BouncyCastle, in
/// managed code, because the operating system's ML-DSA is missing on Android, macOS and older systems.
/// </summary>
public static class MlDsaRelease
{
    public const int SeedSize = 32;
    public const int PublicKeySize = 1952;
    public const int SignatureSize = 3309;
    static readonly MLDsaParameters Parameters = MLDsaParameters.ml_dsa_65;

    /// <summary>A new key: its seed (the secret to keep) and its public key.</summary>
    public static (byte[] Seed, byte[] PublicKey) Generate()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(SeedSize);
        return (seed, PublicKeyOf(seed));
    }

    public static byte[] PublicKeyOf(byte[] seed) => PrivateKey(seed).GetPublicKeyEncoded();

    public static byte[] Sign(byte[] seed, byte[] message)
    {
        var signer = new MLDsaSigner(Parameters, deterministic: false);
        signer.Init(true, new ParametersWithRandom(PrivateKey(seed), new SecureRandom()));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
            return false;
        var signer = new MLDsaSigner(Parameters, deterministic: false);
        signer.Init(false, MLDsaPublicKeyParameters.FromEncoding(Parameters, publicKey));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature);
    }

    static MLDsaPrivateKeyParameters PrivateKey(byte[] seed)
    {
        if (seed.Length != SeedSize)
            throw new ArgumentException("An ML-DSA seed is 32 bytes.", nameof(seed));
        return MLDsaPrivateKeyParameters.FromSeed(Parameters, seed);
    }
}
