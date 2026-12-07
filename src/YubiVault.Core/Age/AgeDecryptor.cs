using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using NSec.Cryptography;

namespace YubiVault.Core.Age;

/// <summary>Why an age file did not decrypt.</summary>
public enum AgeFailure
{
    /// <summary>The header is not a valid age v1 header.</summary>
    Header,
    /// <summary>None of the identities can open the file.</summary>
    NoMatch,
    /// <summary>The header was changed after it was written.</summary>
    Hmac,
    /// <summary>The encrypted data is damaged, cut short or was tampered with.</summary>
    Payload,
    /// <summary>The file uses a part of age this decryptor does not handle (passphrase or ASCII armor).</summary>
    Unsupported,
}

public sealed class AgeException(AgeFailure failure, string message) : Exception(message)
{
    public AgeFailure Failure { get; } = failure;
}

/// <summary>
/// Decrypts files in the age v1 format (https://age-encryption.org/v1) with X25519 identities.
/// Only decryption: YubiVault opens age backups whose identity it keeps, and the servers that
/// make the backups use age itself, with the recipient alone.
/// </summary>
public static class AgeDecryptor
{
    const string VersionLine = "age-encryption.org/v1";
    const int FileKeySize = 16;
    const int ChunkSize = 64 * 1024;
    const int TagSize = 16;
    const int NonceSize = 16;
    const int ColumnsPerLine = 64;
    const int MaxHeaderBytes = 1 << 20;

    static readonly byte[] X25519Info = "age-encryption.org/v1/X25519"u8.ToArray();
    static readonly byte[] HybridInfo = "age-encryption.org/mlkem768x25519"u8.ToArray();
    static readonly NSec.Cryptography.ChaCha20Poly1305 ChaCha = AeadAlgorithm.ChaCha20Poly1305;
    static readonly KeyAgreementAlgorithm X25519 = KeyAgreementAlgorithm.X25519;

    sealed record Stanza(string Type, string[] Args, byte[] Body);

    /// <summary>True if <paramref name="start"/> (the first bytes of a file) looks like an age file.</summary>
    public static bool LooksLikeAge(ReadOnlySpan<byte> start) =>
        start.StartsWith("age-encryption.org/"u8) || start.StartsWith("-----BEGIN AGE ENCRYPTED FILE-----"u8);

    /// <summary>
    /// Decrypts <paramref name="input"/> into <paramref name="output"/> with the first identity that
    /// opens it. Plaintext is written as each chunk is verified, so a failure part way through
    /// leaves the verified part in <paramref name="output"/>: write to a temporary file.
    /// </summary>
    /// <exception cref="AgeException">The file did not decrypt; <see cref="AgeException.Failure"/> says why.</exception>
    public static void Decrypt(Stream input, Stream output, IReadOnlyList<AgeIdentity> identities)
    {
        var (stanzas, macInput, mac) = ReadHeader(input);
        byte[] fileKey = Unwrap(stanzas, identities);
        try
        {
            byte[] hmacKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, [], "header"u8.ToArray());
            byte[] expected = HMACSHA256.HashData(hmacKey, macInput);
            if (!CryptographicOperations.FixedTimeEquals(expected, mac))
                throw new AgeException(AgeFailure.Hmac, "The age header was changed after it was written.");

            Span<byte> nonce = stackalloc byte[NonceSize];
            if (input.ReadAtLeast(nonce, NonceSize, throwOnEndOfStream: false) != NonceSize)
                throw new AgeException(AgeFailure.Header, "The age file ends before its data.");
            byte[] payloadKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, nonce.ToArray(), "payload"u8.ToArray());
            using var key = Key.Import(ChaCha, payloadKey, KeyBlobFormat.RawSymmetricKey);
            CryptographicOperations.ZeroMemory(payloadKey);
            DecryptStream(input, output, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    static void DecryptStream(Stream input, Stream output, Key key)
    {
        var sealedChunk = new byte[ChunkSize + TagSize];
        var plain = new byte[ChunkSize];
        Span<byte> chunkNonce = stackalloc byte[12];
        int length = input.ReadAtLeast(sealedChunk, sealedChunk.Length, throwOnEndOfStream: false);
        for (ulong counter = 0; ; counter++)
        {
            if (length < TagSize)
                throw new AgeException(AgeFailure.Payload, length == 0 && counter == 0
                    ? "The age file has no data chunk."
                    : "The age file is cut short.");
            // A full chunk is the last one only if nothing follows it.
            int nextByte = length < sealedChunk.Length ? -1 : input.ReadByte();
            bool last = nextByte < 0;

            int plainLength = length - TagSize;
            bool Open(bool final, Span<byte> nonce)
            {
                nonce.Clear();
                BinaryPrimitives.WriteUInt64BigEndian(nonce[3..11], counter);
                nonce[11] = final ? (byte)1 : (byte)0;
                return ChaCha.Decrypt(key, nonce, [], sealedChunk.AsSpan(0, length), plain.AsSpan(0, plainLength));
            }
            if (!Open(last, chunkNonce))
            {
                // Release a full chunk that opens with the other flag, as age does, then fail:
                // either the final chunk is missing or data follows the final chunk.
                if (length == sealedChunk.Length && Open(!last, chunkNonce))
                {
                    output.Write(plain, 0, plainLength);
                    throw new AgeException(AgeFailure.Payload, last
                        ? "The age file is cut short."
                        : "The age file has data after its end.");
                }
                throw new AgeException(AgeFailure.Payload, "The age file's data is damaged or was tampered with.");
            }
            if (last && plainLength == 0 && counter > 0)
                throw new AgeException(AgeFailure.Payload, "The age file ends with an empty chunk.");
            output.Write(plain, 0, plainLength);
            if (last)
                return;
            if (counter == (1UL << 40) - 1)
                throw new AgeException(AgeFailure.Payload, "The age file is too long.");

            sealedChunk[0] = (byte)nextByte;
            length = 1 + input.ReadAtLeast(sealedChunk.AsSpan(1), sealedChunk.Length - 1, throwOnEndOfStream: false);
        }
    }

    static byte[] Unwrap(List<Stanza> stanzas, IReadOnlyList<AgeIdentity> identities)
    {
        if (stanzas.Any(s => s.Type == "scrypt"))
            throw new AgeException(AgeFailure.Unsupported, "This age file is protected by a passphrase, which YubiVault does not open.");

        var x25519 = new List<(byte[] Share, byte[] Body)>();
        foreach (var stanza in stanzas.Where(s => s.Type == "X25519"))
        {
            if (stanza.Args.Length != 1)
                throw new AgeException(AgeFailure.Header, "An X25519 stanza must have exactly one argument.");
            byte[]? share = DecodeBase64(stanza.Args[0]);
            if (share is not { Length: 32 })
                throw new AgeException(AgeFailure.Header, "An X25519 stanza has an invalid share.");
            if (stanza.Body.Length != FileKeySize + TagSize)
                throw new AgeException(AgeFailure.Header, "An X25519 stanza has a body of the wrong size.");
            x25519.Add((share, stanza.Body));
        }

        var hybrid = new List<(byte[] Enc, byte[] Body)>();
        foreach (var stanza in stanzas.Where(s => s.Type == "mlkem768x25519"))
        {
            if (stanza.Args.Length != 1)
                throw new AgeException(AgeFailure.Header, "An mlkem768x25519 stanza must have exactly one argument.");
            byte[]? enc = DecodeBase64(stanza.Args[0]);
            if (enc is not { Length: MlKem768X25519.CiphertextSize })
                throw new AgeException(AgeFailure.Header, "An mlkem768x25519 stanza has an invalid share.");
            if (stanza.Body.Length != FileKeySize + TagSize)
                throw new AgeException(AgeFailure.Header, "An mlkem768x25519 stanza has a body of the wrong size.");
            hybrid.Add((enc, stanza.Body));
        }

        foreach (var identity in identities.Where(i => i.Hybrid is not null))
        {
            foreach (var (enc, body) in hybrid)
            {
                byte[]? fileKey;
                try
                {
                    fileKey = MlKem768X25519.OpenBase(identity.Hybrid!, enc, HybridInfo, [], body);
                }
                catch (CryptographicException)
                {
                    throw new AgeException(AgeFailure.Header, "An mlkem768x25519 stanza has an invalid share.");
                }
                if (fileKey is not null)
                    return fileKey;
            }
        }

        foreach (var identity in identities.Where(i => i.Key is not null))
        {
            byte[] ourPublic = identity.PublicKeyBytes;
            foreach (var (share, body) in x25519)
            {
                var theirPublic = PublicKey.Import(X25519, share, KeyBlobFormat.RawPublicKey);
                using var secret = X25519.Agree(identity.Key!, theirPublic)
                    ?? throw new AgeException(AgeFailure.Header, "An X25519 stanza has an invalid share.");
                byte[] wrapKey = new byte[32];
                KeyDerivationAlgorithm.HkdfSha256.DeriveBytes(secret, [.. share, .. ourPublic], X25519Info, wrapKey);
                using var key = Key.Import(ChaCha, wrapKey, KeyBlobFormat.RawSymmetricKey);
                CryptographicOperations.ZeroMemory(wrapKey);
                var fileKey = new byte[FileKeySize];
                if (ChaCha.Decrypt(key, new byte[12], [], body, fileKey))
                    return fileKey;
            }
        }
        throw new AgeException(AgeFailure.NoMatch, identities.Count == 0
            ? "There is no age identity to open this file with."
            : "None of the age identities in the vault opens this file.");
    }

    // ---- Header ----

    static (List<Stanza> Stanzas, byte[] MacInput, byte[] Mac) ReadHeader(Stream input)
    {
        var header = new MemoryStream();
        int pending = input.ReadByte();
        if (pending == '-')
            throw new AgeException(AgeFailure.Unsupported, "This age file is ASCII-armored, which YubiVault does not open.");

        string ReadLine()
        {
            var bytes = new List<byte>();
            while (true)
            {
                int b = pending >= 0 ? pending : input.ReadByte();
                pending = -1;
                if (b < 0)
                    throw new AgeException(AgeFailure.Header, "The age header ends too early.");
                header.WriteByte((byte)b);
                if (header.Length > MaxHeaderBytes)
                    throw new AgeException(AgeFailure.Header, "The age header is too long.");
                if (b == '\n')
                    return Encoding.ASCII.GetString([.. bytes]);
                if (b < 0x20 || b > 0x7e)
                    throw new AgeException(AgeFailure.Header, "The age header has an invalid character.");
                bytes.Add((byte)b);
            }
        }

        string line = ReadLine();
        if (line != VersionLine)
            throw new AgeException(AgeFailure.Header, line.StartsWith("age-encryption.org/", StringComparison.Ordinal)
                ? "This age file uses a version YubiVault does not know."
                : "This is not an age file.");

        var stanzas = new List<Stanza>();
        while (true)
        {
            long lineStart = header.Length;
            line = ReadLine();
            if (line.StartsWith("---", StringComparison.Ordinal))
            {
                if (!line.StartsWith("--- ", StringComparison.Ordinal))
                    throw new AgeException(AgeFailure.Header, "The age header's MAC line is malformed.");
                byte[]? mac = DecodeBase64(line[4..]);
                if (mac is not { Length: 32 })
                    throw new AgeException(AgeFailure.Header, "The age header's MAC is malformed.");
                byte[] macInput = header.ToArray().AsSpan(0, (int)lineStart + 3).ToArray();
                if (stanzas.Count == 0)
                    throw new AgeException(AgeFailure.Header, "The age header has no recipient.");
                return (stanzas, macInput, mac);
            }
            if (!line.StartsWith("-> ", StringComparison.Ordinal))
                throw new AgeException(AgeFailure.Header, "The age header has an invalid line.");
            string[] parts = line[3..].Split(' ');
            if (parts.Any(p => p.Length == 0))
                throw new AgeException(AgeFailure.Header, "An age stanza has an empty argument.");

            var body = new List<byte>();
            while (true)
            {
                string bodyLine = ReadLine();
                if (bodyLine.Length > ColumnsPerLine)
                    throw new AgeException(AgeFailure.Header, "An age stanza body line is too long.");
                byte[] decoded = DecodeBase64(bodyLine)
                    ?? throw new AgeException(AgeFailure.Header, "An age stanza body is not valid base64.");
                body.AddRange(decoded);
                if (bodyLine.Length < ColumnsPerLine)
                    break;
            }
            stanzas.Add(new Stanza(parts[0], parts[1..], [.. body]));
        }
    }

    /// <summary>Standard base64 without padding, canonical only (unused trailing bits must be zero).</summary>
    static byte[]? DecodeBase64(string text)
    {
        if (text.Length % 4 == 1 || text.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '+' || c == '/')))
            return null;
        string padded = text + new string('=', (4 - text.Length % 4) % 4);
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return null;
        }
        return Convert.ToBase64String(bytes).TrimEnd('=') == text ? bytes : null;
    }
}
