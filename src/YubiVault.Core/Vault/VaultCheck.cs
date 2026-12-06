using System.Security.Cryptography;
using YubiVault.Core.Crypto;
using YubiVault.Core.Keys;

namespace YubiVault.Core;

/// <summary>Result of <see cref="Vault.Verify"/>.</summary>
/// <param name="Files">Files checked.</param>
/// <param name="Bytes">Bytes of plaintext that decrypted.</param>
/// <param name="Damaged">Vault paths of the files that did not decrypt.</param>
public sealed record VerifyReport(int Files, long Bytes, IReadOnlyList<string> Damaged)
{
    public bool Ok => Damaged.Count == 0;
}

/// <summary>What anyone can read from a locked vault: its id and its key slots.</summary>
public sealed record VaultSummary(string FilePath, byte[] VaultId, int Version, long FileSize, IReadOnlyList<KeySlot> Slots);

public sealed partial class Vault
{
    /// <summary>Reads the id, format version and key slots of a locked vault, without unlocking it.</summary>
    public static VaultSummary ReadSummary(string path)
    {
        path = Path.GetFullPath(path);
        using var file = VaultFile.Open(path, writable: false);
        var header = ReadHeader(file);
        return new VaultSummary(path, header.VaultId, header.Version, file.Length, header.Slots);
    }

    /// <summary>
    /// Decrypts the index and every file to the end without writing anything, to prove that the
    /// vault can be restored. A damaged file is reported and the check goes on with the next one.
    /// </summary>
    public VerifyReport Verify(IProgress<string>? progress = null)
    {
        ThrowIfDisposed();
        var entries = ReadIndex(); // proves the stored index decrypts, not only the copy in memory
        var damaged = new List<string>();
        long bytes = 0;
        foreach (var entry in entries)
        {
            progress?.Report(entry.Path);
            var counter = new CountingStream();
            try
            {
                using var input = Store.OpenRecord(entry.Offset, entry.Length);
                CascadeCipher.Decrypt(input, counter, _masterKey, BlobContext(entry.BlobId));
                if (counter.Length != entry.Size)
                    damaged.Add(entry.Path);
                else
                    bytes += counter.Length;
            }
            catch (Exception e) when (e is not (OperationCanceledException or ObjectDisposedException or OutOfMemoryException))
            {
                damaged.Add(entry.Path);
            }
        }
        return new VerifyReport(entries.Count, bytes, damaged);
    }

    /// <summary>
    /// True if <paramref name="recoveryCode"/> opens this vault, checked against the unlocked master
    /// key. Nothing is written. Not for hidden vaults: open one with its recovery code instead.
    /// </summary>
    /// <exception cref="FormatException">The text is not a recovery code.</exception>
    public bool CheckRecoveryCode(string recoveryCode)
    {
        ThrowIfDisposed();
        if (_hidden is not null)
            throw new VaultException("To check a hidden vault's recovery code, open the hidden vault with it.");
        byte[] code = RecoveryCode.Parse(recoveryCode);
        try
        {
            foreach (var slot in _header.Slots.Where(s => s.Type == KeySlotType.Recovery && s.Argon2id is not null))
            {
                byte[] kek = KeyWrap.RecoveryKek(code, slot.Argon2id!);
                byte[]? masterKey = KeyWrap.Unwrap(slot, kek, _header.VaultId);
                CryptographicOperations.ZeroMemory(kek);
                if (masterKey is null)
                    continue;
                bool same = CryptographicOperations.FixedTimeEquals(masterKey, _masterKey);
                CryptographicOperations.ZeroMemory(masterKey);
                if (same)
                    return true;
            }
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(code);
        }
    }

    /// <summary>Decrypts one small file into memory. The caller wipes the array when done.</summary>
    /// <exception cref="VaultException">There is no such file, or it is larger than <paramref name="maxBytes"/>.</exception>
    public byte[] ReadAllBytes(string vaultPath, int maxBytes = 1 << 20)
    {
        ThrowIfDisposed();
        vaultPath = VaultPath.Normalize(vaultPath);
        var entry = _entries.FirstOrDefault(e => e.Path == vaultPath)
            ?? throw new VaultException($"There is no file at {vaultPath} in the vault.");
        if (entry.Size > maxBytes)
            throw new VaultException($"{vaultPath} is too large to read into memory.");
        var output = new MemoryStream((int)entry.Size);
        try
        {
            using var input = Store.OpenRecord(entry.Offset, entry.Length);
            CascadeCipher.Decrypt(input, output, _masterKey, BlobContext(entry.BlobId));
        }
        catch (Exception e) when (e is not VaultException)
        {
            CryptographicOperations.ZeroMemory(output.GetBuffer());
            throw new VaultException($"Could not decrypt {vaultPath}: the data is damaged or was tampered with.", e);
        }
        byte[] result = output.ToArray();
        CryptographicOperations.ZeroMemory(output.GetBuffer());
        return result;
    }

    /// <summary>Stores <paramref name="content"/> as a file, straight from memory, so it never touches the disk unencrypted.</summary>
    public void AddBytes(string vaultPath, byte[] content)
    {
        ThrowIfDisposed();
        vaultPath = VaultPath.Normalize(vaultPath);
        if (vaultPath.Length == 0)
            throw new VaultException("Name the file to add.");
        AddContent(() => new MemoryStream(content, writable: false), content.Length, DateTime.UtcNow, vaultPath, null);
        Save();
    }

    sealed class CountingStream : Stream
    {
        long _length;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _length;
        public override long Position { get => _length; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => _length += count;
        public override void Write(ReadOnlySpan<byte> buffer) => _length += buffer.Length;
    }
}
