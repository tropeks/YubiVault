using System.Security.Cryptography;
using System.Text;
using YubiVault.Core.Age;

namespace YubiVault.Core;

public sealed partial class Vault
{
    /// <summary>Vault folder for age identities: every file in it that holds one is tried on an age file.</summary>
    public const string AgeFolder = "age";

    const int MaxIdentityFileSize = 64 * 1024;

    /// <summary>
    /// Creates an age identity straight inside the vault, at <c>age/&lt;name&gt;.txt</c>, so the private
    /// key never touches the disk. Encrypt backups to the returned recipient (<c>age -r age1pq1…</c>).
    /// The identity is post-quantum (ML-KEM-768 + X25519, age 1.3 or later on the server) unless
    /// <paramref name="postQuantum"/> is false, which makes a classic X25519 one for older age.
    /// </summary>
    /// <returns>The recipient (public key) and the identity's path in the vault.</returns>
    public (string Recipient, string VaultPath) CreateAgeIdentity(string name, bool postQuantum = true)
    {
        ThrowIfDisposed();
        name = name.Trim();
        if (name.Length == 0 || name.IndexOfAny(['/', '\\']) >= 0)
            throw new VaultException("Give the age key a plain name, such as backup.");
        string path = VaultPath.Combine(AgeFolder, VaultPath.Normalize(name + ".txt"));
        if (_entries.Any(e => e.Path == path || VaultPath.IsWithin(e.Path, path)))
            throw new VaultException($"{path} already exists in the vault.");

        using var identity = AgeIdentity.Generate(postQuantum);
        byte[] content = Encoding.ASCII.GetBytes(identity.ToIdentityFile(DateTime.UtcNow));
        try
        {
            AddBytes(path, content);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
        return (identity.Recipient, path);
    }

    /// <summary>
    /// True when the vault keeps age identities and none of them is post-quantum: backups made for
    /// it could be opened by whoever keeps a copy until a quantum computer exists.
    /// <see cref="UpgradeAgeIdentity"/> adds a post-quantum one.
    /// </summary>
    public bool AgeNeedsUpgrade()
    {
        ThrowIfDisposed();
        var identities = LoadAgeIdentities();
        try
        {
            return identities.Count > 0 && identities.All(i => !i.Identity.IsPostQuantum);
        }
        finally
        {
            foreach (var (_, identity) in identities)
                identity.Dispose();
        }
    }

    /// <summary>
    /// Adds a post-quantum age identity next to the classic ones, named after the first of them with
    /// <c>-pq</c> (<c>age/backups.txt</c> → <c>age/backups-pq.txt</c>). The classic identities stay,
    /// because the backups already made for them still need them: switch the servers to the new
    /// recipient, and delete the old identity once no backup uses it.
    /// </summary>
    /// <returns>The new recipient and its path in the vault.</returns>
    /// <exception cref="VaultException">The vault keeps no classic age identity to upgrade.</exception>
    public (string Recipient, string VaultPath) UpgradeAgeIdentity()
    {
        ThrowIfDisposed();
        var identities = LoadAgeIdentities();
        string? classic;
        try
        {
            classic = identities.FirstOrDefault(i => !i.Identity.IsPostQuantum).VaultPath;
        }
        finally
        {
            foreach (var (_, identity) in identities)
                identity.Dispose();
        }
        if (classic is null)
            throw new VaultException("The vault keeps no classic age key to upgrade.");

        string stem = Path.GetFileNameWithoutExtension(classic[(classic.LastIndexOf('/') + 1)..]) + "-pq";
        string name = stem;
        for (int n = 2; _entries.Any(e => e.Path == VaultPath.Combine(AgeFolder, VaultPath.Normalize(name + ".txt"))); n++)
            name = $"{stem}{n}";
        return CreateAgeIdentity(name);
    }

    /// <summary>Recipients (public keys) of the age identities kept in the vault, by vault path.</summary>
    public IReadOnlyList<(string VaultPath, string Recipient)> AgeRecipients()
    {
        var identities = LoadAgeIdentities();
        try
        {
            return identities.Select(i => (i.VaultPath, i.Identity.Recipient)).ToList();
        }
        finally
        {
            foreach (var (_, identity) in identities)
                identity.Dispose();
        }
    }

    /// <summary>
    /// Decrypts an age file with the identities kept in the vault's <c>age</c> folder. Plaintext is
    /// written as it is verified, so a failure part way leaves the verified part in
    /// <paramref name="output"/>: write to a temporary file and keep it only on success.
    /// </summary>
    /// <exception cref="AgeException">The file did not decrypt; <see cref="AgeException.Failure"/> says why.</exception>
    public void DecryptAge(Stream input, Stream output)
    {
        ThrowIfDisposed();
        var identities = LoadAgeIdentities();
        try
        {
            if (identities.Count == 0)
                throw new AgeException(AgeFailure.NoMatch,
                    $"The vault holds no age identity. Add one to the \"{AgeFolder}\" folder or create one first.");
            AgeDecryptor.Decrypt(input, output, identities.Select(i => i.Identity).ToList());
        }
        finally
        {
            foreach (var (_, identity) in identities)
                identity.Dispose();
        }
    }

    /// <summary>Decrypts an age file on disk to <paramref name="destination"/>, which is written only if the whole file decrypts.</summary>
    public void DecryptAgeFile(string ageFile, string destination, bool overwrite = false)
    {
        destination = Path.GetFullPath(destination);
        if (File.Exists(destination) && !overwrite)
            throw new VaultException($"{destination} already exists.");
        string temp = destination + ".yvpart";
        try
        {
            using (var input = new FileStream(ageFile, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16))
            using (var output = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
                DecryptAge(input, output);
            File.Move(temp, destination, overwrite);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    List<(string VaultPath, AgeIdentity Identity)> LoadAgeIdentities()
    {
        var result = new List<(string, AgeIdentity)>();
        foreach (var entry in _entries.Where(e => VaultPath.IsWithin(e.Path, AgeFolder) && e.Size <= MaxIdentityFileSize).ToList())
        {
            byte[] bytes = ReadAllBytes(entry.Path, MaxIdentityFileSize);
            try
            {
                foreach (var identity in AgeIdentity.ParseFile(Encoding.UTF8.GetString(bytes)))
                    result.Add((entry.Path, identity));
            }
            catch (FormatException)
            {
                // Not an identity file: anything else may live in the folder too.
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        return result;
    }
}
