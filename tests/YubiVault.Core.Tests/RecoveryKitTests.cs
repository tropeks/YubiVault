using System.Security.Cryptography;
using System.Text;
using YubiVault.Core;
using YubiVault.Core.Age;

namespace YubiVault.Core.Tests;

public class RecoveryKitTests : IDisposable
{
    readonly TempFolder _temp = new();
    readonly FakeYubiKey _key = new("primary", serial: 1001);

    public void Dispose() => _temp.Dispose();

    string VaultFilePath => _temp["kit.yvault"];

    (Vault Vault, string Recovery) CreateVault() => Vault.Create(VaultFilePath, _key, null, Fast.Options);

    [Fact]
    public void VerifyDecryptsEveryFile()
    {
        _temp.WriteFile("in/a.bin", RandomNumberGenerator.GetBytes(5000));
        _temp.WriteFile("in/sub/b.bin", RandomNumberGenerator.GetBytes(3000));
        var (vault, _) = CreateVault();
        using (vault)
        {
            vault.Add(_temp["in"]);
            var report = vault.Verify();
            Assert.True(report.Ok);
            Assert.Equal(2, report.Files);
            Assert.Equal(8000, report.Bytes);
        }
    }

    [Fact]
    public void VerifyNamesDamagedFiles()
    {
        _temp.WriteFile("in/a.bin", RandomNumberGenerator.GetBytes(5000));
        _temp.WriteFile("in/b.bin", RandomNumberGenerator.GetBytes(5000));
        var (vault, _) = CreateVault();
        VaultEntry damagedEntry;
        using (vault)
        {
            vault.Add(_temp["in"]);
            damagedEntry = vault.Entries.First(e => e.Path == "in/b.bin");
        }

        using (var file = new FileStream(VaultFilePath, FileMode.Open, FileAccess.ReadWrite))
        {
            file.Position = damagedEntry.Offset + damagedEntry.Length / 2;
            int b = file.ReadByte();
            file.Position--;
            file.WriteByte((byte)(b ^ 0x40));
        }

        using var reopened = Vault.OpenWithYubiKey(VaultFilePath, _key, () => "", Fast.Options);
        var report = reopened.Verify();
        Assert.False(report.Ok);
        Assert.Equal(["in/b.bin"], report.Damaged);
        Assert.Equal(2, report.Files);
    }

    [Fact]
    public void CheckRecoveryCodeTellsRightFromWrong()
    {
        var (vault, recovery) = CreateVault();
        using (vault)
        {
            Assert.True(vault.CheckRecoveryCode(recovery));
            Assert.True(vault.CheckRecoveryCode(recovery.ToLowerInvariant()));
            string other = Keys.RecoveryCode.Format(Keys.RecoveryCode.Generate());
            Assert.False(vault.CheckRecoveryCode(other));
            Assert.Throws<FormatException>(() => vault.CheckRecoveryCode("not a code"));
        }
    }

    [Fact]
    public void EmergencySheetNamesKeysButNeverTheCode()
    {
        var (vault, recovery) = CreateVault();
        vault.Dispose();
        var summary = Vault.ReadSummary(VaultFilePath);
        string sheet = EmergencySheet.Build(summary);
        Assert.Contains(Convert.ToHexStringLower(summary.VaultId), sheet);
        Assert.Contains("serial 1001", sheet);
        Assert.Contains("Recovery code", sheet);
        Assert.DoesNotContain(recovery, sheet);
        Assert.DoesNotContain(recovery.Replace("-", ""), sheet);

        string pt = EmergencySheet.Build(summary, "pt-BR");
        Assert.Contains("FOLHA DE EMERGÊNCIA", pt);
    }

    [Fact]
    public void AddBytesAndReadAllBytesRoundTrip()
    {
        var (vault, _) = CreateVault();
        using (vault)
            vault.AddBytes("notes/secret.txt", "hello"u8.ToArray());
        using var reopened = Vault.OpenWithYubiKey(VaultFilePath, _key, () => "", Fast.Options);
        Assert.Equal("hello"u8.ToArray(), reopened.ReadAllBytes("notes/secret.txt"));
        Assert.Throws<VaultException>(() => reopened.ReadAllBytes("notes/missing.txt"));
    }

    [Fact]
    public void AgeIdentityLivesInTheVaultAndOpensBackups()
    {
        var (vault, _) = CreateVault();
        string recipient;
        using (vault)
        {
            (recipient, string path) = vault.CreateAgeIdentity("backup");
            Assert.Equal("age/backup.txt", path);
            Assert.Throws<VaultException>(() => vault.CreateAgeIdentity("backup"));
        }
        Assert.DoesNotContain("AGE-SECRET-KEY", Encoding.ASCII.GetString(File.ReadAllBytes(VaultFilePath)));

        using var reopened = Vault.OpenWithYubiKey(VaultFilePath, _key, () => "", Fast.Options);
        var recipients = reopened.AgeRecipients();
        Assert.Equal(recipient, Assert.Single(recipients).Recipient);
        Assert.StartsWith("age1pq1", recipient);

        // An age file for that recipient, made the way age 1.3 does (one mlkem768x25519 stanza).
        byte[] plaintext = RandomNumberGenerator.GetBytes(200_000);
        byte[] ageFile = AgeTestEncryptor.Encrypt(plaintext, recipient);
        string input = _temp.WriteFile("backup.tar.age", ageFile);
        reopened.DecryptAgeFile(input, _temp["backup.tar"]);
        Assert.Equal(plaintext, File.ReadAllBytes(_temp["backup.tar"]));

        // A file for someone else does not open, and leaves nothing behind.
        using var stranger = AgeIdentity.Generate();
        string other = _temp.WriteFile("other.age", AgeTestEncryptor.Encrypt(plaintext, stranger.Recipient));
        var e = Assert.Throws<AgeException>(() => reopened.DecryptAgeFile(other, _temp["other.tar"]));
        Assert.Equal(AgeFailure.NoMatch, e.Failure);
        Assert.False(File.Exists(_temp["other.tar"]));
        Assert.False(File.Exists(_temp["other.tar.yvpart"]));
    }

    [Fact]
    public void X25519IdentitiesStillOpenOlderBackups()
    {
        var (vault, _) = CreateVault();
        using (vault)
        {
            var (recipient, path) = vault.CreateAgeIdentity("old", postQuantum: false);
            Assert.StartsWith("age1", recipient);
            Assert.DoesNotContain("age1pq1", recipient);
            var (pqRecipient, _) = vault.CreateAgeIdentity("new");
            Assert.Equal(2, vault.AgeRecipients().Count);

            byte[] plaintext = RandomNumberGenerator.GetBytes(1000);
            foreach (string r in new[] { recipient, pqRecipient })
            {
                using var output = new MemoryStream();
                vault.DecryptAge(new MemoryStream(AgeTestEncryptor.Encrypt(plaintext, r)), output);
                Assert.Equal(plaintext, output.ToArray());
            }
        }
    }

    [Fact]
    public void ClassicAgeKeyUpgradesToPostQuantumAndKeepsTheOld()
    {
        var (vault, _) = CreateVault();
        using (vault)
        {
            Assert.False(vault.AgeNeedsUpgrade()); // no age key at all
            Assert.Throws<VaultException>(() => vault.UpgradeAgeIdentity());

            var (oldRecipient, _) = vault.CreateAgeIdentity("backups", postQuantum: false);
            Assert.True(vault.AgeNeedsUpgrade());
            byte[] plaintext = RandomNumberGenerator.GetBytes(1000);
            byte[] oldBackup = AgeTestEncryptor.Encrypt(plaintext, oldRecipient);

            var (recipient, path) = vault.UpgradeAgeIdentity();
            Assert.Equal("age/backups-pq.txt", path);
            Assert.StartsWith("age1pq1", recipient);
            Assert.False(vault.AgeNeedsUpgrade());
            Assert.Equal(2, vault.AgeRecipients().Count);

            // Both the backups made before and the ones made for the new key open.
            foreach (byte[] file in new[] { oldBackup, AgeTestEncryptor.Encrypt(plaintext, recipient) })
            {
                using var output = new MemoryStream();
                vault.DecryptAge(new MemoryStream(file), output);
                Assert.Equal(plaintext, output.ToArray());
            }

            // A name already taken gets a number.
            vault.Remove(path);
            vault.AddBytes("age/backups-pq.txt", "not a key"u8.ToArray());
            Assert.Equal("age/backups-pq2.txt", vault.UpgradeAgeIdentity().VaultPath);
        }
    }

    [Fact]
    public void DecryptAgeWithoutIdentitySaysSo()
    {
        var (vault, _) = CreateVault();
        using (vault)
        {
            var e = Assert.Throws<AgeException>(() => vault.DecryptAge(new MemoryStream(), Stream.Null));
            Assert.Equal(AgeFailure.NoMatch, e.Failure);
        }
    }
}
