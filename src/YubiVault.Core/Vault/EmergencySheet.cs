using System.Text;
using YubiVault.Core.Updates;

namespace YubiVault.Core;

/// <summary>
/// A plain-text page to print and keep with the recovery code: what the vault is, which keys open
/// it and how to restore it on a new computer. It never holds the recovery code: there is a blank
/// line to write it by hand, so the code never passes through a printer queue or a cloud folder.
/// </summary>
public static class EmergencySheet
{
    /// <summary>Builds the sheet in English, or in Portuguese when <paramref name="language"/> starts with "pt".</summary>
    public static string Build(VaultSummary vault, string? language = null, DateTime? nowUtc = null)
    {
        bool pt = language?.StartsWith("pt", StringComparison.OrdinalIgnoreCase) == true;
        string T(string en, string ptText) => pt ? ptText : en;
        var now = nowUtc ?? DateTime.UtcNow;
        var s = new StringBuilder();
        string line = new('=', 72);

        s.AppendLine(line);
        s.AppendLine(T("YUBIVAULT EMERGENCY SHEET", "YUBIVAULT: FOLHA DE EMERGÊNCIA"));
        s.AppendLine(line);
        s.AppendLine($"{T("Vault file", "Arquivo do cofre")}: {Path.GetFileName(vault.FilePath)}");
        s.AppendLine($"{T("Vault id", "Id do cofre")}: {Convert.ToHexStringLower(vault.VaultId)}");
        s.AppendLine($"{T("Format version", "Versão do formato")}: {vault.Version}");
        s.AppendLine($"{T("Size when printed", "Tamanho na impressão")}: {vault.FileSize:N0} bytes");
        s.AppendLine($"{T("Printed", "Impresso em")}: {now:yyyy-MM-dd HH:mm} UTC");
        s.AppendLine();
        s.AppendLine(T("Where the vault file is kept (write it down):", "Onde o arquivo do cofre fica guardado (anote):"));
        s.AppendLine("  1. ____________________________________________________________");
        s.AppendLine("  2. ____________________________________________________________");
        s.AppendLine();

        s.AppendLine(T("KEYS THAT OPEN THIS VAULT", "CHAVES QUE ABREM ESTE COFRE"));
        foreach (var slot in vault.Slots)
        {
            string kind = slot.Type switch
            {
                KeySlotType.Fido2 => T("FIDO2 security key (PIN and touch)", "Chave de segurança FIDO2 (PIN e toque)"),
                KeySlotType.YubiKey => slot.RequiresPassword
                    ? T("YubiKey OTP slot 2, with a password", "YubiKey OTP slot 2, com senha")
                    : T("YubiKey OTP slot 2", "YubiKey OTP slot 2"),
                KeySlotType.Recovery => T("Recovery code", "Código de recuperação"),
                _ => slot.Type,
            };
            string serial = slot.Serial is int n ? $", {T("serial", "serial")} {n}" : "";
            s.AppendLine($"  - {slot.Label} ({kind}{serial}), {T("added", "adicionada em")} {slot.CreatedUtc:yyyy-MM-dd}");
        }
        s.AppendLine();

        s.AppendLine(T("RECOVERY CODE (write it by hand, never type it into a file):",
            "CÓDIGO DE RECUPERAÇÃO (escreva à mão, nunca digite em arquivo):"));
        s.AppendLine();
        s.AppendLine("  ____-____-____-____-____-____-____-____");
        s.AppendLine();

        s.AppendLine(T("HOW TO RESTORE ON A NEW COMPUTER OR PHONE", "COMO RESTAURAR NUM COMPUTADOR OU CELULAR NOVO"));
        s.AppendLine(T("  1. Download YubiVault from https://github.com/" + UpdateChecker.Repository + "/releases",
            "  1. Baixe o YubiVault em https://github.com/" + UpdateChecker.Repository + "/releases"));
        s.AppendLine(T("  2. Check the download: the release signing key (Ed25519) is",
            "  2. Confira o download: a chave de assinatura das versões (Ed25519) é"));
        s.AppendLine("     " + UpdateChecker.ReleasePublicKeyBase64);
        s.AppendLine(T("  3. Copy the vault file from one of the places above.", "  3. Copie o arquivo do cofre de um dos lugares acima."));
        s.AppendLine(T("  4. Open it with one of the keys listed, or with the recovery code.",
            "  4. Abra com uma das chaves listadas, ou com o código de recuperação."));
        s.AppendLine(T("  5. Extract what you need, then run a check:", "  5. Extraia o que precisar e rode a verificação:"));
        s.AppendLine("     yubivault-cli verify <" + T("vault", "cofre") + ">");
        s.AppendLine(T("  6. Age backups: the age keys are in the vault's \"age\" folder.",
            "  6. Backups age: as chaves age estão na pasta \"age\" do cofre."));
        s.AppendLine("     yubivault-cli age-decrypt <" + T("vault", "cofre") + "> <backup.age> <" + T("destination", "destino") + ">");
        s.AppendLine();
        s.AppendLine(T("Rehearse a restore every 90 days. Last rehearsal: ____/____/________",
            "Ensaie a restauração a cada 90 dias. Último ensaio: ____/____/________"));
        s.AppendLine(line);
        return s.ToString();
    }
}
