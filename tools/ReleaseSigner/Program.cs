using YubiVault.Core.Updates;

// The post-quantum (ML-DSA-65) half of the release signature. See docs/releasing.md.
//   new <seed-file>      makes a key: writes its secret seed to <seed-file> and prints the public key
//   sign <file> <out>    signs <file> with the seed in UPDATE_SIGNING_KEY_MLDSA and checks the result
//                        against the public key built into the apps
const string SecretVariable = "UPDATE_SIGNING_KEY_MLDSA";

try
{
    switch (args)
    {
        case ["new", var seedFile]:
        {
            if (File.Exists(seedFile))
                return Fail($"{seedFile} already exists; not overwriting a key.");
            var (seed, publicKey) = MlDsaRelease.Generate();
            File.WriteAllText(seedFile, Convert.ToBase64String(seed) + "\n");
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(seedFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Console.Error.WriteLine($"Secret seed written to {seedFile}: put its contents in the {SecretVariable} secret and keep an offline copy.");
            Console.Error.WriteLine("Public key (for UpdateChecker.ReleaseMlDsaPublicKeyBase64 and docs/update-public-key-mldsa.txt):");
            Console.WriteLine(Convert.ToBase64String(publicKey));
            return 0;
        }
        case ["sign", var file, var output]:
        {
            string secret = (Environment.GetEnvironmentVariable(SecretVariable) ?? "").Trim();
            string builtIn = UpdateChecker.ReleaseMlDsaPublicKeyBase64;
            if (secret.Length == 0)
            {
                if (builtIn.Length > 0)
                    return Fail($"The apps require a post-quantum signature, but the {SecretVariable} secret is not set.");
                Console.Error.WriteLine($"No {SecretVariable} secret and no post-quantum key in the apps: skipping the ML-DSA signature.");
                return 0;
            }
            byte[] seed;
            try
            {
                seed = Convert.FromBase64String(string.Concat(secret.Where(c => !char.IsWhiteSpace(c))));
            }
            catch (FormatException)
            {
                return Fail($"{SecretVariable} must hold the base64 seed that \"new\" wrote.");
            }
            if (seed.Length != MlDsaRelease.SeedSize)
                return Fail($"{SecretVariable} must hold a {MlDsaRelease.SeedSize}-byte seed in base64.");
            byte[] publicKey = MlDsaRelease.PublicKeyOf(seed);
            if (builtIn.Length > 0 && Convert.ToBase64String(publicKey) != builtIn)
                return Fail($"The {SecretVariable} secret does not match the post-quantum public key built into the apps.");
            byte[] message = File.ReadAllBytes(file);
            byte[] signature = MlDsaRelease.Sign(seed, message);
            if (!MlDsaRelease.Verify(publicKey, message, signature))
                return Fail("The ML-DSA signature did not verify.");
            File.WriteAllBytes(output, signature);
            Console.Error.WriteLine($"Signed {file} with ML-DSA-65 into {output}.");
            return 0;
        }
        default:
            return Fail("Usage: ReleaseSigner new <seed-file> | sign <file> <output>");
    }
}
catch (Exception e) when (e is IOException or UnauthorizedAccessException)
{
    return Fail(e.Message);
}

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    return 1;
}
