# Releasing

Pushing a `v*` tag (or publishing a release from the GitHub page) runs `.github/workflows/release.yml`,
which builds every platform, signs the Android APK and the Google Play bundle
(`YubiVault-<version>-google-play.aab`, see [google-play.md](google-play.md)), and attaches everything to the release with
`SHA256SUMS.txt` and its Ed25519 signature `SHA256SUMS.txt.sig`. The apps update only from releases
whose checksum list carries that signature, and, once the apps hold the post-quantum release key, also its
ML-DSA-65 signature `SHA256SUMS.txt.mldsa.sig`: a quantum computer could forge Ed25519 alone, and ML-DSA is
new, so an update needs both.

## Repository secrets

Set these once under **Settings → Secrets and variables → Actions**. The release fails without them.

| Secret | What it is |
| --- | --- |
| `UPDATE_SIGNING_KEY` | The Ed25519 private key that signs `SHA256SUMS.txt`, in PEM form (`-----BEGIN PRIVATE KEY-----` …). Its public half is built into the apps (`UpdateChecker.ReleasePublicKey`) and kept in [update-public-key.pem](update-public-key.pem). |
| `UPDATE_SIGNING_KEY_MLDSA` | The post-quantum release key: the base64 seed of an ML-DSA-65 key, made by `dotnet run --project tools/ReleaseSigner -- new mldsa-seed.txt`, which writes the seed to that file and prints the public key. The public key goes into `UpdateChecker.ReleaseMlDsaPublicKeyBase64` and [update-public-key-mldsa.txt](update-public-key-mldsa.txt). While the apps hold no such key, releases are signed with Ed25519 alone. |
| `ANDROID_KEYSTORE_BASE64` | The Android release keystore (PKCS#12, alias `yubivault`), base64-encoded. On Windows, `[Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\yubivault-release.keystore")) \| Set-Clipboard` puts it on the clipboard; on Linux or macOS, `base64 < yubivault-release.keystore`. |
| `ANDROID_KEYSTORE_PASSWORD` | The password of that keystore and of its key. |

Keep an offline copy of every key. If an update key is lost, installed apps stop accepting updates until
users install a build with a new public key by hand. If the Android keystore is lost, Android refuses to
install new builds over the old app: users have to uninstall it first (their vaults are separate files and
are not affected).

## Versions

Tags are `vMAJOR.MINOR.PATCH`. The Android version code is `MAJOR*10000 + MINOR*100 + PATCH`, so minor and
patch stay below 100. Releases are not marked as pre-releases, 0.x included: the apps look first at the release GitHub marks as latest (`/releases/latest/download/SHA256SUMS.txt`, outside the API's limit of 60 anonymous requests an hour per address, which a phone behind a carrier's shared address can find used up), and a pre-release is never latest. Leave "Set as the latest release" on when publishing from the web page.

## Installers

Each release also carries the installers, built by the same workflow:

- Windows: `YubiVault-<version>-win-x64.msi` (`packaging/windows/`, WiX 6, per user). Its `UpgradeCode` never
  changes, so a new `.msi` replaces the installed version. The app updates itself from it when it runs from
  `%LocalAppData%\Programs\YubiVault`.
- macOS: `YubiVault-<version>-osx-<arch>.dmg` (`packaging/macos/package.sh`, next to the `.zip` the app
  updates from).
- Linux: `yubivault-<version>-1-<arch>.pkg.tar.zst` for pacman, next to the `.deb` and `.rpm` (nfpm).

The CI builds and checks all three from stand-in programs on every pull request.
