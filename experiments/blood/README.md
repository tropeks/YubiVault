# YubiVault core in Blood (experiment)

A small test of the [Blood](https://blood-lang.org/) language (0.0.25, pre-alpha). It is **not**
part of the app, it does not read `.yvault` files, and Blood's crypto is unaudited: do not keep
anything important in it.

`yv` seals and opens one file with a password:

- Argon2id (64 MiB, 3 passes) turns the password into a master key; HKDF-SHA256 splits it into two keys.
- The data is sealed twice: AES-256-GCM inside, XChaCha20-Poly1305 outside (same cascade idea as the app).
- Blood's `std.crypto` has ChaCha20-Poly1305 but no XChaCha20, so `xchacha.blood` adds HChaCha20,
  checked against the draft-irtf-cfrg-xchacha test vector.

File layout: `YVB1` | salt (16) | AES-GCM nonce (12) | XChaCha nonce (24) | sealed data. The header
is authenticated by both layers.

There is no security key unlock yet. On Windows that would go through a small C file calling
`webauthn.dll` in the package's `ffi` block, the way Blood's `ui` package calls Win32.

## Build

```sh
blood test
blood build --release -o yv        # yv.exe on Windows
./yv seal notes.txt notes.yvb "password"
./yv open notes.yvb notes.txt "password"
```

Windows needs Clang 16+, `lld-link`, the MSVC C++ Build Tools and a Windows SDK. The
`blood-experiment` workflow builds `yv.exe` on `windows-latest` and uploads it as an artifact.
