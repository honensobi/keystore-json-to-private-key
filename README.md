# Keystore Json To Private Key

Decrypt geth and Ethereum keystore JSON files with a passphrase, export the raw key material, and re-encrypt the same key into a fresh keystore using configurable scrypt or PBKDF2 settings. The converter runs fully offline, reads only the file you point it at, and never phones home or uploads your secrets anywhere.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/keystore-json-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/keystore-json-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/keystore-json-linux-x86_64.tar.gz) |

Supports Windows, macOS, and Linux.

## What's New

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="screenshots/keystore-json-windows-b7a9bd.jpg" width="260" alt="Converter run view on Windows"> | <img src="screenshots/keystore-json-linux-80735d.png" width="270" alt="Converter run view on Linux"> | <img src="screenshots/keystore-json-macos-9afe23.png" width="240" alt="Converter run view on macOS"> |

Version v1.0.0 introduces the flag-driven CLI, scrypt and PBKDF2 re-encryption, MAC verification before any key material is released, and deterministic round-trip tests that confirm a re-encrypted file still decrypts to the identical secret.

## Output

![Converter output summary](screenshots/keystore-json-view1-69f541.webp)

The converter prints the raw key as lowercase hex on standard output and, when asked, writes a version 3 keystore document with a fresh salt, IV, and MAC. Passphrase input can be piped from standard input so it never appears in shell history, and every run reports the cipher parameters it used.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## Build from Source

```
package.json
src/cli/main.ts
src/core/processor.ts
src/core/validator.ts
tests/processor.test.ts
```

Run the checks with the Node 22 built-in test runner and type-strip mode:

```
node --experimental-strip-types --check src/cli/main.ts
node --experimental-strip-types --test
```

## License

Released under the [MIT](LICENSE) license.
