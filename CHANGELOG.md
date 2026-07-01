# Changelog

## v1.0.0

- Added flag-driven CLI with `--input`, `--password`, `--raw-key`, `--reencrypt`, and `--output`.
- Added keystore v3 validation for cipher, KDF, IV, ciphertext, and MAC fields.
- Added scrypt and PBKDF2 key derivation with MAC verification before decryption.
- Added re-encryption with configurable scrypt cost and PBKDF2 iteration parameters.
- Added round-trip and failure-path tests using the Node built-in test runner.
