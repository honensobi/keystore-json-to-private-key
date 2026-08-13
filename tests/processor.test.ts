import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  decryptKeystore,
  encryptKeystore,
  exportRawKey,
  KeystoreCryptoError,
} from "../src/core/processor.ts";
import { KeystoreValidationError, parseKeystore } from "../src/core/validator.ts";

function sampleKey(): Buffer {
  const digest = createHash("sha256").update("keystore-json-fixture").digest();
  return Buffer.from(digest);
}

test("scrypt keystore round-trips and exports the original key", () => {
  const key = sampleKey();
  const document = encryptKeystore(
    key,
    "alpha-passphrase",
    { kdf: "scrypt", scrypt: { n: 1024, r: 8, p: 1, dklen: 32 } },
    "ab12cd34",
  );
  const parsed = parseKeystore(JSON.parse(JSON.stringify(document)));
  assert.equal(parsed.crypto.kdf, "scrypt");
  const decrypted = decryptKeystore(parsed, "alpha-passphrase");
  assert.equal(exportRawKey(decrypted), key.toString("hex"));
  assert.equal(decrypted.address, "ab12cd34");
});

test("pbkdf2 keystore rejects a wrong passphrase and invalid documents", () => {
  const key = sampleKey();
  const document = encryptKeystore(key, "beta-passphrase", {
    kdf: "pbkdf2",
    pbkdf2: { c: 2048, dklen: 32 },
  });
  assert.equal(document.crypto.kdf, "pbkdf2");
  assert.throws(
    () => decryptKeystore(document, "wrong-passphrase"),
    (error: unknown) => error instanceof KeystoreCryptoError,
  );
  assert.throws(
    () => parseKeystore({ version: 2, id: "x", crypto: {} }),
    (error: unknown) => error instanceof KeystoreValidationError,
  );
});
