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

