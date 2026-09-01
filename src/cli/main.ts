#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  decryptKeystore,
  encryptKeystore,
  exportRawKey,
  KeystoreCryptoError,
  type EncryptOptions,
} from "../core/processor.ts";
import { KeystoreValidationError } from "../core/validator.ts";

interface CliFlags {
  input: string;
  password: string;
  output?: string;
  rawKey: boolean;
  reencrypt: boolean;
  newPassword?: string;
  kdf: "scrypt" | "pbkdf2";
  scryptN: number;
  scryptR: number;
  scryptP: number;
  pbkdf2C: number;
  help: boolean;
}

const USAGE = [
  "keystore-json-to [options]",
  "",
  "  --input <file>          keystore JSON file to decrypt (required)",
  "  --password <value>      password for the input keystore (required)",
  "  --raw-key               print the raw private key as hex",
