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
