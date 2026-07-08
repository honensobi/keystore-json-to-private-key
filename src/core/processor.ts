import { createCipheriv, createDecipheriv, createHash, pbkdf2Sync, randomBytes, scryptSync } from "node:crypto";
import { parseKeystore, type KeystoreFile } from "./validator.ts";

export interface ScryptParams {
  n: number;
  r: number;
  p: number;
  dklen: number;
}

export interface Pbkdf2Params {
  c: number;
  dklen: number;
}

export interface EncryptOptions {
  kdf: "scrypt" | "pbkdf2";
  scrypt?: ScryptParams;
  pbkdf2?: Pbkdf2Params;
}

export interface DecryptResult {
  key: Buffer;
  address?: string;
