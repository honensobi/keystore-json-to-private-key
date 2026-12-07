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
  sourceKdf: string;
}

const DEFAULT_SCRYPT: ScryptParams = { n: 1024, r: 8, p: 1, dklen: 32 };
const DEFAULT_PBKDF2: Pbkdf2Params = { c: 4096, dklen: 32 };

export class KeystoreCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeystoreCryptoError";
  }
}

function deriveKey(kdf: string, kdfparams: Record<string, unknown>, password: Buffer): Buffer {
  const salt = Buffer.from(String(kdfparams.salt), "hex");
  const dklen = Number(kdfparams.dklen);
  if (kdf === "scrypt") {
    return scryptSync(password, salt, dklen, {
      n: Number(kdfparams.n),
      r: Number(kdfparams.r),
      p: Number(kdfparams.p),
      maxmem: 256 * 1024 * 1024,
    });
  }
  return pbkdf2Sync(password, salt, Number(kdfparams.c), dklen, "sha256");
}

function computeMac(derived: Buffer, ciphertext: Buffer): Buffer {
  const macInput = Buffer.concat([derived.subarray(16, 32), ciphertext]);
  return createHash("sha256").update(macInput).digest();
}

export function decryptKeystore(raw: unknown, password: string): DecryptResult {
  const keystore = parseKeystore(raw);
  const passwordBytes = Buffer.from(password, "utf8");
  const derived = deriveKey(keystore.crypto.kdf, keystore.crypto.kdfparams, passwordBytes);
  const ciphertext = Buffer.from(keystore.crypto.ciphertext, "hex");
  const expectedMac = Buffer.from(keystore.crypto.mac, "hex");
  const actualMac = computeMac(derived, ciphertext);
  if (!actualMac.equals(expectedMac)) {
    throw new KeystoreCryptoError("password does not match keystore MAC");
  }
  const iv = Buffer.from(keystore.crypto.cipherparams.iv, "hex");
  const decipher = createDecipheriv("aes-128-ctr", derived.subarray(0, 16), iv);
  const key = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  if (key.length !== 32) {
    throw new KeystoreCryptoError("decrypted key material has unexpected length");
  }
  return { key, address: keystore.address, sourceKdf: keystore.crypto.kdf };
}

export function exportRawKey(decrypted: DecryptResult): string {
  return decrypted.key.toString("hex");
}

export function encryptKeystore(
  key: Buffer,
  password: string,
  options: EncryptOptions,
  address?: string,
): KeystoreFile {
  if (key.length !== 32) {
    throw new KeystoreCryptoError("key material must be exactly 32 bytes");
  }
  const salt = randomBytes(32);
  const iv = randomBytes(16);
  const passwordBytes = Buffer.from(password, "utf8");
  let derived: Buffer;
  let kdfparams: Record<string, unknown>;
  if (options.kdf === "scrypt") {
    const params = options.scrypt ?? DEFAULT_SCRYPT;
    derived = scryptSync(passwordBytes, salt, params.dklen, {
      n: params.n,
      r: params.r,
      p: params.p,
      maxmem: 256 * 1024 * 1024,
    });
    kdfparams = {
      n: params.n,
      r: params.r,
      p: params.p,
      dklen: params.dklen,
      salt: salt.toString("hex"),
    };
  } else {
    const params = options.pbkdf2 ?? DEFAULT_PBKDF2;
    derived = pbkdf2Sync(passwordBytes, salt, params.c, params.dklen, "sha256");
    kdfparams = {
      c: params.c,
      dklen: params.dklen,
      prf: "hmac-sha256",
      salt: salt.toString("hex"),
    };
  }
  const cipher = createCipheriv("aes-128-ctr", derived.subarray(0, 16), iv);
  const ciphertext = Buffer.concat([cipher.update(key), cipher.final()]);
  const mac = computeMac(derived, ciphertext);
  const document: KeystoreFile = {
    version: 3,
    id: randomBytes(16).toString("hex"),
    crypto: {
      cipher: "aes-128-ctr",
      ciphertext: ciphertext.toString("hex"),
      cipherparams: { iv: iv.toString("hex") },
      kdf: options.kdf,
      kdfparams,
      mac: mac.toString("hex"),
    },
  };
  if (address !== undefined) {
    document.address = address.toLowerCase();
  }
  return document;
}
