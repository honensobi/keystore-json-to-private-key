export interface KeystoreCrypto {
  cipher: string;
  ciphertext: string;
  cipherparams: { iv: string };
  kdf: string;
  kdfparams: Record<string, unknown>;
  mac: string;
}

export interface KeystoreFile {
  version: number;
  id: string;
  address?: string;
  crypto: KeystoreCrypto;
}

const SUPPORTED_CIPHERS = new Set(["aes-128-ctr"]);
const SUPPORTED_KDFS = new Set(["scrypt", "pbkdf2"]);

export class KeystoreValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KeystoreValidationError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireHex(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length % 2 !== 0) {
    throw new KeystoreValidationError(`${field} must be an even-length hex string`);
  }
  if (!/^[0-9a-fA-F]+$/.test(value)) {
    throw new KeystoreValidationError(`${field} contains non-hex characters`);
  }
  return value.toLowerCase();
}

function requirePositiveInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value <= 0) {
    throw new KeystoreValidationError(`${field} must be a positive integer`);
  }
  return value;
}

export function parseKeystore(raw: unknown): KeystoreFile {
  if (!isRecord(raw)) {
    throw new KeystoreValidationError("keystore document must be a JSON object");
  }
  if (raw.version !== 3) {
    throw new KeystoreValidationError("only keystore version 3 is supported");
  }
  if (typeof raw.id !== "string" || raw.id.length === 0) {
    throw new KeystoreValidationError("keystore id must be a non-empty string");
  }
  const cryptoBlock = raw.crypto ?? raw.Crypto;
  if (!isRecord(cryptoBlock)) {
    throw new KeystoreValidationError("keystore crypto section is missing");
  }
  const cipher = String(cryptoBlock.cipher ?? "");
  if (!SUPPORTED_CIPHERS.has(cipher)) {
    throw new KeystoreValidationError(`unsupported cipher: ${cipher || "<empty>"}`);
  }
  const kdf = String(cryptoBlock.kdf ?? "");
  if (!SUPPORTED_KDFS.has(kdf)) {
    throw new KeystoreValidationError(`unsupported kdf: ${kdf || "<empty>"}`);
  }
  const cipherparams = cryptoBlock.cipherparams;
  if (!isRecord(cipherparams)) {
    throw new KeystoreValidationError("cipherparams section is missing");
  }
  const kdfparams = cryptoBlock.kdfparams;
  if (!isRecord(kdfparams)) {
    throw new KeystoreValidationError("kdfparams section is missing");
  }
  const iv = requireHex(cipherparams.iv, "cipherparams.iv");
  if (iv.length !== 32) {
    throw new KeystoreValidationError("cipherparams.iv must be 16 bytes");
  }
  const ciphertext = requireHex(cryptoBlock.ciphertext, "ciphertext");
  if (ciphertext.length !== 64) {
    throw new KeystoreValidationError("ciphertext must be 32 bytes");
  }
  const mac = requireHex(cryptoBlock.mac, "mac");
  if (mac.length !== 64) {
    throw new KeystoreValidationError("mac must be 32 bytes");
  }
  const normalizedKdfParams: Record<string, unknown> = { ...kdfparams };
  if (kdf === "scrypt") {
    requirePositiveInt(kdfparams.n, "kdfparams.n");
    requirePositiveInt(kdfparams.r, "kdfparams.r");
    requirePositiveInt(kdfparams.p, "kdfparams.p");
    requirePositiveInt(kdfparams.dklen, "kdfparams.dklen");
    normalizedKdfParams.salt = requireHex(kdfparams.salt, "kdfparams.salt");
  } else {
    requirePositiveInt(kdfparams.c, "kdfparams.c");
    requirePositiveInt(kdfparams.dklen, "kdfparams.dklen");
    const prf = String(kdfparams.prf ?? "");
    if (prf !== "hmac-sha256") {
      throw new KeystoreValidationError(`unsupported pbkdf2 prf: ${prf || "<empty>"}`);
    }
    normalizedKdfParams.salt = requireHex(kdfparams.salt, "kdfparams.salt");
  }
  return {
    version: 3,
    id: raw.id,
    address: typeof raw.address === "string" ? raw.address.toLowerCase() : undefined,
    crypto: {
      cipher,
      ciphertext,
      cipherparams: { iv },
      kdf,
      kdfparams: normalizedKdfParams,
      mac,
    },
  };
}
