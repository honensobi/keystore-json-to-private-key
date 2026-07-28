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

