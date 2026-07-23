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
