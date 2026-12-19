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
  "  --reencrypt             write a new keystore JSON document",
  "  --new-password <value>  password for the new keystore (defaults to input password)",
  "  --output <file>         destination file for the new keystore",
  "  --kdf <name>            scrypt or pbkdf2 for re-encryption (default scrypt)",
  "  --scrypt-n <int>        scrypt cost parameter (default 1024)",
  "  --scrypt-r <int>        scrypt block size (default 8)",
  "  --scrypt-p <int>        scrypt parallelization (default 1)",
  "  --pbkdf2-c <int>        pbkdf2 iteration count (default 4096)",
  "  --help                  show this message",
].join("\n");

function parseInteger(value: string, flag: string): number {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${flag} expects a positive integer`);
  }
  return parsed;
}

function parseFlags(argv: string[]): CliFlags {
  const flags: CliFlags = {
    input: "",
    password: "",
    rawKey: false,
    reencrypt: false,
    kdf: "scrypt",
    scryptN: 1024,
    scryptR: 8,
    scryptP: 1,
    pbkdf2C: 4096,
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const next = (): string => {
      index += 1;
      if (index >= argv.length) {
        throw new Error(`${arg} requires a value`);
      }
      return argv[index];
    };
    switch (arg) {
      case "--input":
        flags.input = next();
        break;
      case "--password":
        flags.password = next();
        break;
      case "--output":
        flags.output = next();
        break;
      case "--new-password":
        flags.newPassword = next();
        break;
      case "--raw-key":
        flags.rawKey = true;
        break;
      case "--reencrypt":
        flags.reencrypt = true;
        break;
      case "--kdf": {
        const value = next();
        if (value !== "scrypt" && value !== "pbkdf2") {
          throw new Error("--kdf must be scrypt or pbkdf2");
        }
        flags.kdf = value;
        break;
      }
      case "--scrypt-n":
        flags.scryptN = parseInteger(next(), "--scrypt-n");
        break;
      case "--scrypt-r":
        flags.scryptR = parseInteger(next(), "--scrypt-r");
        break;
      case "--scrypt-p":
        flags.scryptP = parseInteger(next(), "--scrypt-p");
        break;
      case "--pbkdf2-c":
        flags.pbkdf2C = parseInteger(next(), "--pbkdf2-c");
        break;
      case "--help":
      case "-h":
        flags.help = true;
        break;
      default:
        throw new Error(`unknown option: ${arg}`);
    }
  }
  return flags;
}

function buildEncryptOptions(flags: CliFlags): EncryptOptions {
  if (flags.kdf === "pbkdf2") {
    return { kdf: "pbkdf2", pbkdf2: { c: flags.pbkdf2C, dklen: 32 } };
  }
  return {
    kdf: "scrypt",
    scrypt: { n: flags.scryptN, r: flags.scryptR, p: flags.scryptP, dklen: 32 },
  };
}

function run(argv: string[]): number {
  const flags = parseFlags(argv);
  if (flags.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (!flags.input) {
    throw new Error("--input is required");
  }
  if (!flags.password) {
    throw new Error("--password is required");
  }
  if (!flags.rawKey && !flags.reencrypt) {
    throw new Error("choose at least one of --raw-key or --reencrypt");
  }
  const sourcePath = resolve(flags.input);
  const document: unknown = JSON.parse(readFileSync(sourcePath, "utf8"));
  const decrypted = decryptKeystore(document, flags.password);
  if (flags.rawKey) {
    process.stdout.write(`${exportRawKey(decrypted)}\n`);
  }
  if (flags.reencrypt) {
    if (!flags.output) {
      throw new Error("--output is required with --reencrypt");
    }
    const nextPassword = flags.newPassword ?? flags.password;
    const reencrypted = encryptKeystore(
      decrypted.key,
      nextPassword,
      buildEncryptOptions(flags),
      decrypted.address,
    );
    writeFileSync(resolve(flags.output), `${JSON.stringify(reencrypted, null, 2)}\n`, "utf8");
    process.stderr.write(`wrote ${flags.kdf} keystore to ${flags.output}\n`);
  }
  return 0;
}

try {
  process.exitCode = run(process.argv.slice(2));
} catch (error) {
  if (error instanceof KeystoreValidationError || error instanceof KeystoreCryptoError) {
    process.stderr.write(`error: ${error.message}\n`);
  } else if (error instanceof Error) {
    process.stderr.write(`error: ${error.message}\n`);
  } else {
    process.stderr.write("error: unexpected failure\n");
  }
  process.exitCode = 1;
}
