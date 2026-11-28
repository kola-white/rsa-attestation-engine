// Local holder-controlled retention. No issuer key or Cvera service is needed.
import {
  generateKeyPairSync,
  scryptSync,
  randomBytes,
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {
  lstatSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  openSync,
  fsyncSync,
  closeSync,
} from "node:fs";
import { dirname } from "node:path";
const AAD = Buffer.from("cvera.stage4e.holder-vault.v1");
export function safeRead(path, max = 2 << 20) {
  const s = lstatSync(path);
  if (!s.isFile() || s.isSymbolicLink() || s.size > max)
    throw Error("Unsafe or oversized local artifact");
  return readFileSync(path, "utf8");
}
export function privateWrite(path, data) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const parent = lstatSync(dirname(path));
  if (!parent.isDirectory() || parent.isSymbolicLink() || parent.mode & 0o077)
    throw Error("Private directory permissions required");
  const fd = openSync(path, "wx", 0o600);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  const parentFD = openSync(dirname(path), "r");
  try {
    fsyncSync(parentFD);
  } finally {
    closeSync(parentFD);
  }
}
export function createVault(path, passphrase) {
  if (
    typeof passphrase !== "string" ||
    passphrase.length < 16 ||
    passphrase.length > 1024
  )
    throw Error("Use a unique passphrase of at least 16 characters");
  const key = generateKeyPairSync("rsa", { modulusLength: 3072 }).privateKey;
  const salt = randomBytes(32),
    iv = randomBytes(12),
    derived = scryptSync(passphrase, salt, 32, {
      N: 32768,
      r: 8,
      p: 1,
      maxmem: 64 << 20,
    });
  const cipher = createCipheriv("aes-256-gcm", derived, iv);
  cipher.setAAD(AAD);
  const der = key.export({ format: "der", type: "pkcs8" });
  try {
    const encrypted = Buffer.concat([cipher.update(der), cipher.final()]);
    privateWrite(
      path,
      JSON.stringify({
        version: 1,
        kdf: "scrypt-32768-8-1",
        salt: salt.toString("base64url"),
        iv: iv.toString("base64url"),
        tag: cipher.getAuthTag().toString("base64url"),
        encrypted: encrypted.toString("base64url"),
      }),
    );
  } finally {
    derived.fill(0);
    der.fill(0);
  }
  return createPublicKey(key).export({ format: "jwk" });
}
export function unlock(path, passphrase) {
  const stat = lstatSync(path);
  if (stat.mode & 0o077) throw Error("Private vault permissions required");
  const v = JSON.parse(safeRead(path, 16384));
  if (
    Object.keys(v).sort().join() !== "encrypted,iv,kdf,salt,tag,version" ||
    v.version !== 1 ||
    v.kdf !== "scrypt-32768-8-1"
  )
    throw Error("Unsupported vault");
  const b = (x, n) => {
    if (typeof x !== "string" || !/^[A-Za-z0-9_-]+$/.test(x))
      throw Error("Malformed vault");
    const d = Buffer.from(x, "base64url");
    if (d.toString("base64url") !== x || (n && d.length !== n))
      throw Error("Malformed vault");
    return d;
  };
  const derived = scryptSync(passphrase, b(v.salt, 32), 32, {
    N: 32768,
    r: 8,
    p: 1,
    maxmem: 64 << 20,
  });
  let der;
  try {
    const d = createDecipheriv("aes-256-gcm", derived, b(v.iv, 12));
    d.setAAD(AAD);
    d.setAuthTag(b(v.tag, 16));
    der = Buffer.concat([d.update(b(v.encrypted)), d.final()]);
    return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } catch {
    throw Error("Could not unlock holder vault");
  } finally {
    derived.fill(0);
    der?.fill(0);
  }
}
