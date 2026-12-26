/**
 * Zero-knowledge client-side cryptography for the Chris Mom & Chris Child Portal.
 *
 * Security model:
 * - Each cousin picks a private PIN / secret word.
 * - PBKDF2-SHA256 (250,000 iterations + random 16-byte salt) derives a master secret.
 * - HKDF-SHA256 splits the master secret into TWO independent keys:
 *     1. authKey  -> sent to the server (server stores only PBKDF2(authKey))
 *     2. wrapKey  -> NEVER leaves the browser; AES-256-GCM wraps the RSA private key
 * - Each cousin gets an RSA-OAEP (2048-bit, SHA-256) keypair.
 * - Hybrid encryption (RSA-OAEP wraps a random AES-256-GCM key) encrypts:
 *     - Who each cousin picked from the physical paper slip (encrypted for SELF)
 *     - Each cousin's list of sent tasks & status keys (encrypted for SELF)
 *     - Every task dropped in the shared blind taskBox (encrypted for CHILD only,
 *       with NO senderId or recipientId stored on the server)
 * - Task completion notes are encrypted with a per-task random AES-256-GCM key
 *   that only the Chris Mom and Chris Child possess, and verified by SHA-256 hash
 *   of a secret completion token embedded inside the task.
 */

const PBKDF2_ITERATIONS = 250_000;
const AUTH_INFO = new TextEncoder().encode("chris-mom-auth-v1");
const WRAP_INFO = new TextEncoder().encode("chris-mom-wrap-v1");
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function assertCryptoAvailable() {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error(
      "Your browser blocked encryption because this page is not on HTTPS or localhost. " +
        "Open the deployed https:// link (or http://localhost) to continue."
    );
  }
}

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomId(prefix = "t") {
  const bytes = crypto.getRandomValues(new Uint8Array(9));
  return `${prefix}_${bytesToHex(bytes)}`;
}

export async function deriveKeysFromPin(pin, saltBytes) {
  assertCryptoAvailable();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(String(pin)),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const masterBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    256
  );

  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    masterBits,
    "HKDF",
    false,
    ["deriveBits", "deriveKey"]
  );

  const authBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: AUTH_INFO },
    hkdfKey,
    256
  );

  const wrapKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: WRAP_INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  return {
    authKey: bytesToBase64(new Uint8Array(authBits)),
    wrapKey,
  };
}

export async function deriveAuthKeyForMember(pin, saltB64) {
  return deriveKeysFromPin(pin, base64ToBytes(saltB64));
}

/**
 * Generates a fresh RSA-OAEP keypair and AES-GCM wraps the private key with the PIN.
 */
export async function createMemberCryptoBundle(pin) {
  assertCryptoAvailable();
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const { authKey, wrapKey } = await deriveKeysFromPin(pin, saltBytes);

  const keyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"]
  );

  const publicSpki = await crypto.subtle.exportKey("spki", keyPair.publicKey);
  const privatePkcs8 = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encryptedPrivate = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    wrapKey,
    privatePkcs8
  );

  const packed = new Uint8Array(iv.length + encryptedPrivate.byteLength);
  packed.set(iv, 0);
  packed.set(new Uint8Array(encryptedPrivate), iv.length);

  return {
    salt: bytesToBase64(saltBytes),
    publicKey: bytesToBase64(new Uint8Array(publicSpki)),
    wrappedPrivateKey: bytesToBase64(packed),
    authKey,
  };
}

export async function unwrapPrivateKey(wrappedB64, wrapKey) {
  const packed = base64ToBytes(wrappedB64);
  if (packed.length < 28) {
    throw new Error("Encrypted key data is incomplete.");
  }
  const iv = packed.subarray(0, 12);
  const ciphertext = packed.subarray(12);
  const pkcs8 = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    wrapKey,
    ciphertext
  );
  return crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );
}

async function importPublicKey(spkiB64) {
  return crypto.subtle.importKey(
    "spki",
    base64ToBytes(spkiB64),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
}

/**
 * Hybrid encrypt any JSON object for a recipient's RSA-OAEP public key.
 * Format: [2-byte keyLen BE || RSA-encrypted raw AES-256 key || 12-byte IV || AES-GCM ciphertext]
 */
export async function encryptForPublicKey(publicKeyB64, dataObj) {
  assertCryptoAvailable();
  const rsaPub = await importPublicKey(publicKeyB64);

  const aesKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"]
  );
  const rawAes = await crypto.subtle.exportKey("raw", aesKey);
  const wrappedAes = new Uint8Array(
    await crypto.subtle.encrypt({ name: "RSA-OAEP" }, rsaPub, rawAes)
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(dataObj));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, plaintext)
  );

  const out = new Uint8Array(2 + wrappedAes.length + iv.length + ciphertext.length);
  out[0] = (wrappedAes.length >> 8) & 0xff;
  out[1] = wrappedAes.length & 0xff;
  let offset = 2;
  out.set(wrappedAes, offset);
  offset += wrappedAes.length;
  out.set(iv, offset);
  offset += iv.length;
  out.set(ciphertext, offset);

  return bytesToBase64(out);
}

/**
 * Decrypt a hybrid envelope using the cousin's RSA private key.
 * Throws if this envelope does not belong to this private key.
 */
export async function decryptHybridEnvelope(envelopeB64, privateKey) {
  const bytes = base64ToBytes(envelopeB64);
  if (bytes.length < 30) {
    throw new Error("Invalid envelope.");
  }
  const keyLen = (bytes[0] << 8) | bytes[1];
  const keyEnd = 2 + keyLen;
  const ivEnd = keyEnd + 12;
  if (bytes.length <= ivEnd + 16) {
    throw new Error("Corrupted envelope.");
  }

  const wrappedAes = bytes.subarray(2, keyEnd);
  const iv = bytes.subarray(keyEnd, ivEnd);
  const ciphertext = bytes.subarray(ivEnd);

  const rawAes = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    wrappedAes
  );
  const aesKey = await crypto.subtle.importKey(
    "raw",
    rawAes,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    aesKey,
    ciphertext
  );
  return JSON.parse(textDecoder.decode(plainBuf));
}

/**
 * Attempts to decrypt a task envelope from the anonymous shared task box.
 * Returns the decrypted payload if addressed to me, or null if meant for someone else.
 */
export async function tryDecryptTaskForMe(envelopeB64, myPrivateKey) {
  try {
    const obj = await decryptHybridEnvelope(envelopeB64, myPrivateKey);
    if (!obj || typeof obj.taskId !== "string" || typeof obj.text !== "string") {
      return null;
    }
    return obj;
  } catch {
    return null;
  }
}

/**
 * Builds an anonymous task envelope for a Chris Child plus a per-task reply key
 * and secret completion token (server stores only SHA-256 of the token).
 */
export async function createEncryptedTask(childPublicKeyB64, { text, dayLabel, sentDate }) {
  assertCryptoAvailable();
  const taskId = randomId("t");
  const taskKeyBytes = crypto.getRandomValues(new Uint8Array(32));
  const taskKeyB64 = bytesToBase64(taskKeyBytes);
  const completeToken = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const editToken = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));

  const tokenHashBuf = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(completeToken)
  );
  const completeTokenHash = bytesToHex(new Uint8Array(tokenHashBuf));

  const editHashBuf = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(editToken)
  );
  const editTokenHash = bytesToHex(new Uint8Array(editHashBuf));

  const payload = {
    taskId,
    text: text.trim(),
    dayLabel: (dayLabel || "").trim(),
    taskKeyB64,
    completeToken,
  };
  const envelope = await encryptForPublicKey(childPublicKeyB64, payload);

  return {
    taskId,
    envelope,
    completeTokenHash,
    editTokenHash,
    sentRecord: {
      taskId,
      text: payload.text,
      dayLabel: payload.dayLabel,
      taskKeyB64,
      completeToken,
      editToken,
      sentDate: sentDate || "",
    },
  };
}

/**
 * Re-encrypts an edited pending task for the same Chris Child.
 * Preserves existing `completeToken` & `editToken` when available (or mints
 * fresh ones when upgrading a legacy task created before edit support).
 */
export async function reEncryptTaskForEdit(
  childPublicKeyB64,
  { taskId, text, dayLabel, taskKeyB64, completeToken, editToken }
) {
  assertCryptoAvailable();
  const nextCompleteToken = completeToken || bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const nextEditToken = editToken || bytesToHex(crypto.getRandomValues(new Uint8Array(16)));

  const tokenHashBuf = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(nextCompleteToken)
  );
  const completeTokenHash = bytesToHex(new Uint8Array(tokenHashBuf));

  const editHashBuf = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(nextEditToken)
  );
  const editTokenHash = bytesToHex(new Uint8Array(editHashBuf));

  const payload = {
    taskId,
    text: text.trim(),
    dayLabel: (dayLabel || "").trim(),
    taskKeyB64,
    completeToken: nextCompleteToken,
  };
  const envelope = await encryptForPublicKey(childPublicKeyB64, payload);

  return {
    envelope,
    completeToken: nextCompleteToken,
    completeTokenHash,
    editToken: nextEditToken,
    editTokenHash,
  };
}

/**
 * Encrypts a child's task completion note using the per-task symmetric AES-GCM key.
 */
export async function encryptTaskReply(taskKeyB64, note) {
  assertCryptoAvailable();
  const key = await crypto.subtle.importKey(
    "raw",
    base64ToBytes(taskKeyB64),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = textEncoder.encode(JSON.stringify({ note: (note || "").trim() }));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain)
  );
  const packed = new Uint8Array(iv.length + cipher.length);
  packed.set(iv, 0);
  packed.set(cipher, iv.length);
  return bytesToBase64(packed);
}

/**
 * Decrypts a child's completion note using the per-task symmetric AES-GCM key.
 */
export async function decryptTaskReply(replyB64, taskKeyB64) {
  if (!replyB64 || !taskKeyB64) return null;
  try {
    const packed = base64ToBytes(replyB64);
    if (packed.length < 28) return null;
    const iv = packed.subarray(0, 12);
    const cipher = packed.subarray(12);
    const key = await crypto.subtle.importKey(
      "raw",
      base64ToBytes(taskKeyB64),
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      cipher
    );
    const obj = JSON.parse(textDecoder.decode(plainBuf));
    return typeof obj?.note === "string" ? obj.note : "";
  } catch {
    return null;
  }
}

function secureRandomInt(max) {
  if (max <= 0) throw new Error("max must be positive");
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

/**
 * Generates a uniformly random derangement so nobody gets themselves.
 */
function randomDerangement(members) {
  const n = members.length;
  if (n < 2) throw new Error("Need at least 2 cousins to shuffle.");
  const pool = members.slice();
  for (let attempt = 0; attempt < 500; attempt++) {
    for (let i = n - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      const tmp = pool[i];
      pool[i] = pool[j];
      pool[j] = tmp;
    }
    if (pool.every((m, idx) => m.id !== members[idx].id)) {
      return pool;
    }
  }
  throw new Error("Could not generate a valid shuffle. Please try again.");
}

export async function computeCommitmentHash(envelopes) {
  const sortedPairs = Object.keys(envelopes)
    .sort()
    .map((k) => [k, envelopes[k]]);
  const canonical = JSON.stringify(sortedPairs);
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(canonical));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Zero-knowledge reshuffle: assigns every cousin a fresh Chris Child (nobody
 * gets themselves), hybrid-encrypts each assignment with ONLY that cousin's
 * RSA-OAEP public key, clears plaintext references immediately, and returns
 * the encrypted map + SHA-256 seal fingerprint.
 */
export async function createSealedReshuffle(members) {
  assertCryptoAvailable();
  const recipients = randomDerangement(members);
  const sealedAssignments = {};

  for (let i = 0; i < members.length; i++) {
    const mom = members[i];
    const child = recipients[i];
    if (!mom.publicKey) {
      throw new Error(`${mom.name} hasn't set up a 4-digit PIN yet.`);
    }
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(12)));
    sealedAssignments[mom.id] = await encryptForPublicKey(mom.publicKey, {
      childId: child.id,
      childName: child.name,
      nonce,
    });
  }

  // Scrub local plaintext array immediately
  recipients.length = 0;

  const commitmentHash = await computeCommitmentHash(sealedAssignments);
  return { sealedAssignments, commitmentHash };
}

export function formatShortFingerprint(hexHash) {
  if (!hexHash || typeof hexHash !== "string") return "";
  const upper = hexHash.slice(0, 12).toUpperCase();
  return `${upper.slice(0, 4)}-${upper.slice(4, 8)}-${upper.slice(8, 12)}`;
}
