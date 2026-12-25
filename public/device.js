/**
 * Device-local helpers for:
 *  1. Profile photo resizing/compression (160x160 square JPEG data URL)
 *  2. Phone Fingerprint / Face ID unlock via WebAuthn Platform Authenticator
 *
 * Security notes:
 *  - Plaintext 4-digit PINs are NEVER stored in localStorage or IndexedDB.
 *  - When biometrics are enabled, the PIN is encrypted with AES-256-GCM using
 *    either the hardware WebAuthn PRF secret (when supported by the phone) or a
 *    non-extractable CryptoKey stored in IndexedDB, and is only released after a
 *    successful platform biometric verification (`userVerification: "required"`).
 */

const IDB_NAME = "chrismom-device-v1";
const IDB_STORE = "biometrics";
const AVATAR_SIZE = 160;
const AVATAR_QUALITY = 0.78;
const MAX_AVATAR_DATA_URL = 60_000;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i++) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function recordKey(roomId, memberId) {
  return `${roomId}:${memberId}`;
}

// ---------------------------------------------------------------------------
// Avatar Photo Compression
// ---------------------------------------------------------------------------

export function resizeAvatarFile(file) {
  return new Promise((resolve, reject) => {
    if (!file || !file.type || !file.type.startsWith("image/")) {
      return reject(new Error("Please pick an image file (JPG, PNG, or WebP)."));
    }
    if (file.size > 15 * 1024 * 1024) {
      return reject(new Error("Image is too large (max 15 MB)."));
    }

    const reader = new FileReader();
    reader.onerror = () => reject(new Error("Could not read that photo."));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("Could not load that image format. Try JPG or PNG."));
      img.onload = () => {
        try {
          const canvas = document.createElement("canvas");
          canvas.width = AVATAR_SIZE;
          canvas.height = AVATAR_SIZE;
          const ctx = canvas.getContext("2d");
          if (!ctx) return reject(new Error("Browser canvas unavailable."));

          // Center-crop to square so portrait/landscape photos look balanced
          const w = img.naturalWidth || img.width;
          const h = img.naturalHeight || img.height;
          const side = Math.min(w, h);
          const sx = (w - side) / 2;
          const sy = (h - side) / 2;

          ctx.fillStyle = "#f3ecde";
          ctx.fillRect(0, 0, AVATAR_SIZE, AVATAR_SIZE);
          ctx.drawImage(img, sx, sy, side, side, 0, 0, AVATAR_SIZE, AVATAR_SIZE);

          let dataUrl = canvas.toDataURL("image/jpeg", AVATAR_QUALITY);
          if (dataUrl.length > MAX_AVATAR_DATA_URL) {
            dataUrl = canvas.toDataURL("image/jpeg", 0.58);
          }
          if (dataUrl.length > MAX_AVATAR_DATA_URL) {
            return reject(new Error("Photo is still too large after resizing. Try another pic."));
          }
          resolve(dataUrl);
        } catch (err) {
          reject(err instanceof Error ? err : new Error("Could not process photo."));
        }
      };
      img.src = String(reader.result || "");
    };
    reader.readAsDataURL(file);
  });
}

// ---------------------------------------------------------------------------
// IndexedDB Storage for Biometric Envelopes
// ---------------------------------------------------------------------------

function openIdb() {
  return new Promise((resolve, reject) => {
    if (!globalThis.indexedDB) {
      return reject(new Error("Secure local storage is unavailable on this browser."));
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Could not open device storage."));
  });
}

async function idbGet(key) {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readonly");
    const req = tx.objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

async function idbPut(key, value) {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    tx.objectStore(IDB_STORE).put(value, key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

async function idbDelete(key) {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    tx.objectStore(IDB_STORE).delete(key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error);
    };
  });
}

// ---------------------------------------------------------------------------
// AES-GCM helpers for PIN encryption on-device
// ---------------------------------------------------------------------------

async function derivePrfAesKey(prfBytes) {
  const hkdf = await crypto.subtle.importKey("raw", prfBytes, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: textEncoder.encode("chrismom-bio-prf-v1"),
    },
    hkdf,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptPin(aesKey, pin) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    textEncoder.encode(String(pin))
  );
  return {
    ivB64: bytesToBase64(iv),
    cipherB64: bytesToBase64(new Uint8Array(cipher)),
  };
}

async function decryptPin(aesKey, ivB64, cipherB64) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(ivB64) },
    aesKey,
    base64ToBytes(cipherB64)
  );
  return textDecoder.decode(plain);
}

// ---------------------------------------------------------------------------
// WebAuthn Platform Authenticator (Fingerprint / Face ID)
// ---------------------------------------------------------------------------

export async function isBiometricAvailable() {
  try {
    if (!globalThis.isSecureContext) return false;
    if (!globalThis.PublicKeyCredential || !navigator.credentials) return false;
    if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== "function") {
      return false;
    }
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

export async function hasBiometricForMember(roomId, memberId) {
  try {
    const rec = await idbGet(recordKey(roomId, memberId));
    return Boolean(rec && rec.credIdB64 && rec.cipherB64);
  } catch {
    return false;
  }
}

export async function disableBiometricForMember(roomId, memberId) {
  try {
    await idbDelete(recordKey(roomId, memberId));
  } catch {
    // ignore
  }
}

export async function enableBiometricForMember({ roomId, memberId, memberName, pin }) {
  const supported = await isBiometricAvailable();
  if (!supported) {
    throw new Error("Fingerprint / Face ID isn't available on this device or browser.");
  }

  const userIdBytes = crypto.getRandomValues(new Uint8Array(16));
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));

  let credential;
  try {
    credential = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: "Chris Mom & Chris Child", id: window.location.hostname },
        user: {
          id: userIdBytes,
          name: `${memberName}-${roomId.slice(0, 6)}`,
          displayName: memberName,
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256
          { type: "public-key", alg: -257 }, // RS256
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          userVerification: "required",
          residentKey: "preferred",
        },
        timeout: 60_000,
        attestation: "none",
        extensions: {
          prf: {
            eval: { first: prfSalt },
          },
        },
      },
    });
  } catch (err) {
    if (err && err.name === "NotAllowedError") {
      throw new Error("Fingerprint / Face ID setup was cancelled.");
    }
    throw new Error("Could not set up Fingerprint / Face ID on this device.");
  }

  if (!credential || !credential.rawId) {
    throw new Error("Could not register your device passkey.");
  }

  const credIdB64 = bytesToBase64(new Uint8Array(credential.rawId));
  const ext = typeof credential.getClientExtensionResults === "function"
    ? credential.getClientExtensionResults()
    : {};

  // Prefer hardware PRF secret if supported; otherwise use a non-extractable IndexedDB key
  let prfFirst = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;
  if (!prfFirst && ext?.prf?.enabled) {
    try {
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          allowCredentials: [{ type: "public-key", id: new Uint8Array(credential.rawId) }],
          userVerification: "required",
          timeout: 60_000,
          extensions: { prf: { eval: { first: prfSalt } } },
        },
      });
      const aExt = assertion?.getClientExtensionResults?.() || {};
      if (aExt?.prf?.results?.first) {
        prfFirst = new Uint8Array(aExt.prf.results.first);
      }
    } catch {
      prfFirst = null;
    }
  }

  let record;
  if (prfFirst && prfFirst.length >= 16) {
    const aesKey = await derivePrfAesKey(prfFirst);
    const enc = await encryptPin(aesKey, pin);
    record = {
      mode: "prf",
      credIdB64,
      prfSaltB64: bytesToBase64(prfSalt),
      ivB64: enc.ivB64,
      cipherB64: enc.cipherB64,
    };
  } else {
    const deviceKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false, // Non-extractable
      ["encrypt", "decrypt"]
    );
    const enc = await encryptPin(deviceKey, pin);
    record = {
      mode: "device-key",
      credIdB64,
      deviceKey,
      ivB64: enc.ivB64,
      cipherB64: enc.cipherB64,
    };
  }

  await idbPut(recordKey(roomId, memberId), record);
  return true;
}

export async function unlockPinWithBiometric(roomId, memberId) {
  const rec = await idbGet(recordKey(roomId, memberId));
  if (!rec || !rec.credIdB64) {
    throw new Error("Biometric unlock isn't set up on this phone yet. Use your 4-digit PIN.");
  }

  const publicKeyOpts = {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials: [{ type: "public-key", id: base64ToBytes(rec.credIdB64) }],
    userVerification: "required",
    timeout: 60_000,
  };
  if (rec.mode === "prf" && rec.prfSaltB64) {
    publicKeyOpts.extensions = { prf: { eval: { first: base64ToBytes(rec.prfSaltB64) } } };
  }

  let assertion;
  try {
    assertion = await navigator.credentials.get({ publicKey: publicKeyOpts });
  } catch (err) {
    if (err && err.name === "NotAllowedError") {
      throw new Error("Fingerprint / Face ID was cancelled. You can use your 4-digit PIN.");
    }
    throw new Error("Biometric verification failed. Please use your 4-digit PIN.");
  }

  if (!assertion) {
    throw new Error("Biometric verification did not complete.");
  }

  if (rec.mode === "prf") {
    const ext = assertion.getClientExtensionResults?.() || {};
    const prfBytes = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;
    if (!prfBytes) {
      throw new Error("Phone didn't return biometric key. Please enter your 4-digit PIN.");
    }
    const aesKey = await derivePrfAesKey(prfBytes);
    return decryptPin(aesKey, rec.ivB64, rec.cipherB64);
  }

  if (!rec.deviceKey) {
    throw new Error("Saved device key missing. Please log in with your 4-digit PIN.");
  }
  return decryptPin(rec.deviceKey, rec.ivB64, rec.cipherB64);
}

