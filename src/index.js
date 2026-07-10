const ALLOWED_ORIGIN = "https://2026itprgm.parin.asia";
const PBKDF2_ITERATIONS = 100000;
const MAX_BODY_LEN = 10000;
const MIN_PASSWORD_LEN = 4;

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function errorResponse(code, message, status) {
  return jsonResponse({ error: { code, message } }, status);
}

// ---------- encoding helpers ----------

function bufToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64ToBuf(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function bufToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualHex(a, b) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return result === 0;
}

// ---------- SHA3-512 (Keccak) ----------
// Web Crypto's SubtleCrypto does not implement SHA-3, so it is implemented
// here in pure JS (BigInt) per FIPS 202, used only for password hashing.

const KECCAK_ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const MASK64 = (1n << 64n) - 1n;

function rotl64(x, n) {
  n %= 64n;
  if (n === 0n) return x & MASK64;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakTheta(A) {
  const C = new Array(5);
  for (let x = 0; x < 5; x++) C[x] = A[x] ^ A[x + 5] ^ A[x + 10] ^ A[x + 15] ^ A[x + 20];
  const D = new Array(5);
  for (let x = 0; x < 5; x++) D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1n);
  for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) A[x + 5 * y] ^= D[x];
}

function keccakRhoPi(A) {
  let x = 1, y = 0;
  let current = A[x + 5 * y];
  for (let t = 0; t < 24; t++) {
    const nx = y, ny = (2 * x + 3 * y) % 5;
    x = nx; y = ny;
    const idx = x + 5 * y;
    const tmp = A[idx];
    const offset = BigInt(((t + 1) * (t + 2)) / 2 % 64);
    A[idx] = rotl64(current, offset);
    current = tmp;
  }
}

function keccakChi(A) {
  for (let y = 0; y < 5; y++) {
    const row = [A[5 * y], A[1 + 5 * y], A[2 + 5 * y], A[3 + 5 * y], A[4 + 5 * y]];
    for (let x = 0; x < 5; x++) {
      A[x + 5 * y] = (row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])) & MASK64;
    }
  }
}

function keccakF1600(A) {
  for (let round = 0; round < 24; round++) {
    keccakTheta(A);
    keccakRhoPi(A);
    keccakChi(A);
    A[0] ^= KECCAK_ROUND_CONSTANTS[round];
  }
}

function sha3_512(messageBytes) {
  const rateBytes = 72; // (1600 - 2*512) / 8
  const outputBytes = 64;
  const state = new Array(25).fill(0n);

  const padLen = rateBytes - (messageBytes.length % rateBytes);
  const padded = new Uint8Array(messageBytes.length + padLen);
  padded.set(messageBytes);
  padded[messageBytes.length] = 0x06;
  padded[padded.length - 1] |= 0x80;

  for (let offset = 0; offset < padded.length; offset += rateBytes) {
    for (let i = 0; i < rateBytes / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) lane |= BigInt(padded[offset + i * 8 + b]) << BigInt(8 * b);
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const output = new Uint8Array(outputBytes);
  let outPos = 0;
  while (outPos < outputBytes) {
    for (let i = 0; i < rateBytes / 8 && outPos < outputBytes; i++) {
      let lane = state[i];
      for (let b = 0; b < 8 && outPos < outputBytes; b++) {
        output[outPos++] = Number((lane >> BigInt(8 * b)) & 0xffn);
      }
    }
    if (outPos < outputBytes) keccakF1600(state);
  }
  return output;
}

function hashPassword(password) {
  const bytes = new TextEncoder().encode(password);
  return bufToHex(sha3_512(bytes));
}

// ---------- AES-256-GCM (Web Crypto) ----------

async function deriveAesKey(password, saltBytes) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptBody(password, plaintext) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    encryptedBody: bufToBase64(ciphertext),
    iv: bufToBase64(iv),
    salt: bufToBase64(salt),
  };
}

async function decryptBody(password, saltB64, ivB64, encryptedBodyB64) {
  const salt = new Uint8Array(base64ToBuf(saltB64));
  const iv = new Uint8Array(base64ToBuf(ivB64));
  const key = await deriveAesKey(password, salt);
  const plaintextBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    base64ToBuf(encryptedBodyB64)
  );
  return new TextDecoder().decode(plaintextBuf);
}

// ---------- handlers ----------

async function handleCreatePost(request, env) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return errorResponse("INVALID_JSON", "Request body must be valid JSON.", 400);
  }

  const { body, password } = payload || {};
  if (typeof body !== "string" || body.length === 0 || body.length > MAX_BODY_LEN) {
    return errorResponse("INVALID_BODY", `body must be a non-empty string up to ${MAX_BODY_LEN} characters.`, 400);
  }
  if (typeof password !== "string" || password.length < MIN_PASSWORD_LEN) {
    return errorResponse("INVALID_PASSWORD", `password must be a string of at least ${MIN_PASSWORD_LEN} characters.`, 400);
  }

  const id = crypto.randomUUID();
  const createdAt = Date.now();
  const { encryptedBody, iv, salt } = await encryptBody(password, body);
  const passwordHash = hashPassword(password);

  await env.DB.prepare(
    `INSERT INTO posts (id, encrypted_body, iv, salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(id, encryptedBody, iv, salt, passwordHash, createdAt)
    .run();

  return jsonResponse({ id, created_at: createdAt }, 201);
}

async function handleVerifyPost(request, env, id) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return errorResponse("INVALID_JSON", "Request body must be valid JSON.", 400);
  }

  const { password } = payload || {};
  if (typeof password !== "string" || password.length === 0) {
    return errorResponse("INVALID_PASSWORD", "password is required.", 400);
  }

  const row = await env.DB.prepare(
    `SELECT id, encrypted_body, iv, salt, password_hash, created_at FROM posts WHERE id = ?`
  )
    .bind(id)
    .first();

  if (!row) return errorResponse("NOT_FOUND", "Post not found.", 404);

  const candidateHash = hashPassword(password);
  if (!timingSafeEqualHex(candidateHash, row.password_hash)) {
    return errorResponse("INVALID_PASSWORD", "Incorrect password.", 401);
  }

  let body;
  try {
    body = await decryptBody(password, row.salt, row.iv, row.encrypted_body);
  } catch {
    return errorResponse("DECRYPTION_FAILED", "Failed to decrypt post body.", 401);
  }

  return jsonResponse({ id: row.id, body, created_at: row.created_at });
}

async function handleDeletePost(request, env, id) {
  let payload;
  try {
    payload = await request.json();
  } catch {
    return errorResponse("INVALID_JSON", "Request body must be valid JSON.", 400);
  }

  const { password } = payload || {};
  if (typeof password !== "string" || password.length === 0) {
    return errorResponse("INVALID_PASSWORD", "password is required.", 400);
  }

  const row = await env.DB.prepare(`SELECT password_hash FROM posts WHERE id = ?`).bind(id).first();
  if (!row) return errorResponse("NOT_FOUND", "Post not found.", 404);

  const candidateHash = hashPassword(password);
  if (!timingSafeEqualHex(candidateHash, row.password_hash)) {
    return errorResponse("INVALID_PASSWORD", "Incorrect password.", 401);
  }

  await env.DB.prepare(`DELETE FROM posts WHERE id = ?`).bind(id).run();

  return jsonResponse({ success: true, id });
}

// ---------- router ----------

const VERIFY_ROUTE = /^\/api\/posts\/([^/]+)\/verify$/;
const POST_ID_ROUTE = /^\/api\/posts\/([^/]+)$/;

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (request.method === "POST" && pathname === "/api/posts") {
        return await handleCreatePost(request, env);
      }

      const verifyMatch = pathname.match(VERIFY_ROUTE);
      if (request.method === "POST" && verifyMatch) {
        return await handleVerifyPost(request, env, verifyMatch[1]);
      }

      const idMatch = pathname.match(POST_ID_ROUTE);
      if (request.method === "DELETE" && idMatch) {
        return await handleDeletePost(request, env, idMatch[1]);
      }

      return errorResponse("NOT_FOUND", "Route not found.", 404);
    } catch (err) {
      return errorResponse("INTERNAL_ERROR", "An unexpected error occurred.", 500);
    }
  },
};
