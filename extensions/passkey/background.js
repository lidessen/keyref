const HOST_NAME = "dev.keyref.passkey";

const CREATE_ALLOWED_KEYS = new Set([
  "op",
  "rpId",
  "rpName",
  "challenge",
  "algs",
  "user",
]);

const GET_ALLOWED_KEYS = new Set([
  "op",
  "rpId",
  "challenge",
  "allowCredentials",
]);

const USER_ALLOWED_KEYS = new Set(["id", "name", "displayName"]);

function fallback(reason) {
  return { ok: false, fallback: true, reason };
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function hasOnlyKeys(obj, allowed) {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      return false;
    }
  }
  return true;
}

function normalizeSenderOrigin(origin) {
  if (typeof origin !== "string" || origin === "" || origin === "null") {
    return null;
  }
  let u;
  try {
    u = new URL(origin);
  } catch {
    return null;
  }
  if (u.username || u.password || u.pathname !== "/" || u.search || u.hash) {
    return null;
  }
  if (u.protocol === "https:") {
    return u.origin;
  }
  if (u.protocol === "http:" && u.hostname === "localhost") {
    return u.origin;
  }
  return null;
}

function isBase64URL(s) {
  return typeof s === "string" && s.length > 0 && /^[A-Za-z0-9_-]+$/.test(s);
}

function buildNativeRequest(payload, senderOrigin) {
  if (!isPlainObject(payload)) {
    return null;
  }
  if (payload.op === "get") {
    if (!hasOnlyKeys(payload, GET_ALLOWED_KEYS)) {
      return null;
    }
    if (!isBase64URL(payload.challenge)) {
      return null;
    }
    const req = {
      op: "get",
      origin: senderOrigin,
      crossOrigin: false,
      challenge: payload.challenge,
    };
    if (payload.rpId !== undefined) {
      if (typeof payload.rpId !== "string" || payload.rpId.length > 253) {
        return null;
      }
      if (payload.rpId !== "") {
        req.rpId = payload.rpId;
      }
    }
    if (payload.allowCredentials !== undefined) {
      if (!Array.isArray(payload.allowCredentials) || payload.allowCredentials.length > 128) {
        return null;
      }
      const ids = [];
      for (const id of payload.allowCredentials) {
        if (!isBase64URL(id)) {
          return null;
        }
        ids.push(id);
      }
      if (ids.length > 0) {
        req.allowCredentials = ids;
      }
    }
    return req;
  }

  if (payload.op === "create") {
    if (!hasOnlyKeys(payload, CREATE_ALLOWED_KEYS)) {
      return null;
    }
    if (!isBase64URL(payload.challenge)) {
      return null;
    }
    const req = {
      op: "create",
      origin: senderOrigin,
      crossOrigin: false,
      challenge: payload.challenge,
    };
    if (payload.rpId !== undefined) {
      if (typeof payload.rpId !== "string" || payload.rpId.length > 253) {
        return null;
      }
      if (payload.rpId !== "") {
        req.rpId = payload.rpId;
      }
    }
    if (payload.rpName !== undefined) {
      if (typeof payload.rpName !== "string") {
        return null;
      }
      if (payload.rpName !== "") {
        req.rpName = payload.rpName;
      }
    }
    if (payload.algs !== undefined) {
      if (!Array.isArray(payload.algs) || payload.algs.length > 32) {
        return null;
      }
      const algs = [];
      for (const alg of payload.algs) {
        if (!Number.isInteger(alg)) {
          return null;
        }
        algs.push(alg);
      }
      req.algs = algs;
    }
    if (payload.user !== undefined) {
      if (!isPlainObject(payload.user) || !hasOnlyKeys(payload.user, USER_ALLOWED_KEYS)) {
        return null;
      }
      const user = {};
      if (payload.user.id !== undefined) {
        if (!isBase64URL(payload.user.id)) {
          return null;
        }
        user.id = payload.user.id;
      }
      if (payload.user.name !== undefined) {
        if (typeof payload.user.name !== "string") {
          return null;
        }
        user.name = payload.user.name;
      }
      if (payload.user.displayName !== undefined) {
        if (typeof payload.user.displayName !== "string") {
          return null;
        }
        user.displayName = payload.user.displayName;
      }
      req.user = user;
    }
    return req;
  }

  return null;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isPlainObject(message) || message.type !== "keyref-passkey-request") {
    return false;
  }
  // Strictly enforce sender identity and top-level frame only.
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse(fallback("invalid_sender"));
    return false;
  }
  if (!sender.tab || typeof sender.tab.id !== "number") {
    sendResponse(fallback("invalid_sender"));
    return false;
  }
  if (sender.frameId !== 0) {
    sendResponse(fallback("not_top_frame"));
    return false;
  }

  // Inject the browser-verified, unforgeable sender.origin; never accept a page origin.
  const senderOrigin = normalizeSenderOrigin(sender.origin);
  if (!senderOrigin) {
    sendResponse(fallback("invalid_origin"));
    return false;
  }

  const nativeReq = buildNativeRequest(message.payload, senderOrigin);
  if (!nativeReq) {
    sendResponse(fallback("invalid_request"));
    return false;
  }

  try {
    chrome.runtime.sendNativeMessage(HOST_NAME, nativeReq, (response) => {
      if (chrome.runtime.lastError || !isPlainObject(response)) {
        sendResponse(fallback("host_unavailable"));
        return;
      }
      sendResponse(response);
    });
  } catch {
    sendResponse(fallback("host_unavailable"));
    return false;
  }
  return true;
});
