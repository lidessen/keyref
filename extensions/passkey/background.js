const HOST_NAME = "dev.keyref.passkey";

const CREATE_ALLOWED_KEYS = new Set([
  "op",
  "rpId",
  "rpName",
  "challenge",
  "algs",
  "excludeCredentials",
  "user",
]);

const GET_ALLOWED_KEYS = new Set([
  "op",
  "rpId",
  "challenge",
  "allowCredentials",
]);

const USER_ALLOWED_KEYS = new Set(["id", "name", "displayName"]);

// Active per-ceremony native messaging ports, keyed by tab id and request id.
const activePorts = new Map();

function portKey(tabId, requestId) {
  return String(tabId) + ":" + requestId;
}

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

// Public response contract exposed to the page: only ok, fallback, error and
// credential. Internal host fields (ref, reason, op) are stripped here too.
function publicResponse(raw) {
  const resp = isPlainObject(raw) ? raw : {};
  const out = {
    ok: resp.ok === true,
    fallback: resp.fallback === true,
  };
  if (typeof resp.error === "string" && resp.error !== "") {
    out.error = resp.error;
  }
  if (resp.ok === true && isPlainObject(resp.credential)) {
    out.credential = resp.credential;
  }
  return out;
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

function sanitizeCredentialIDs(rawIDs) {
  if (!Array.isArray(rawIDs) || rawIDs.length > 128) {
    return null;
  }
  const ids = [];
  for (const id of rawIDs) {
    if (!isBase64URL(id)) {
      return null;
    }
    ids.push(id);
  }
  return ids;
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
      const ids = sanitizeCredentialIDs(payload.allowCredentials);
      if (!ids) {
        return null;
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
    if (payload.excludeCredentials !== undefined) {
      const ids = sanitizeCredentialIDs(payload.excludeCredentials);
      if (!ids) {
        return null;
      }
      if (ids.length > 0) {
        req.excludeCredentials = ids;
      }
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

function disconnectPort(entry) {
  try {
    entry.port.disconnect();
  } catch {
    // Already disconnected.
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  for (const [key, entry] of activePorts) {
    if (entry.tabId === tabId) {
      activePorts.delete(key);
      entry.settled = true;
      disconnectPort(entry);
    }
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isPlainObject(message)) {
    return false;
  }
  const isRequest = message.type === "keyref-passkey-request";
  const isCancel = message.type === "keyref-passkey-cancel";
  if (!isRequest && !isCancel) {
    return false;
  }
  // Strictly enforce sender identity and top-level frame only.
  if (!sender || sender.id !== chrome.runtime.id) {
    if (isRequest) sendResponse(publicResponse(fallback("invalid_sender")));
    return false;
  }
  if (!sender.tab || typeof sender.tab.id !== "number") {
    if (isRequest) sendResponse(publicResponse(fallback("invalid_sender")));
    return false;
  }
  if (sender.frameId !== 0) {
    if (isRequest) sendResponse(publicResponse(fallback("not_top_frame")));
    return false;
  }
  if (
    typeof message.requestId !== "string" ||
    message.requestId.length === 0 ||
    message.requestId.length > 128
  ) {
    if (isRequest) sendResponse(publicResponse(fallback("invalid_request")));
    return false;
  }
  const key = portKey(sender.tab.id, message.requestId);

  if (isCancel) {
    const entry = activePorts.get(key);
    if (entry) {
      activePorts.delete(key);
      entry.settled = true;
      disconnectPort(entry);
      try {
        entry.sendResponse(publicResponse(fallback("cancelled")));
      } catch {
        // The page may already be gone.
      }
    }
    return false;
  }

  // Reject duplicate in-flight request IDs before creating a native port so
  // every active port remains uniquely tracked and guaranteed to disconnect.
  if (activePorts.has(key)) {
    sendResponse(publicResponse(fallback("duplicate_request")));
    return false;
  }

  // Inject the browser-verified, unforgeable sender.origin; never accept a page origin.
  const senderOrigin = normalizeSenderOrigin(sender.origin);
  if (!senderOrigin) {
    sendResponse(publicResponse(fallback("invalid_origin")));
    return false;
  }

  const nativeReq = buildNativeRequest(message.payload, senderOrigin);
  if (!nativeReq) {
    sendResponse(publicResponse(fallback("invalid_request")));
    return false;
  }

  let port;
  try {
    // One short-lived native host process per ceremony: one request, one
    // response, immediate disconnect.
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch {
    sendResponse(publicResponse(fallback("host_unavailable")));
    return false;
  }

  const entry = {
    tabId: sender.tab.id,
    port,
    sendResponse,
    settled: false,
  };
  activePorts.set(key, entry);

  const finish = (response) => {
    if (entry.settled) {
      return;
    }
    entry.settled = true;
    activePorts.delete(key);
    disconnectPort(entry);
    try {
      sendResponse(publicResponse(response));
    } catch {
      // The page may already be gone.
    }
  };

  port.onMessage.addListener((response) => {
    if (!isPlainObject(response)) {
      finish(fallback("host_unavailable"));
      return;
    }
    finish(response);
  });
  port.onDisconnect.addListener(() => {
    if (!entry.settled) {
      finish(fallback("host_unavailable"));
    }
  });
  try {
    port.postMessage(nativeReq);
  } catch {
    finish(fallback("host_unavailable"));
  }
  return true;
});
