(() => {
  "use strict";

  const CHANNEL = "dev.keyref.passkey.v1";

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

  const activeRequests = new Set();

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

  function isBase64URL(s) {
    return typeof s === "string" && s.length > 0 && /^[A-Za-z0-9_-]+$/.test(s);
  }

  // Public response contract exposed to the page: ok, fallback, error,
  // credential. Internal host fields (ref, reason, op) never cross the world
  // boundary.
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

  function reply(requestId, response) {
    const targetOrigin =
      window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : null;
    if (!targetOrigin) {
      return;
    }
    window.postMessage(
      {
        channel: CHANNEL,
        type: "response",
        requestId,
        response: publicResponse(response),
      },
      targetOrigin
    );
  }

  function forwardCancel(requestId) {
    try {
      chrome.runtime.sendMessage(
        { type: "keyref-passkey-cancel", requestId },
        () => void chrome.runtime.lastError
      );
    } catch {
      // The service worker may already be gone during page teardown.
    }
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

  function sanitizePublicPayload(raw) {
    if (!isPlainObject(raw)) {
      return null;
    }
    if (raw.op === "get") {
      if (!hasOnlyKeys(raw, GET_ALLOWED_KEYS)) {
        return null;
      }
      if (!isBase64URL(raw.challenge)) {
        return null;
      }
      const out = { op: "get", challenge: raw.challenge };
      if (raw.rpId !== undefined) {
        if (typeof raw.rpId !== "string" || raw.rpId.length > 253) {
          return null;
        }
        if (raw.rpId !== "") {
          out.rpId = raw.rpId;
        }
      }
      if (raw.allowCredentials !== undefined) {
        const ids = sanitizeCredentialIDs(raw.allowCredentials);
        if (!ids) {
          return null;
        }
        if (ids.length > 0) {
          out.allowCredentials = ids;
        }
      }
      return out;
    }

    if (raw.op === "create") {
      if (!hasOnlyKeys(raw, CREATE_ALLOWED_KEYS)) {
        return null;
      }
      if (!isBase64URL(raw.challenge)) {
        return null;
      }
      const out = { op: "create", challenge: raw.challenge };
      if (raw.rpId !== undefined) {
        if (typeof raw.rpId !== "string" || raw.rpId.length > 253) {
          return null;
        }
        if (raw.rpId !== "") {
          out.rpId = raw.rpId;
        }
      }
      if (raw.rpName !== undefined) {
        if (typeof raw.rpName !== "string") {
          return null;
        }
        if (raw.rpName !== "") {
          out.rpName = raw.rpName;
        }
      }
      if (raw.algs !== undefined) {
        if (!Array.isArray(raw.algs) || raw.algs.length > 32) {
          return null;
        }
        const algs = [];
        for (const alg of raw.algs) {
          if (!Number.isInteger(alg)) {
            return null;
          }
          algs.push(alg);
        }
        out.algs = algs;
      }
      if (raw.excludeCredentials !== undefined) {
        const ids = sanitizeCredentialIDs(raw.excludeCredentials);
        if (!ids) {
          return null;
        }
        if (ids.length > 0) {
          out.excludeCredentials = ids;
        }
      }
      if (raw.user !== undefined) {
        if (!isPlainObject(raw.user) || !hasOnlyKeys(raw.user, USER_ALLOWED_KEYS)) {
          return null;
        }
        const user = {};
        if (raw.user.id !== undefined) {
          if (!isBase64URL(raw.user.id)) {
            return null;
          }
          user.id = raw.user.id;
        }
        if (raw.user.name !== undefined) {
          if (typeof raw.user.name !== "string") {
            return null;
          }
          user.name = raw.user.name;
        }
        if (raw.user.displayName !== undefined) {
          if (typeof raw.user.displayName !== "string") {
            return null;
          }
          user.displayName = raw.user.displayName;
        }
        out.user = user;
      }
      return out;
    }

    return null;
  }

  window.addEventListener("pagehide", () => {
    for (const requestId of activeRequests) {
      forwardCancel(requestId);
    }
    activeRequests.clear();
  });

  window.addEventListener("message", (event) => {
    if (event.source !== window) {
      return;
    }
    if (!window.location.origin || window.location.origin === "null") {
      return;
    }
    if (event.origin !== window.location.origin) {
      return;
    }
    const msg = event.data;
    if (
      !isPlainObject(msg) ||
      msg.channel !== CHANNEL ||
      typeof msg.requestId !== "string" ||
      msg.requestId.length === 0 ||
      msg.requestId.length > 128
    ) {
      return;
    }
    if (msg.type === "cancel") {
      if (activeRequests.delete(msg.requestId)) {
        forwardCancel(msg.requestId);
      }
      return;
    }
    if (msg.type !== "request") {
      return;
    }

    // Only forward strict public fields; reject spoofed origin/clientDataJSON/crossOrigin.
    const sanitized = sanitizePublicPayload(msg.payload);
    if (!sanitized) {
      reply(msg.requestId, {
        ok: false,
        fallback: true,
      });
      return;
    }

    const requestId = msg.requestId;
    activeRequests.add(requestId);
    try {
      chrome.runtime.sendMessage(
        { type: "keyref-passkey-request", requestId, payload: sanitized },
        (response) => {
          activeRequests.delete(requestId);
          if (chrome.runtime.lastError || !isPlainObject(response)) {
            reply(requestId, {
              ok: false,
              fallback: true,
            });
            return;
          }
          reply(requestId, response);
        }
      );
    } catch {
      activeRequests.delete(requestId);
      reply(requestId, {
        ok: false,
        fallback: true,
      });
    }
  });
})();
