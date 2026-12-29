(() => {
  "use strict";

  const CHANNEL = "dev.keyref.passkey.v1";

  // Top-level frame only; cross-origin and nested iframes pass straight through.
  if (window !== window.top) {
    return;
  }
  if (typeof navigator === "undefined" || !navigator.credentials) {
    return;
  }
  if (typeof window.location?.origin !== "string" || window.location.origin === "null") {
    return;
  }

  // Capture existing methods first so fallback chains cleanly into native
  // WebAuthn or other password managers (e.g. Apple Passwords / 1Password).
  const proto =
    typeof CredentialsContainer !== "undefined" && CredentialsContainer.prototype
      ? CredentialsContainer.prototype
      : null;
  const origCreate =
    proto && typeof proto.create === "function"
      ? proto.create
      : navigator.credentials.create.bind(navigator.credentials);
  const origGet =
    proto && typeof proto.get === "function"
      ? proto.get
      : navigator.credentials.get.bind(navigator.credentials);
  const useProto = Boolean(
    proto && typeof proto.create === "function" && typeof proto.get === "function"
  );

  function callOrigCreate(ctx, options) {
    return useProto ? origCreate.call(ctx, options) : origCreate(options);
  }

  function callOrigGet(ctx, options) {
    return useProto ? origGet.call(ctx, options) : origGet(options);
  }

  function makeAbortError(signal) {
    if (signal && signal.reason !== undefined) {
      return signal.reason;
    }
    return new DOMException("The operation was aborted.", "AbortError");
  }

  function bufferSourceToBytes(buf) {
    if (buf instanceof ArrayBuffer) {
      return new Uint8Array(buf);
    }
    if (ArrayBuffer.isView(buf)) {
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    return null;
  }

  function bytesToBase64URL(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64URLToArrayBuffer(b64u) {
    if (
      typeof b64u !== "string" ||
      b64u.length === 0 ||
      b64u.length % 4 === 1 ||
      !/^[A-Za-z0-9_-]+$/.test(b64u)
    ) {
      throw new TypeError("invalid base64url string");
    }
    const padded =
      b64u.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - (b64u.length % 4)) % 4);
    let bin;
    try {
      bin = atob(padded);
    } catch {
      throw new TypeError("invalid base64url string");
    }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function shouldIntercept(options) {
    if (!options || typeof options !== "object") {
      return false;
    }
    if (!options.publicKey || typeof options.publicKey !== "object") {
      return false;
    }
    if (options.mediation === "conditional") {
      return false;
    }
    return true;
  }

  function buildCreatePayload(pk) {
    const challengeBytes = bufferSourceToBytes(pk.challenge);
    if (!challengeBytes || challengeBytes.length === 0) {
      return null;
    }
    const payload = {
      op: "create",
      challenge: bytesToBase64URL(challengeBytes),
    };
    if (pk.rp && typeof pk.rp === "object") {
      if (typeof pk.rp.id === "string" && pk.rp.id !== "") {
        payload.rpId = pk.rp.id;
      }
      if (typeof pk.rp.name === "string" && pk.rp.name !== "") {
        payload.rpName = pk.rp.name;
      }
    }
    if (Array.isArray(pk.pubKeyCredParams)) {
      const algs = [];
      for (const param of pk.pubKeyCredParams) {
        if (
          param &&
          typeof param === "object" &&
          param.type === "public-key" &&
          Number.isInteger(param.alg)
        ) {
          algs.push(param.alg);
        }
      }
      payload.algs = algs;
    }
    if (Array.isArray(pk.excludeCredentials) && pk.excludeCredentials.length > 0) {
      const ids = [];
      for (const desc of pk.excludeCredentials) {
        if (!desc || typeof desc !== "object") {
          continue;
        }
        const idBytes = bufferSourceToBytes(desc.id);
        if (idBytes && idBytes.length > 0) {
          ids.push(bytesToBase64URL(idBytes));
        }
      }
      if (ids.length > 0) {
        payload.excludeCredentials = ids;
      }
    }
    if (pk.user && typeof pk.user === "object") {
      const user = {};
      const userIDBytes = bufferSourceToBytes(pk.user.id);
      if (!userIDBytes || userIDBytes.length === 0) {
        return null;
      }
      user.id = bytesToBase64URL(userIDBytes);
      if (typeof pk.user.name === "string") {
        user.name = pk.user.name;
      }
      if (typeof pk.user.displayName === "string") {
        user.displayName = pk.user.displayName;
      }
      payload.user = user;
    }
    return payload;
  }

  function buildGetPayload(pk) {
    const challengeBytes = bufferSourceToBytes(pk.challenge);
    if (!challengeBytes || challengeBytes.length === 0) {
      return null;
    }
    const payload = {
      op: "get",
      challenge: bytesToBase64URL(challengeBytes),
    };
    if (typeof pk.rpId === "string" && pk.rpId !== "") {
      payload.rpId = pk.rpId;
    }
    if (Array.isArray(pk.allowCredentials) && pk.allowCredentials.length > 0) {
      const ids = [];
      for (const desc of pk.allowCredentials) {
        if (!desc || typeof desc !== "object") {
          continue;
        }
        const idBytes = bufferSourceToBytes(desc.id);
        if (idBytes && idBytes.length > 0) {
          ids.push(bytesToBase64URL(idBytes));
        }
      }
      if (ids.length > 0) {
        payload.allowCredentials = ids;
      }
    }
    return payload;
  }

  function prototypeOr(ctor, fallback) {
    return typeof ctor === "function" && ctor.prototype ? ctor.prototype : fallback;
  }

  function withPrototype(proto, properties) {
    const obj = Object.create(proto && typeof proto === "object" ? proto : Object.prototype);
    for (const [key, value] of Object.entries(properties)) {
      Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return obj;
  }

  function buildAttestationCredential(cred) {
    const rawId = base64URLToArrayBuffer(cred.rawId);
    const clientDataJSON = base64URLToArrayBuffer(cred.response.clientDataJSON);
    const attestationObject = base64URLToArrayBuffer(cred.response.attestationObject);
    const authenticatorData = cred.response.authenticatorData
      ? base64URLToArrayBuffer(cred.response.authenticatorData)
      : new ArrayBuffer(0);
    const publicKey = cred.response.publicKey
      ? base64URLToArrayBuffer(cred.response.publicKey)
      : null;
    const publicKeyAlgorithm = Number.isInteger(cred.response.publicKeyAlgorithm)
      ? cred.response.publicKeyAlgorithm
      : -7;
    const transports = Array.isArray(cred.response.transports)
      ? cred.response.transports.slice()
      : ["internal"];
    const attachment = cred.authenticatorAttachment || "platform";

    const responseProto = prototypeOr(
      typeof AuthenticatorAttestationResponse !== "undefined"
        ? AuthenticatorAttestationResponse
        : null,
      prototypeOr(typeof AuthenticatorResponse !== "undefined" ? AuthenticatorResponse : null, Object.prototype)
    );
    const response = withPrototype(responseProto, {
      clientDataJSON,
      attestationObject,
      getAuthenticatorData() {
        return authenticatorData.slice(0);
      },
      getPublicKey() {
        return publicKey ? publicKey.slice(0) : null;
      },
      getPublicKeyAlgorithm() {
        return publicKeyAlgorithm;
      },
      getTransports() {
        return transports.slice();
      },
      toJSON() {
        const jsonResp = {
          clientDataJSON: cred.response.clientDataJSON,
          attestationObject: cred.response.attestationObject,
          transports: transports.slice(),
        };
        if (cred.response.authenticatorData) {
          jsonResp.authenticatorData = cred.response.authenticatorData;
        }
        if (cred.response.publicKey) {
          jsonResp.publicKey = cred.response.publicKey;
        }
        if (Number.isInteger(cred.response.publicKeyAlgorithm)) {
          jsonResp.publicKeyAlgorithm = cred.response.publicKeyAlgorithm;
        }
        return jsonResp;
      },
    });
    Object.defineProperty(response, "toJSON", {
      value: response.toJSON,
      enumerable: false,
      writable: true,
      configurable: true,
    });

    const credentialProto = prototypeOr(
      typeof PublicKeyCredential !== "undefined" ? PublicKeyCredential : null,
      Object.prototype
    );
    const credential = withPrototype(credentialProto, {
      id: cred.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: attachment,
      response,
      getClientExtensionResults() {
        return {};
      },
    });
    Object.defineProperty(credential, "toJSON", {
      value() {
        return {
          id: cred.id,
          rawId: cred.rawId,
          type: "public-key",
          authenticatorAttachment: attachment,
          clientExtensionResults: {},
          response: response.toJSON(),
        };
      },
      enumerable: false,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(credential, "getClientExtensionResults", {
      value() {
        return {};
      },
      enumerable: false,
      writable: true,
      configurable: true,
    });
    return credential;
  }

  function buildAssertionCredential(cred) {
    const rawId = base64URLToArrayBuffer(cred.rawId);
    const clientDataJSON = base64URLToArrayBuffer(cred.response.clientDataJSON);
    const authenticatorData = base64URLToArrayBuffer(cred.response.authenticatorData);
    const signature = base64URLToArrayBuffer(cred.response.signature);
    const userHandle =
      typeof cred.response.userHandle === "string" && cred.response.userHandle !== ""
        ? base64URLToArrayBuffer(cred.response.userHandle)
        : null;
    const attachment = cred.authenticatorAttachment || "platform";

    const responseProto = prototypeOr(
      typeof AuthenticatorAssertionResponse !== "undefined"
        ? AuthenticatorAssertionResponse
        : null,
      prototypeOr(typeof AuthenticatorResponse !== "undefined" ? AuthenticatorResponse : null, Object.prototype)
    );
    const response = withPrototype(responseProto, {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    });

    const credentialProto = prototypeOr(
      typeof PublicKeyCredential !== "undefined" ? PublicKeyCredential : null,
      Object.prototype
    );
    const credential = withPrototype(credentialProto, {
      id: cred.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: attachment,
      response,
    });
    Object.defineProperty(credential, "getClientExtensionResults", {
      value() {
        return {};
      },
      enumerable: false,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(credential, "toJSON", {
      value() {
        const jsonResp = {
          clientDataJSON: cred.response.clientDataJSON,
          authenticatorData: cred.response.authenticatorData,
          signature: cred.response.signature,
        };
        if (userHandle !== null) {
          jsonResp.userHandle = cred.response.userHandle;
        }
        return {
          id: cred.id,
          rawId: cred.rawId,
          type: "public-key",
          authenticatorAttachment: attachment,
          clientExtensionResults: {},
          response: jsonResp,
        };
      },
      enumerable: false,
      writable: true,
      configurable: true,
    });
    Object.defineProperty(response, "toJSON", {
      value() {
        const jsonResp = {
          clientDataJSON: cred.response.clientDataJSON,
          authenticatorData: cred.response.authenticatorData,
          signature: cred.response.signature,
        };
        if (userHandle !== null) {
          jsonResp.userHandle = cred.response.userHandle;
        }
        return jsonResp;
      },
      enumerable: false,
      writable: true,
      configurable: true,
    });
    return credential;
  }

  // Fill WebAuthn L3 static helper methods only if missing on this runtime.
  if (typeof PublicKeyCredential !== "undefined") {
    if (typeof PublicKeyCredential.getClientCapabilities !== "function") {
      Object.defineProperty(PublicKeyCredential, "getClientCapabilities", {
        configurable: true,
        writable: true,
        value: async () => ({
          passkeyPlatformAuthenticator: true,
          userVerifyingPlatformAuthenticator: true,
          conditionalGet: false,
          conditionalCreate: false,
          hybridTransport: false,
          relatedOrigins: false,
        }),
      });
    }
    if (typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function") {
      Object.defineProperty(PublicKeyCredential, "parseCreationOptionsFromJSON", {
        configurable: true,
        writable: true,
        value: (json) => {
          const out = { ...json };
          if (typeof json.challenge === "string") {
            out.challenge = base64URLToArrayBuffer(json.challenge);
          }
          if (json.user && typeof json.user.id === "string") {
            out.user = { ...json.user, id: base64URLToArrayBuffer(json.user.id) };
          }
          if (Array.isArray(json.excludeCredentials)) {
            out.excludeCredentials = json.excludeCredentials.map((c) => ({
              ...c,
              id: typeof c.id === "string" ? base64URLToArrayBuffer(c.id) : c.id,
            }));
          }
          return out;
        },
      });
    }
    if (typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function") {
      Object.defineProperty(PublicKeyCredential, "parseRequestOptionsFromJSON", {
        configurable: true,
        writable: true,
        value: (json) => {
          const out = { ...json };
          if (typeof json.challenge === "string") {
            out.challenge = base64URLToArrayBuffer(json.challenge);
          }
          if (Array.isArray(json.allowCredentials)) {
            out.allowCredentials = json.allowCredentials.map((c) => ({
              ...c,
              id: typeof c.id === "string" ? base64URLToArrayBuffer(c.id) : c.id,
            }));
          }
          return out;
        },
      });
    }
  }

  const pending = new Map();

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== window.location.origin) {
      return;
    }
    const msg = event.data;
    if (
      !msg ||
      typeof msg !== "object" ||
      msg.channel !== CHANNEL ||
      msg.type !== "response" ||
      typeof msg.requestId !== "string"
    ) {
      return;
    }
    const entry = pending.get(msg.requestId);
    if (!entry) {
      return;
    }
    pending.delete(msg.requestId);
    entry.cleanup();
    entry.resolve(msg.response);
  });

  const ALLOWED_ERROR_NAMES = new Set([
    "NotAllowedError",
    "InvalidStateError",
    "AbortError",
    "SecurityError",
  ]);

  function throwCredentialError(resp) {
    const name =
      resp && typeof resp.error === "string" && ALLOWED_ERROR_NAMES.has(resp.error)
        ? resp.error
        : "NotAllowedError";
    let message = "The passkey operation was not allowed.";
    if (name === "InvalidStateError") {
      message = "The authenticator is already registered for this account.";
    } else if (name === "AbortError") {
      message = "The operation was aborted.";
    }
    throw new DOMException(message, name);
  }

  function sendBridgeRequest(payload, signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(makeAbortError(signal));
        return;
      }
      const requestId =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : String(Date.now()) + "-" + String(Math.random()).slice(2);

      let onAbort = null;
      const cleanup = () => {
        if (signal && onAbort) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      if (signal) {
        onAbort = () => {
          if (!pending.has(requestId)) {
            return;
          }
          pending.delete(requestId);
          cleanup();
          window.postMessage(
            {
              channel: CHANNEL,
              type: "cancel",
              requestId,
            },
            window.location.origin
          );
          reject(makeAbortError(signal));
        };
        signal.addEventListener("abort", onAbort, { once: true });
      }

      pending.set(requestId, { resolve, reject, cleanup });
      window.postMessage(
        {
          channel: CHANNEL,
          type: "request",
          requestId,
          payload,
        },
        window.location.origin
      );
    });
  }

  const wrappedCreate = async function create(options) {
    if (this !== navigator.credentials || window !== window.top || !shouldIntercept(options)) {
      return callOrigCreate(this, options);
    }
    if (options.signal && options.signal.aborted) {
      throw makeAbortError(options.signal);
    }
    const payload = buildCreatePayload(options.publicKey);
    if (!payload) {
      return callOrigCreate(this, options);
    }
    const resp = await sendBridgeRequest(payload, options.signal);
    if (options.signal && options.signal.aborted) {
      throw makeAbortError(options.signal);
    }
    if (resp && resp.ok !== true && resp.fallback === false) {
      throwCredentialError(resp);
    }
    if (!resp || resp.ok !== true || !resp.credential) {
      return callOrigCreate(this, options);
    }
    return buildAttestationCredential(resp.credential);
  };

  const wrappedGet = async function get(options) {
    if (this !== navigator.credentials || window !== window.top || !shouldIntercept(options)) {
      return callOrigGet(this, options);
    }
    if (options.signal && options.signal.aborted) {
      throw makeAbortError(options.signal);
    }
    const payload = buildGetPayload(options.publicKey);
    if (!payload) {
      return callOrigGet(this, options);
    }
    const resp = await sendBridgeRequest(payload, options.signal);
    if (options.signal && options.signal.aborted) {
      throw makeAbortError(options.signal);
    }
    if (resp && resp.ok !== true && resp.fallback === false) {
      throwCredentialError(resp);
    }
    if (!resp || resp.ok !== true || !resp.credential) {
      return callOrigGet(this, options);
    }
    return buildAssertionCredential(resp.credential);
  };

  if (useProto) {
    Object.defineProperty(proto, "create", {
      configurable: true,
      writable: true,
      value: wrappedCreate,
    });
    Object.defineProperty(proto, "get", {
      configurable: true,
      writable: true,
      value: wrappedGet,
    });
  } else {
    navigator.credentials.create = wrappedCreate;
    navigator.credentials.get = wrappedGet;
  }
})();
