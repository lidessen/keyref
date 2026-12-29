#!/usr/bin/env node
// Real Playwright E2E suite for keyref-passkey M2.
//
// Exercises real Chromium + extensions/passkey MV3 extension +
// keyref-passkey-host Native Messaging symlink + a local WebAuthn RP server.
//
// Requires:
//   - playwright installed (set PLAYWRIGHT_MODULE or NODE_PATH if external)
//   - Chromium installed via playwright (PLAYWRIGHT_BROWSERS_PATH optional)
//   - go toolchain (builds cli/cmd/keyref into a temp directory)

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..", "..");
const extDir = path.resolve(__dirname, "..");

const require = createRequire(import.meta.url);
const playwrightPath = process.env.PLAYWRIGHT_MODULE || "playwright";
const { chromium } = require(playwrightPath);

// ---- Minimal canonical CBOR decoder for WebAuthn attestationObject ----
function decodeCBOR(buf, offset = 0) {
  const initial = buf[offset];
  const major = initial >> 5;
  const ai = initial & 0x1f;
  let pos = offset + 1;
  let val;
  if (ai < 24) {
    val = ai;
  } else if (ai === 24) {
    val = buf[pos];
    pos += 1;
  } else if (ai === 25) {
    val = buf.readUInt16BE(pos);
    pos += 2;
  } else if (ai === 26) {
    val = buf.readUInt32BE(pos);
    pos += 4;
  } else {
    throw new Error(`unsupported CBOR additional info ${ai}`);
  }
  if (major === 0) return { value: val, next: pos };
  if (major === 1) return { value: -1 - val, next: pos };
  if (major === 2) {
    return { value: buf.subarray(pos, pos + val), next: pos + val };
  }
  if (major === 3) {
    return { value: buf.subarray(pos, pos + val).toString("utf8"), next: pos + val };
  }
  if (major === 4) {
    const arr = [];
    for (let i = 0; i < val; i += 1) {
      const item = decodeCBOR(buf, pos);
      arr.push(item.value);
      pos = item.next;
    }
    return { value: arr, next: pos };
  }
  if (major === 5) {
    const map = new Map();
    for (let i = 0; i < val; i += 1) {
      const k = decodeCBOR(buf, pos);
      const v = decodeCBOR(buf, k.next);
      map.set(k.value, v.value);
      pos = v.next;
    }
    return { value: map, next: pos };
  }
  throw new Error(`unsupported CBOR major type ${major}`);
}

function b64uEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

function b64uDecode(str) {
  return Buffer.from(str, "base64url");
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function coseToPublicKey(coseMap) {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  if (kty === 2 && alg === -7) {
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    assert.equal(x.length, 32);
    assert.equal(y.length, 32);
    return crypto.createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: b64uEncode(x),
        y: b64uEncode(y),
      },
      format: "jwk",
    });
  }
  if (kty === 1 && alg === -8) {
    const x = coseMap.get(-2);
    assert.equal(x.length, 32);
    return crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: b64uEncode(x) },
      format: "jwk",
    });
  }
  throw new Error(`unsupported COSE key kty=${kty} alg=${alg}`);
}

function parseRegistrationAuthData(authData) {
  assert.ok(authData.length >= 55, "authData too short");
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32];
  const signCount = authData.readUInt32BE(33);
  const aaguid = authData.subarray(37, 53);
  const credLen = authData.readUInt16BE(53);
  const credId = authData.subarray(55, 55 + credLen);
  const coseSlice = authData.subarray(55 + credLen);
  const { value: coseMap } = decodeCBOR(coseSlice, 0);
  return { rpIdHash, flags, signCount, aaguid, credId, coseMap };
}

// ---- Local WebAuthn RP HTTP server (strict cryptographic verification) ----
async function startRPServer() {
  const credentials = new Map();
  let lastChallenge = null;
  let origin = "";

  const server = http.createServer(async (req, res) => {
    const readBody = async () => {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
    };
    const json = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };

    try {
      if (req.method === "GET" && req.url === "/") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><h1>Keyref Passkey RP</h1></body></html>`);
        return;
      }
      if (req.method === "GET" && req.url === "/iframe") {
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><body><button id="go">Create</button><script>
          window.__iframeResult = null;
          document.getElementById("go").addEventListener("click", async () => {
            try {
              const chal = new Uint8Array(32);
              crypto.getRandomValues(chal);
              const cred = await navigator.credentials.create({
                publicKey: {
                  rp: { name: "Cross Origin RP", id: "localhost" },
                  user: { id: new Uint8Array([9, 8, 7]), name: "iframe@localhost", displayName: "Iframe" },
                  challenge: chal,
                  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
                  authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
                },
              });
              window.__iframeResult = { ok: true, id: cred.id };
            } catch (err) {
              window.__iframeResult = { ok: false, name: err.name, message: err.message };
            }
          });
        </script></body></html>`);
        return;
      }
      if (req.method === "POST" && req.url === "/register/begin") {
        lastChallenge = b64uEncode(crypto.randomBytes(32));
        json(200, {
          rp: { name: "Keyref E2E RP", id: "localhost" },
          user: { id: b64uEncode(Buffer.from("e2e-user-1")), name: "alice@localhost", displayName: "Alice" },
          challenge: lastChallenge,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
        });
        return;
      }
      if (req.method === "POST" && req.url === "/register/finish") {
        const body = await readBody();
        const cdRaw = b64uDecode(body.response.clientDataJSON);
        const cd = JSON.parse(cdRaw.toString("utf8"));
        assert.equal(cd.type, "webauthn.create");
        assert.equal(cd.challenge, lastChallenge);
        assert.equal(cd.origin, origin);
        assert.equal(cd.crossOrigin, false);

        const attRaw = b64uDecode(body.response.attestationObject);
        const { value: att } = decodeCBOR(attRaw, 0);
        const authData = att.get("authData");
        const parsed = parseRegistrationAuthData(authData);
        assert.ok(parsed.rpIdHash.equals(sha256(Buffer.from("localhost"))));
        assert.ok((parsed.flags & 0x01) !== 0, "UP flag must be set");
        assert.ok((parsed.flags & 0x04) !== 0, "UV flag must be set");
        assert.ok((parsed.flags & 0x40) !== 0, "AT flag must be set");
        const pubKey = coseToPublicKey(parsed.coseMap);
        const credId = b64uEncode(parsed.credId);
        assert.equal(credId, body.id);
        credentials.set(credId, { pubKey, alg: parsed.coseMap.get(3), aaguid: parsed.aaguid });
        json(200, {
          ok: true,
          credId,
          signCount: parsed.signCount,
          aaguidHex: parsed.aaguid.toString("hex"),
          origin: cd.origin,
          fmt: att.get("fmt"),
        });
        return;
      }
      if (req.method === "POST" && req.url === "/login/begin") {
        lastChallenge = b64uEncode(crypto.randomBytes(32));
        json(200, {
          rpId: "localhost",
          challenge: lastChallenge,
          allowCredentials: Array.from(credentials.keys()).map((id) => ({ id, type: "public-key" })),
        });
        return;
      }
      if (req.method === "POST" && req.url === "/login/finish") {
        const body = await readBody();
        const stored = credentials.get(body.id);
        assert.ok(stored, "unknown credential id");
        const cdRaw = b64uDecode(body.response.clientDataJSON);
        const cd = JSON.parse(cdRaw.toString("utf8"));
        assert.equal(cd.type, "webauthn.get");
        assert.equal(cd.challenge, lastChallenge);
        assert.equal(cd.origin, origin);
        assert.equal(cd.crossOrigin, false);

        const authData = b64uDecode(body.response.authenticatorData);
        assert.ok(authData.length >= 37);
        assert.ok(authData.subarray(0, 32).equals(sha256(Buffer.from("localhost"))));
        const flags = authData[32];
        assert.ok((flags & 0x01) !== 0, "UP flag must be set");
        assert.ok((flags & 0x04) !== 0, "UV flag must be set");
        const signCount = authData.readUInt32BE(33);
        const sig = b64uDecode(body.response.signature);
        const signed = Buffer.concat([authData, sha256(cdRaw)]);
        const ok =
          stored.alg === -8
            ? crypto.verify(null, signed, stored.pubKey, sig)
            : crypto.verify("sha256", signed, stored.pubKey, sig);
        assert.equal(ok, true, "WebAuthn assertion signature invalid");
        json(200, { ok: true, credId: body.id, signCount, origin: cd.origin });
        return;
      }
      res.writeHead(404);
      res.end("not found");
    } catch (err) {
      json(400, { ok: false, error: err.message });
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  origin = `http://localhost:${port}`;
  return { server, origin, port, credentials };
}

function fileHash(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function runKeyref(keyrefBin, env, args) {
  return execFileSync(keyrefBin, args, { env, encoding: "utf8" }).trim();
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function resetZenityCurrent(controlDir) {
  try {
    fs.unlinkSync(path.join(controlDir, "current_pid"));
  } catch {}
}

function readZenityPids(controlDir) {
  try {
    return fs
      .readFileSync(path.join(controlDir, "pids"), "utf8")
      .split(/\s+/)
      .filter(Boolean)
      .map(Number)
      .filter((n) => Number.isInteger(n) && n > 0);
  } catch {
    return [];
  }
}

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}

async function waitForZenityPid(controlDir, timeout = 5000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try {
      const raw = fs.readFileSync(path.join(controlDir, "current_pid"), "utf8").trim();
      const pid = Number(raw);
      if (Number.isInteger(pid) && pid > 0) {
        return pid;
      }
    } catch {}
    await sleep(20);
  }
  throw new Error("fake zenity did not start");
}

async function waitProcessGone(pid, timeout = 5000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (!processAlive(pid)) {
      return;
    }
    await sleep(20);
  }
  throw new Error(`fake zenity process ${pid} is still alive`);
}

async function writeZenityDecision(fifoPath, decision, timeout = 5000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(
        fifoPath,
        fs.constants.O_WRONLY | fs.constants.O_NONBLOCK
      );
      try {
        fs.writeSync(fd, decision + "\n");
      } finally {
        fs.closeSync(fd);
      }
      return;
    } catch (err) {
      if (err.code !== "ENXIO" && err.code !== "ENOENT") {
        throw err;
      }
    }
    await sleep(20);
  }
  throw new Error("fake zenity never opened the control fifo");
}

async function waitNoHostProcesses(binDir, timeout = 5000) {
  const hostPath = path.join(binDir, "keyref-passkey-host");
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const out = execFileSync("ps", ["-eo", "pid=,args="], { encoding: "utf8" });
    const live = out.split("\n").filter((line) => line.includes(hostPath));
    if (live.length === 0) {
      return;
    }
    await sleep(50);
  }
  const out = execFileSync("ps", ["-eo", "pid=,args="], { encoding: "utf8" });
  const live = out.split("\n").filter((line) => line.includes(hostPath));
  throw new Error(`orphan keyref-passkey-host processes remain: ${live.join("; ")}`);
}

async function assertNoOrphanConfirmation(controlDir, binDir) {
  const pids = readZenityPids(controlDir);
  for (const pid of pids) {
    if (processAlive(pid)) {
      throw new Error(`orphan fake zenity process ${pid} still alive`);
    }
  }
  await waitNoHostProcesses(binDir);
}

async function assertBackgroundRejectsDuplicateRequestId() {
  const source = fs.readFileSync(path.join(extDir, "background.js"), "utf8");
  const makeEvent = () => ({
    listener: null,
    addListener(fn) {
      this.listener = fn;
    },
  });
  const onMessage = makeEvent();
  const onRemoved = makeEvent();
  const ports = [];
  const chrome = {
    runtime: {
      id: "hfcoigeheopfmhcijnhchenonofpjjgj",
      onMessage,
      connectNative() {
        const port = {
          onMessage: makeEvent(),
          onDisconnect: makeEvent(),
          postMessage() {},
          disconnect() {
            this.closed = true;
          },
          closed: false,
        };
        ports.push(port);
        return port;
      },
    },
    tabs: { onRemoved },
  };
  vm.runInNewContext(source, { chrome, URL, Set, Map, Object, Array, String, Number });

  const sender = {
    id: chrome.runtime.id,
    tab: { id: 7 },
    frameId: 0,
    origin: "https://example.com",
  };
  const req = {
    type: "keyref-passkey-request",
    requestId: "dup-1",
    payload: {
      op: "get",
      rpId: "example.com",
      challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    },
  };
  const responses = [];
  const async1 = onMessage.listener(req, sender, (r) => responses.push(r));
  assert.equal(async1, true, "first request must stay async");
  assert.equal(ports.length, 1, "first request must open one native port");

  const async2 = onMessage.listener(req, sender, (r) => responses.push(r));
  assert.equal(async2, false, "duplicate in-flight request must fail synchronously");
  assert.equal(ports.length, 1, "duplicate in-flight request must not open a second port");
  assert.equal(responses.length, 1, "duplicate in-flight request must reply immediately");
  assert.deepEqual({ ...responses[0] }, { ok: false, fallback: true });

  onRemoved.listener(7);
  assert.equal(ports[0].closed, true, "tab close must disconnect the original native port");
}

async function main() {
  await assertBackgroundRejectsDuplicateRequestId();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "keyref-passkey-e2e-"));
  const binDir = path.join(tmp, "bin");
  const fakeBinDir = path.join(tmp, "fake-bin");
  const zenityControlDir = path.join(tmp, "zenity-control");
  const zenityFifo = path.join(zenityControlDir, "control");
  const keyrefHome = path.join(tmp, "keyref-home");
  const keyringDir = path.join(tmp, "keyring");
  const xdgConfig = path.join(tmp, "xdg-config");
  const userDataDir = path.join(tmp, "chrome-profile");
  const keyrefBin = path.join(binDir, "keyref");
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(fakeBinDir, { recursive: true });
  fs.mkdirSync(zenityControlDir, { mode: 0o700, recursive: true });
  fs.mkdirSync(keyrefHome, { mode: 0o700, recursive: true });
  fs.mkdirSync(keyringDir, { mode: 0o700, recursive: true });
  fs.mkdirSync(xdgConfig, { mode: 0o700, recursive: true });
  fs.mkdirSync(userDataDir, { mode: 0o700, recursive: true });
  execFileSync("mkfifo", [zenityFifo]);
  fs.writeFileSync(
    path.join(fakeBinDir, "zenity"),
    `#!/bin/sh
dir="$KEYREF_E2E_ZENITY_DIR"
echo $$ >> "$dir/pids"
echo $$ > "$dir/current_pid"
read decision < "$dir/control"
case "$decision" in
  approve) exit 0 ;;
  *) exit 1 ;;
esac
`,
    { mode: 0o700 }
  );

  const masterB64 = crypto.randomBytes(32).toString("base64");
  const childEnv = {
    ...process.env,
    KEYREF_HOME: keyrefHome,
    KEYREF_KEYRING_DIR: keyringDir,
    KEYREF_LOCAL_MASTER: masterB64,
    XDG_CONFIG_HOME: xdgConfig,
    KEYREF_E2E_ZENITY_DIR: zenityControlDir,
    PATH: fakeBinDir + path.delimiter + (process.env.PATH || ""),
  };

  let rp1;
  let rp2;
  let context;
  const results = {};

  try {
    // Build real keyref binary.
    execFileSync("go", ["build", "-C", "cli", "-o", keyrefBin, "./cmd/keyref"], {
      cwd: repoRoot,
      stdio: "inherit",
    });

    // Initialize local vault and install Native Messaging host manifest into BOTH
    // XDG_CONFIG_HOME/{google-chrome,chromium}/NativeMessagingHosts and <userDataDir>/NativeMessagingHosts.
    runKeyref(keyrefBin, childEnv, ["init"]);
    const installJSON = runKeyref(keyrefBin, childEnv, [
      "passkey",
      "install-host",
      "--browser",
      "both",
      "--bin-dir",
      binDir,
      "--json",
    ]);
    const installCustomJSON = runKeyref(keyrefBin, childEnv, [
      "passkey",
      "install-host",
      "--dir",
      path.join(userDataDir, "NativeMessagingHosts"),
      "--bin-dir",
      binDir,
      "--json",
    ]);
    results.install = {
      both: JSON.parse(installJSON),
      custom: JSON.parse(installCustomJSON),
    };
    assert.equal(results.install.both.extension_id, "hfcoigeheopfmhcijnhchenonofpjjgj");

    // Start two distinct local origins (rp1 top-level, rp2 cross-origin iframe).
    rp1 = await startRPServer();
    rp2 = await startRPServer();

    // Launch real Chromium (full browser binary, not headless shell) with MV3 extension loaded.
    const launchOpts = {
      headless: false,
      env: childEnv,
      args: [
        "--headless=new",
        `--disable-extensions-except=${extDir}`,
        `--load-extension=${extDir}`,
        "--no-sandbox",
      ],
    };
    if (process.env.CHROMIUM_EXECUTABLE) {
      launchOpts.executablePath = process.env.CHROMIUM_EXECUTABLE;
    } else {
      launchOpts.channel = "chromium";
    }
    context = await chromium.launchPersistentContext(userDataDir, launchOpts);

    // Wait for service worker and confirm pinned extension ID.
    let [sw] = context.serviceWorkers();
    if (!sw) {
      sw = await context.waitForEvent("serviceworker", { timeout: 10000 });
    }
    const extId = new URL(sw.url()).hostname;
    assert.equal(extId, "hfcoigeheopfmhcijnhchenonofpjjgj", "loaded extension ID must match pinned key");
    results.extensionId = extId;

    const page = context.pages()[0] || (await context.newPage());
    await page.goto(rp1.origin, { waitUntil: "domcontentloaded" });

    // ------------------------------------------------------------------
    // Scenario 1: Default arm is confirm=always; --confirm never needs TTY;
    // armed create -> get login succeeds + zero writes on get
    // ------------------------------------------------------------------
    let armNeverExit = 0;
    try {
      execFileSync(
        "setsid",
        [keyrefBin, "passkey", "arm", "--rp-id", "localhost", "--confirm", "never"],
        { env: childEnv, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" }
      );
    } catch (err) {
      armNeverExit = err.status ?? 1;
    }
    assert.equal(armNeverExit, 10, "passkey arm --confirm never without TTY must exit 10");
    assert.equal(fs.existsSync(path.join(keyrefHome, "passkey-arm.json")), false, "rejected arm must not write arm file");
    results.armNeverRequiresTTY = { exitCode: armNeverExit };

    const armReceipt = JSON.parse(
      runKeyref(keyrefBin, childEnv, ["passkey", "arm", "--rp-id", "localhost", "--ttl", "60s", "--json"])
    );
    assert.equal(armReceipt.confirm, "always", "omitting --confirm must default to always");
    results.armDefaultConfirm = armReceipt.confirm;

    const regResult = await page.evaluate(async () => {
      const captured = [];
      const onMsg = (ev) => {
        if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response") {
          captured.push(Object.keys(ev.data.response || {}).sort());
        }
      };
      window.addEventListener("message", onMsg);
      try {
        const begin = await fetch("/register/begin", { method: "POST" }).then((r) => r.json());
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const cred = await navigator.credentials.create({
          publicKey: {
            ...begin,
            challenge: b64uToBuf(begin.challenge),
            user: { ...begin.user, id: b64uToBuf(begin.user.id) },
          },
        });
        const hasL3 =
          typeof cred.toJSON === "function" &&
          typeof cred.getClientExtensionResults === "function" &&
          typeof cred.response.getAuthenticatorData === "function" &&
          typeof cred.response.getPublicKey === "function" &&
          typeof cred.response.getPublicKeyAlgorithm === "function" &&
          typeof cred.response.getTransports === "function";
        const finish = await fetch("/register/finish", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cred.toJSON()),
        }).then((r) => r.json());
        return {
          hasL3,
          alg: cred.response.getPublicKeyAlgorithm(),
          pubKeyLen: cred.response.getPublicKey()?.byteLength ?? 0,
          transports: cred.response.getTransports(),
          finish,
          isPublicKeyCredential: cred instanceof PublicKeyCredential,
          isAttestationResponse: cred.response instanceof AuthenticatorAttestationResponse,
          protoMatches: Object.getPrototypeOf(cred) === PublicKeyCredential.prototype,
          captured,
        };
      } finally {
        window.removeEventListener("message", onMsg);
      }
    });
    assert.equal(regResult.hasL3, true, "attestation credential must expose WebAuthn L3 methods");
    assert.equal(regResult.alg, -7);
    assert.ok(regResult.pubKeyLen > 0, "getPublicKey() must return SPKI bytes");
    assert.equal(regResult.finish.ok, true);
    assert.equal(regResult.finish.signCount, 0);
    assert.equal(regResult.finish.fmt, "none");
    assert.equal(regResult.finish.origin, rp1.origin);
    assert.equal(regResult.finish.aaguidHex, "00000000000000000000000000000000");
    assert.equal(regResult.isPublicKeyCredential, true, "credential must be instanceof PublicKeyCredential");
    assert.equal(regResult.isAttestationResponse, true, "response must be instanceof AuthenticatorAttestationResponse");
    assert.equal(regResult.protoMatches, true, "credential prototype must be PublicKeyCredential.prototype");
    for (const keys of regResult.captured) {
      assert.ok(!keys.includes("ref"), `page received internal ref field: ${keys}`);
      assert.ok(!keys.includes("reason"), `page received internal reason field: ${keys}`);
      for (const key of keys) {
        assert.ok(["ok", "fallback", "error", "credential"].includes(key), `unexpected public response key ${key}`);
      }
    }
    assert.ok(regResult.captured.length > 0, "expected a host response message");

    const passkeysAfterCreate = JSON.parse(runKeyref(keyrefBin, childEnv, ["passkey", "list", "--json"]));
    assert.equal(passkeysAfterCreate.length, 1);
    assert.equal(passkeysAfterCreate[0].passkey.credential_id, regResult.finish.credId);
    assert.equal(passkeysAfterCreate[0].passkey.confirm, "always");

    // Snapshot local.db BEFORE get.
    const localDBPath = path.join(keyrefHome, "local.db");
    const hashBeforeGet = fileHash(localDBPath);

    resetZenityCurrent(zenityControlDir);
    const loginPending = page.evaluate(async () => {
      const captured = [];
      const onMsg = (ev) => {
        if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response") {
          captured.push(Object.keys(ev.data.response || {}).sort());
        }
      };
      window.addEventListener("message", onMsg);
      try {
        const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const assertion = await navigator.credentials.get({
          publicKey: {
            ...begin,
            challenge: b64uToBuf(begin.challenge),
            allowCredentials: begin.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) })),
          },
        });
        const hasL3 =
          typeof assertion.toJSON === "function" &&
          typeof assertion.getClientExtensionResults === "function";
        const finish = await fetch("/login/finish", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(assertion.toJSON()),
        }).then((r) => r.json());
        return {
          hasL3,
          finish,
          isPublicKeyCredential: assertion instanceof PublicKeyCredential,
          isAssertionResponse: assertion.response instanceof AuthenticatorAssertionResponse,
          captured,
        };
      } finally {
        window.removeEventListener("message", onMsg);
      }
    });
    const loginZenityPid = await waitForZenityPid(zenityControlDir);
    await writeZenityDecision(zenityFifo, "approve");
    const loginResult = await loginPending;
    await waitProcessGone(loginZenityPid);
    assert.equal(loginResult.hasL3, true);
    assert.equal(loginResult.finish.ok, true);
    assert.equal(loginResult.finish.signCount, 0);
    assert.equal(loginResult.finish.origin, rp1.origin);
    assert.equal(loginResult.isPublicKeyCredential, true);
    assert.equal(loginResult.isAssertionResponse, true);
    for (const keys of loginResult.captured) {
      assert.ok(!keys.includes("ref") && !keys.includes("reason"), `page received internal field: ${keys}`);
      for (const key of keys) {
        assert.ok(["ok", "fallback", "error", "credential"].includes(key), `unexpected public response key ${key}`);
      }
    }

    const hashAfterGet = fileHash(localDBPath);
    assert.equal(hashAfterGet, hashBeforeGet, "local.db MUST have zero writes during get");
    results.armedCreateAndGet = {
      credId: regResult.finish.credId,
      regOK: true,
      loginOK: true,
      localDBUnchangedOnGet: true,
      webauthnL3: true,
    };

    // AbortSignal handling: pre-aborted signal rejects with AbortError.
    const abortName = await page.evaluate(async () => {
      const ctrl = new AbortController();
      ctrl.abort();
      try {
        await navigator.credentials.get({
          publicKey: { rpId: "localhost", challenge: new Uint8Array(32) },
          signal: ctrl.signal,
        });
        return "NO_ERROR";
      } catch (err) {
        return err.name;
      }
    });
    assert.equal(abortName, "AbortError");
    results.abortSignal = abortName;

    // ------------------------------------------------------------------
    // Scenario 2: Unarmed create passes through to native authenticator
    // ------------------------------------------------------------------
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });

    const hashBeforeUnarmed = fileHash(localDBPath);
    const unarmedReg = await page.evaluate(async () => {
      const begin = await fetch("/register/begin", { method: "POST" }).then((r) => r.json());
      const b64uToBuf = (s) => {
        const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
        const bin = atob(p);
        const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
        return u.buffer;
      };
      const cred = await navigator.credentials.create({
        publicKey: {
          ...begin,
          challenge: b64uToBuf(begin.challenge),
          user: { ...begin.user, id: b64uToBuf(begin.user.id) },
        },
      });
      return cred.id;
    });
    const hashAfterUnarmed = fileHash(localDBPath);
    const passkeysAfterUnarmed = JSON.parse(runKeyref(keyrefBin, childEnv, ["passkey", "list", "--json"]));
    assert.equal(hashAfterUnarmed, hashBeforeUnarmed, "unarmed create must not write local.db");
    assert.equal(passkeysAfterUnarmed.length, 1, "unarmed create must not add passkey to keyref");
    assert.notEqual(unarmedReg, regResult.finish.credId, "unarmed create must be served by native authenticator");
    results.unarmedPassthrough = { nativeCredId: unarmedReg, localDBUnchanged: true };

    // ------------------------------------------------------------------
    // Scenario 3: keyref lock immediately intercepts and falls back
    // ------------------------------------------------------------------
    runKeyref(keyrefBin, childEnv, ["lock"]);
    const lockedGetOutcome = await page.evaluate(async (keyrefCredId) => {
      const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
      const b64uToBuf = (s) => {
        const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
        const bin = atob(p);
        const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
        return u.buffer;
      };
      // Also probe bridge message response to observe explicit locked fallback reason.
      const probe = new Promise((resolve) => {
        const onMsg = (ev) => {
          if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response" && ev.data?.requestId === "lock-probe") {
            window.removeEventListener("message", onMsg);
            resolve(ev.data.response);
          }
        };
        window.addEventListener("message", onMsg);
        window.postMessage(
          {
            channel: "dev.keyref.passkey.v1",
            type: "request",
            requestId: "lock-probe",
            payload: { op: "get", rpId: "localhost", challenge: begin.challenge, allowCredentials: [keyrefCredId] },
          },
          window.location.origin
        );
      });
      const probeResp = await probe;
      // Native virtual authenticator doesn't hold keyrefCredId -> rejects with NotAllowedError when keyref falls back.
      let getErr = null;
      try {
        await navigator.credentials.get({
          publicKey: {
            rpId: "localhost",
            challenge: b64uToBuf(begin.challenge),
            allowCredentials: [{ type: "public-key", id: b64uToBuf(keyrefCredId) }],
            timeout: 1000,
          },
        });
      } catch (err) {
        getErr = err.name;
      }
      return { probeResp, getErr };
    }, regResult.finish.credId);
    assert.equal(lockedGetOutcome.probeResp.ok, false);
    assert.equal(lockedGetOutcome.probeResp.fallback, true);
    assert.ok(!("reason" in lockedGetOutcome.probeResp), "locked response must not expose internal reason");
    assert.ok(!("ref" in lockedGetOutcome.probeResp), "locked response must not expose internal ref");
    assert.deepEqual(Object.keys(lockedGetOutcome.probeResp).sort(), ["fallback", "ok"]);
    assert.ok(lockedGetOutcome.getErr !== null, "locked get must fall back to native (which lacks keyref cred)");
    runKeyref(keyrefBin, childEnv, ["unlock"]);
    resetZenityCurrent(zenityControlDir);
    const unlockedGetPending = page.evaluate(async (keyrefCredId) => {
      const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
      const b64uToBuf = (s) => {
        const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
        const bin = atob(p);
        const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
        return u.buffer;
      };
      const assertion = await navigator.credentials.get({
        publicKey: {
          ...begin,
          challenge: b64uToBuf(begin.challenge),
          allowCredentials: [{ type: "public-key", id: b64uToBuf(keyrefCredId) }],
        },
      });
      return fetch("/login/finish", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(assertion.toJSON()),
      }).then((r) => r.json());
    }, regResult.finish.credId);
    const unlockedZenityPid = await waitForZenityPid(zenityControlDir);
    await writeZenityDecision(zenityFifo, "approve");
    const unlockedGet = await unlockedGetPending;
    await waitProcessGone(unlockedZenityPid);
    assert.equal(unlockedGet.ok, true, "get must succeed again immediately after unlock");
    results.lockedFallback = { ...lockedGetOutcome, unlockedLoginOK: true };

    // ------------------------------------------------------------------
    // Scenario 4: Malicious page postMessage spoofing origin is blocked
    // ------------------------------------------------------------------
    const spoofResults = await page.evaluate(async () => {
      const sendRaw = (id, payload) =>
        new Promise((resolve) => {
          const onMsg = (ev) => {
            if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response" && ev.data?.requestId === id) {
              window.removeEventListener("message", onMsg);
              resolve(ev.data.response);
            }
          };
          window.addEventListener("message", onMsg);
          window.postMessage({ channel: "dev.keyref.passkey.v1", type: "request", requestId: id, payload }, window.location.origin);
        });
      const spoofVictim = await sendRaw("spoof-victim", {
        op: "get",
        rpId: "victim.example",
        origin: "https://victim.example",
        challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      });
      const spoofLocal = await sendRaw("spoof-local", {
        op: "get",
        rpId: "localhost",
        origin: "https://evil.example",
        challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      });
      const spoofClientData = await sendRaw("spoof-cd", {
        op: "get",
        rpId: "localhost",
        challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        clientDataJSON: "e30",
      });
      return { spoofVictim, spoofLocal, spoofClientData };
    });
    for (const [name, r] of Object.entries(spoofResults)) {
      assert.equal(r.ok, false, `${name} must be blocked`);
      assert.equal(r.fallback, true, `${name} must fallback`);
      assert.ok(!("reason" in r) && !("ref" in r), `${name} must not expose internal fields`);
      assert.deepEqual(Object.keys(r).sort(), ["fallback", "ok"]);
    }
    results.spoofBlocked = spoofResults;

    // ------------------------------------------------------------------
    // Scenario 5: Conditional mediation & cross-origin iframe pass through
    // ------------------------------------------------------------------
    const conditionalOutcome = await page.evaluate(async () => {
      let sawBridgeRequest = false;
      const onMsg = (ev) => {
        if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "request") {
          sawBridgeRequest = true;
        }
      };
      window.addEventListener("message", onMsg);
      const ctrl = new AbortController();
      setTimeout(() => ctrl.abort(), 150);
      let errName = null;
      let credId = null;
      try {
        const cred = await navigator.credentials.get({
          publicKey: { rpId: "localhost", challenge: new Uint8Array(32) },
          mediation: "conditional",
          signal: ctrl.signal,
        });
        credId = cred?.id ?? null;
      } catch (err) {
        errName = err.name;
      } finally {
        window.removeEventListener("message", onMsg);
      }
      return { sawBridgeRequest, errName, credId };
    });
    assert.equal(conditionalOutcome.sawBridgeRequest, false, "conditional mediation must never touch extension bridge");
    assert.notEqual(conditionalOutcome.credId, regResult.finish.credId, "conditional mediation must be served natively, not by Keyref");
    results.conditionalPassthrough = conditionalOutcome;

    // Arm keyref temporarily so if cross-origin iframe WERE hijacked, it would write local.db!
    // Grant Permissions Policy allow= and real user click so the iframe completes via native WebAuthn.
    runKeyref(keyrefBin, childEnv, ["passkey", "arm", "--ttl", "60s"]);
    const hashBeforeIframe = fileHash(localDBPath);
    await page.evaluate(async (iframeOrigin) => {
      const iframe = document.createElement("iframe");
      iframe.setAttribute("allow", "publickey-credentials-create *; publickey-credentials-get *");
      iframe.src = `${iframeOrigin}/iframe`;
      document.body.appendChild(iframe);
      await new Promise((r) => (iframe.onload = r));
    }, rp2.origin);
    const crossFrame = page.frames().find((f) => f.url().startsWith(rp2.origin));
    assert.ok(crossFrame, "cross-origin iframe must be loaded");
    await crossFrame.click("#go");
    await crossFrame.waitForFunction(() => window.__iframeResult !== null);
    const iframeOutcome = await crossFrame.evaluate(() => window.__iframeResult);
    runKeyref(keyrefBin, childEnv, ["passkey", "arm", "--disarm"]);
    const hashAfterIframe = fileHash(localDBPath);
    const passkeysAfterIframe = JSON.parse(runKeyref(keyrefBin, childEnv, ["passkey", "list", "--json"]));
    assert.equal(hashAfterIframe, hashBeforeIframe, "cross-origin iframe must not write local.db");
    assert.equal(passkeysAfterIframe.length, 1, "cross-origin iframe must not create a keyref passkey");
    assert.equal(iframeOutcome.ok, true, `cross-origin iframe with Permissions Policy should complete via native authenticator, got: ${JSON.stringify(iframeOutcome)}`);
    results.crossOriginIframePassthrough = {
      iframeOK: iframeOutcome.ok,
      iframeCredId: iframeOutcome.id,
      localDBUnchanged: true,
    };

    // ------------------------------------------------------------------
    // Scenario 6 (M3): confirm=always, OS native dialog, cancellation,
    // prototype chain, public response sanitization, excludeCredentials
    // ------------------------------------------------------------------
    // Arm a creation that stores confirm=always in the new passkey's
    // encrypted metadata.
    runKeyref(keyrefBin, childEnv, [
      "passkey",
      "arm",
      "--rp-id",
      "localhost",
      "--confirm",
      "always",
      "--ttl",
      "60s",
    ]);
    const confirmReg = await page.evaluate(async () => {
      const captured = [];
      const onMsg = (ev) => {
        if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response") {
          const r = ev.data.response || {};
          captured.push({
            keys: Object.keys(r).sort(),
            ok: r.ok,
            fallback: r.fallback,
            error: r.error,
          });
        }
      };
      window.addEventListener("message", onMsg);
      try {
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const begin = await fetch("/register/begin", { method: "POST" }).then((r) => r.json());
        const cred = await navigator.credentials.create({
          publicKey: {
            ...begin,
            challenge: b64uToBuf(begin.challenge),
            user: { ...begin.user, id: b64uToBuf(begin.user.id) },
          },
        });
        const finish = await fetch("/register/finish", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cred.toJSON()),
        }).then((r) => r.json());
        return {
          credId: finish.credId,
          finish,
          isPublicKeyCredential: cred instanceof PublicKeyCredential,
          isAttestationResponse: cred.response instanceof AuthenticatorAttestationResponse,
          captured,
        };
      } finally {
        window.removeEventListener("message", onMsg);
      }
    });
    assert.equal(confirmReg.finish.ok, true);
    assert.equal(confirmReg.isPublicKeyCredential, true);
    assert.equal(confirmReg.isAttestationResponse, true);
    for (const cap of confirmReg.captured) {
      assert.ok(!cap.keys.includes("ref") && !cap.keys.includes("reason"), `create response leaked internal fields: ${cap.keys}`);
      for (const key of cap.keys) {
        assert.ok(["ok", "fallback", "error", "credential"].includes(key), `unexpected public key ${key}`);
      }
    }
    const passkeysAfterConfirmReg = JSON.parse(runKeyref(keyrefBin, childEnv, ["passkey", "list", "--json"]));
    assert.equal(passkeysAfterConfirmReg.length, 2);
    const createdConfirmEntry = passkeysAfterConfirmReg.find(
      (e) => e.passkey?.credential_id === confirmReg.credId
    );
    assert.equal(createdConfirmEntry?.passkey?.confirm, "always", "created passkey must have confirm=always");
    const confirmCredId = confirmReg.credId;

    // excludeCredentials must reject an existing credential with InvalidStateError.
    runKeyref(keyrefBin, childEnv, [
      "passkey",
      "arm",
      "--rp-id",
      "localhost",
      "--confirm",
      "always",
      "--ttl",
      "60s",
    ]);
    const excludeOutcome = await page.evaluate(async (existingId) => {
      const captured = [];
      const onMsg = (ev) => {
        if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response") {
          const r = ev.data.response || {};
          captured.push({
            keys: Object.keys(r).sort(),
            ok: r.ok,
            fallback: r.fallback,
            error: r.error,
          });
        }
      };
      window.addEventListener("message", onMsg);
      try {
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const begin = await fetch("/register/begin", { method: "POST" }).then((r) => r.json());
        let errName = null;
        try {
          await navigator.credentials.create({
            publicKey: {
              ...begin,
              challenge: b64uToBuf(begin.challenge),
              user: { ...begin.user, id: b64uToBuf(begin.user.id) },
              excludeCredentials: [
                { type: "public-key", id: b64uToBuf(existingId) },
              ],
            },
          });
        } catch (err) {
          errName = err.name;
        }
        await new Promise((resolve) => setTimeout(resolve, 50));
        return { errName, captured };
      } finally {
        window.removeEventListener("message", onMsg);
      }
    }, confirmCredId);
    assert.equal(excludeOutcome.errName, "InvalidStateError");
    const excludeResp = excludeOutcome.captured.find((c) => c.error === "InvalidStateError");
    assert.ok(excludeResp, `missing InvalidStateError public response: ${JSON.stringify(excludeOutcome.captured)}`);
    assert.equal(excludeResp.ok, false);
    assert.equal(excludeResp.fallback, false);
    for (const cap of excludeOutcome.captured) {
      assert.ok(!cap.keys.includes("ref") && !cap.keys.includes("reason"), `exclude response leaked internal fields: ${cap.keys}`);
    }
    const passkeysAfterExclude = JSON.parse(runKeyref(keyrefBin, childEnv, ["passkey", "list", "--json"]));
    assert.equal(passkeysAfterExclude.length, 2, "excludeCredentials must not create another passkey");

    // Helper for login with the confirm=always credential.
    const makeConfirmGet = (credId) =>
      `(async () => {
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
        const assertion = await navigator.credentials.get({
          publicKey: {
            rpId: "localhost",
            challenge: b64uToBuf(begin.challenge),
            allowCredentials: [{ type: "public-key", id: b64uToBuf(${JSON.stringify(credId)}) }],
          },
        });
        const finish = await fetch("/login/finish", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(assertion.toJSON()),
        }).then((r) => r.json());
        return { finish, isPublicKeyCredential: assertion instanceof PublicKeyCredential, isAssertionResponse: assertion.response instanceof AuthenticatorAssertionResponse };
      })()`;

    const waitForConfirmHost = async () => {
      const pid = await waitForZenityPid(zenityControlDir);
      assert.equal(processAlive(pid), true, "fake zenity dialog must be running while confirmation is pending");
      return pid;
    };

    // 6a. Pending approval: dialog stays open until explicitly approved.
    {
      resetZenityCurrent(zenityControlDir);
      const pending = page.evaluate(makeConfirmGet(confirmCredId));
      const pid = await waitForConfirmHost();
      await sleep(100);
      await writeZenityDecision(zenityFifo, "approve");
      const approved = await pending;
      assert.equal(approved.finish.ok, true);
      assert.equal(approved.isPublicKeyCredential, true);
      assert.equal(approved.isAssertionResponse, true);
      await waitProcessGone(pid);
      await assertNoOrphanConfirmation(zenityControlDir, binDir);
      results.confirmAlwaysApprove = { pidKilled: true, loginOK: true };
    }

    // 6b. Explicit rejection returns NotAllowedError with fallback=false.
    {
      resetZenityCurrent(zenityControlDir);
      const pending = page.evaluate(async (credId) => {
        const captured = [];
        const onMsg = (ev) => {
          if (ev.data?.channel === "dev.keyref.passkey.v1" && ev.data?.type === "response") {
            const r = ev.data.response || {};
            captured.push({
              keys: Object.keys(r).sort(),
              ok: r.ok,
              fallback: r.fallback,
              error: r.error,
            });
          }
        };
        window.addEventListener("message", onMsg);
        try {
          const b64uToBuf = (s) => {
            const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
            const bin = atob(p);
            const u = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
            return u.buffer;
          };
          const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
          let errName = null;
          try {
            await navigator.credentials.get({
              publicKey: {
                rpId: "localhost",
                challenge: b64uToBuf(begin.challenge),
                allowCredentials: [{ type: "public-key", id: b64uToBuf(credId) }],
              },
            });
          } catch (err) {
            errName = err.name;
          }
          await new Promise((resolve) => setTimeout(resolve, 50));
          return { errName, captured };
        } finally {
          window.removeEventListener("message", onMsg);
        }
      }, confirmCredId);
      const pid = await waitForConfirmHost();
      await sleep(100);
      await writeZenityDecision(zenityFifo, "reject");
      const rejected = await pending;
      assert.equal(rejected.errName, "NotAllowedError");
      const rejResp = rejected.captured.find((c) => c.ok === false && c.fallback === false && c.error === "NotAllowedError");
      assert.ok(rejResp, `expected fallback=false NotAllowedError response: ${JSON.stringify(rejected.captured)}`);
      for (const cap of rejected.captured) {
        assert.ok(!cap.keys.includes("ref") && !cap.keys.includes("reason"), `reject response leaked internal fields: ${cap.keys}`);
      }
      await waitProcessGone(pid);
      await assertNoOrphanConfirmation(zenityControlDir, binDir);
      results.confirmAlwaysReject = { errName: "NotAllowedError", fallback: false, pidKilled: true };
    }

    // 6c. AbortSignal.abort() cancels the pending host dialog immediately.
    {
      resetZenityCurrent(zenityControlDir);
      await page.evaluate(async (credId) => {
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const ctrl = new AbortController();
        window.__abortCtrl = ctrl;
        const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
        window.__abortPromise = (async () => {
          try {
            await navigator.credentials.get({
              publicKey: {
                rpId: "localhost",
                challenge: b64uToBuf(begin.challenge),
                allowCredentials: [{ type: "public-key", id: b64uToBuf(credId) }],
              },
              signal: ctrl.signal,
            });
            return { errName: null };
          } catch (err) {
            return { errName: err.name };
          }
        })();
      }, confirmCredId);
      const pid = await waitForConfirmHost();
      await sleep(100);
      await page.evaluate(() => window.__abortCtrl.abort());
      const abortResult = await page.evaluate(() => window.__abortPromise);
      assert.equal(abortResult.errName, "AbortError");
      await waitProcessGone(pid);
      await assertNoOrphanConfirmation(zenityControlDir, binDir);
      results.confirmAlwaysAbortSignal = { errName: "AbortError", pidKilled: true };
    }

    // 6d. Closing the tab cancels the pending dialog and leaves no orphans.
    {
      resetZenityCurrent(zenityControlDir);
      const page2 = await context.newPage();
      await page2.goto(rp1.origin, { waitUntil: "domcontentloaded" });
      await page2.evaluate(async (credId) => {
        const b64uToBuf = (s) => {
          const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
          const bin = atob(p);
          const u = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) u[i] = bin.charCodeAt(i);
          return u.buffer;
        };
        const begin = await fetch("/login/begin", { method: "POST" }).then((r) => r.json());
        window.__tabClosePromise = navigator.credentials
          .get({
            publicKey: {
              rpId: "localhost",
              challenge: b64uToBuf(begin.challenge),
              allowCredentials: [{ type: "public-key", id: b64uToBuf(credId) }],
            },
          })
          .catch(() => null);
      }, confirmCredId);
      const pid = await waitForConfirmHost();
      await sleep(100);
      await page2.close();
      await waitProcessGone(pid);
      await assertNoOrphanConfirmation(zenityControlDir, binDir);
      results.confirmAlwaysTabClose = { pidKilled: true, noOrphans: true };
    }

    console.log(JSON.stringify({ status: "PASS", results }, null, 2));
  } finally {
    await context?.close().catch(() => {});
    rp1?.server.close();
    rp2?.server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("E2E FAILED:", err);
  process.exit(1);
});
