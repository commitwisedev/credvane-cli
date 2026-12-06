// Built from src/ by build.mjs; do not edit.

// src/oidc.ts
var NO_TOKEN = "this job has no OIDC token: give it `permissions: id-token: write` (Forgejo: `enable-openid-connect: true`). Pull requests from forks never get one";
async function requestToken(runner, audience) {
  const requestUrl = runner.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const runnerToken = runner.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !runnerToken) throw new Error(NO_TOKEN);
  let url;
  try {
    url = new URL(requestUrl);
  } catch {
    throw new Error("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL");
  }
  url.searchParams.set("audience", audience);
  let res;
  try {
    res = await fetch(url, {
      headers: { Authorization: `bearer ${runnerToken}`, Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(3e4)
    });
  } catch (e) {
    throw new Error(`asking the runner for an OIDC token: ${e.message}`, { cause: e });
  }
  if (res.status !== 200) throw new Error(`the runner refused an OIDC token (${res.status})`);
  let value;
  try {
    value = (await res.json()).value;
  } catch {
    value = void 0;
  }
  if (typeof value !== "string" || value.split(".").length !== 3) {
    throw new Error("the runner's OIDC answer had no token");
  }
  return value;
}
function describeClaims(jwt) {
  const payload = jwt.split(".")[1];
  if (!payload) return "";
  let claims;
  try {
    claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return "";
  }
  if (!claims || typeof claims !== "object") return "";
  const skip = /* @__PURE__ */ new Set(["exp", "iat", "nbf", "jti"]);
  const rank = (k) => ({ iss: 0, aud: 1, sub: 2 })[k] ?? 3;
  return Object.keys(claims).filter((k) => !skip.has(k)).sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0)).map((k) => `
  ${k}=${JSON.stringify(claims[k])}`).join("");
}

// src/credvane.ts
var API_PATH = "/api/v1/credentials/";
var ACTION_VERSION = true ? "1.0.0" : "dev";
function credvaneUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`"${raw}" is not a Credvane address; use https://credvane.example.com`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`"${raw}" is not a Credvane address; use https://credvane.example.com`);
  }
  if (u.protocol === "http:" && !isLoopback(u.hostname)) {
    throw new Error(`refusing to send a token over plain HTTP to ${u.host}; use https://`);
  }
  if (u.search || u.hash || u.username || u.password) {
    throw new Error(`"${raw}" is not a Credvane address; give the address only, like https://credvane.example.com`);
  }
  return u.href.replace(/\/+$/, "");
}
function isLoopback(host) {
  const h = host.replace(/^\[|\]$/g, "");
  return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\./.test(h);
}
function audienceFor(base, identity) {
  return `${base}/w/${identity}`;
}
var CredvaneError = class extends Error {
};
function describeStatus(status, spec, serverMessage, token) {
  const server = serverMessage ? ` (Credvane said: ${serverMessage})` : "";
  switch (status) {
    case 401:
      return `Credvane did not trust the OIDC token: no enabled trust policy names its issuer (the issuer is not configured, or its policies are switched off), the token is expired or not yet valid, or its signature does not check${server}.${describeClaims(token)}`;
    case 403:
      return `no trust policy lets this token read "${spec}"${server}. Compare the policy's issuer, audience and claims with the token's:${describeClaims(token)}`;
    case 404:
      return `the identity holds no active credential for "${spec}"${server}`;
    case 409:
      return `several trust policies match this token; name one with the policy input${server}`;
    case 429:
      return `Credvane is limiting requests; try again shortly${server}`;
  }
  return `Credvane answered ${status}${server}`;
}
async function readCredential(base, token, spec, policy) {
  const url = new URL(`${base}${API_PATH}${encodeURIComponent(spec)}`);
  if (policy) url.searchParams.set("policy", policy);
  let res;
  try {
    res = await fetch(url, {
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/json",
        "User-Agent": `credvane-action/${ACTION_VERSION}`
      },
      redirect: "manual",
      signal: AbortSignal.timeout(3e4)
    });
  } catch (e) {
    const cause = e.cause?.message ?? e.message;
    throw new CredvaneError(`could not reach Credvane at ${base}: ${cause}`);
  }
  if (res.status >= 300 && res.status < 400) {
    throw new CredvaneError(
      `Credvane answered with a redirect (${res.status}) to "${res.headers.get("location") ?? ""}"; check the address (it is not followed)`
    );
  }
  const text = await res.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = void 0;
  }
  if (res.status !== 200) {
    const message = typeof body?.message === "string" ? body.message : "";
    throw new CredvaneError(describeStatus(res.status, spec, message, token));
  }
  if (typeof body?.value !== "string") {
    throw new CredvaneError(`Credvane's answer was not the expected JSON; is ${base} a Credvane server?`);
  }
  return body.value;
}

// src/runner.ts
import { appendFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
var processRunner = {
  env: process.env,
  log: (line) => process.stdout.write(line + "\n")
};
function input(runner, name) {
  return (runner.env[`INPUT_${name.replace(/ /g, "_").toUpperCase()}`] ?? "").trim();
}
function escapeData(s) {
  return s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function mask(runner, value) {
  const parts = /* @__PURE__ */ new Set();
  for (const line of value.replace(/\r\n/g, "\n").split("\n")) {
    const t = line.trim();
    if (t) parts.add(t);
  }
  if (value.trim()) parts.add(value);
  for (const p of parts) runner.log(`::add-mask::${escapeData(p)}`);
}
function error(runner, message) {
  runner.log(`::error::${escapeData(message)}`);
}
function delimiter(values) {
  for (; ; ) {
    const d = `CREDVANE_${randomBytes(12).toString("hex")}`;
    if (!values.some((v) => v.includes(d))) return d;
  }
}
function appendToFile(runner, variable, pairs) {
  const path = runner.env[variable];
  if (!path) throw new Error(`$${variable} is not set; is this running in an Actions job?`);
  let text = "";
  for (const [name, value] of pairs) {
    const d = delimiter([value]);
    text += `${name}<<${d}
${value}
${d}
`;
  }
  appendFileSync(path, text, { encoding: "utf8", mode: 384 });
}

// src/action.ts
var ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
function defaultName(spec) {
  const n = spec.replace(/[-.]/g, "_").toUpperCase();
  if (!ENV_NAME.test(n)) {
    throw new Error(`spec "${spec}" does not make a valid variable name; map it explicitly: ${spec}=NAME`);
  }
  return n;
}
function parseCredentials(text) {
  const out = [];
  const names = /* @__PURE__ */ new Set();
  for (const raw of text.split("\n")) {
    const line = raw.replace(/#.*/, "");
    for (const item of line.split(/[\s,]+/).filter(Boolean)) {
      const eq = item.indexOf("=");
      const spec = eq < 0 ? item : item.slice(0, eq);
      if (!spec) throw new Error(`"${item}": expected spec-key or spec-key=NAME`);
      const name = eq < 0 ? defaultName(spec) : item.slice(eq + 1);
      if (!ENV_NAME.test(name)) throw new Error(`"${name}" is not a valid environment variable name`);
      if (names.has(name)) throw new Error(`${name} is set twice; map one of them to another name`);
      names.add(name);
      out.push({ spec, name });
    }
  }
  if (out.length === 0) throw new Error("the credentials input names no spec keys");
  return out;
}
async function run(runner) {
  const rawUrl = input(runner, "url");
  if (!rawUrl) throw new Error("the url input is required");
  const base = credvaneUrl(rawUrl);
  const identity = input(runner, "identity");
  let audience = input(runner, "audience");
  if (!audience) {
    if (!identity) throw new Error("set the identity input (the audience is <url>/w/<identity>), or audience");
    if (!/^[A-Za-z0-9-]+$/.test(identity)) throw new Error(`the identity input "${identity}" is not an identity id`);
    audience = audienceFor(base, identity);
  }
  const mappings = parseCredentials(input(runner, "credentials"));
  const policy = input(runner, "policy");
  const exportTo = input(runner, "export") || "env";
  if (exportTo !== "env" && exportTo !== "output") {
    throw new Error(`export is env or output, not "${exportTo}"`);
  }
  const token = await requestToken(runner, audience);
  mask(runner, token);
  const values = /* @__PURE__ */ new Map();
  for (const { spec } of mappings) {
    if (values.has(spec)) continue;
    const value = await readCredential(base, token, spec, policy);
    mask(runner, value);
    values.set(spec, value);
  }
  const pairs = mappings.map(({ spec, name }) => [name, values.get(spec)]);
  if (exportTo === "env") {
    appendToFile(runner, "GITHUB_ENV", pairs);
  } else {
    appendToFile(runner, "GITHUB_OUTPUT", [["credentials", JSON.stringify(Object.fromEntries(pairs))]]);
  }
  runner.log(
    `Read ${pairs.length} credential${pairs.length === 1 ? "" : "s"} from Credvane into ` + (exportTo === "env" ? "the environment: " : "the credentials output: ") + pairs.map(([n]) => n).join(", ")
  );
}

// src/index.ts
run(processRunner).catch((e) => {
  error(processRunner, e instanceof Error ? e.message : String(e));
  process.exitCode = 1;
});
