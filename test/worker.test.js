import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { extractVerificationCode } from "../src/index.js";

// Safety net: any Cloudflare API call that is not routed through mockCloudflare
// fails loudly instead of reaching the network.
const realFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  if (String(input).includes("api.cloudflare.com") || String(input).includes("challenges.cloudflare.com")) {
    return Promise.reject(new Error(`unmocked Cloudflare call in tests: ${String(input)}`));
  }
  return realFetch(input, init);
};

// Minimal in-memory KV mock implementing the subset of the KV API we use.
class MockKV {
  constructor() {
    this.store = new Map();
    this.listCalls = 0; // counts KV list() scans, to prove cache hits
    this.deleteCalls = 0;
  }
  async put(key, value) {
    this.store.set(key, String(value));
  }
  async get(key, type) {
    const value = this.store.get(key);
    if (value === undefined) return null;
    return type === "json" ? JSON.parse(value) : value;
  }
  async delete(key) {
    this.deleteCalls++;
    this.store.delete(key);
  }
  async list({ prefix = "", limit = 1000 } = {}) {
    this.listCalls++;
    const names = [...this.store.keys()]
      .filter((k) => k.startsWith(prefix))
      .sort()
      .slice(0, limit);
    return { keys: names.map((name) => ({ name })), list_complete: true };
  }
}

function fakeMessage(rawText, { from = "alice@example.com", to = "hello@example.com", subject = "Hello <script>alert(1)</script>" } = {}) {
  const encoder = new TextEncoder();
  const bytes = encoder.encode(rawText);
  return {
    from,
    to,
    rawSize: bytes.byteLength,
    headers: new Headers({
      subject,
      "message-id": "<test-1@example.com>",
      date: "Mon, 29 Dec 2026 00:00:00 +0000",
    }),
    raw: new Response(bytes).body,
    async forward() {},
  };
}

const RAW_EMAIL = [
  "From: Alice <alice@example.com>",
  "To: hello@example.com",
  "Subject: Hello <script>alert(1)</script>",
  "Message-ID: <test-1@example.com>",
  "Content-Type: text/plain; charset=utf-8",
  "",
  "This is the body.",
  "Second line.",
].join("\r\n");

function getSetCookie(res) {
  if (typeof res.headers.getSetCookie === "function") {
    return res.headers.getSetCookie();
  }
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

function sessionValueFrom(setCookie) {
  const m = setCookie.match(/inbox_session=([^;]+)/);
  return m ? m[1] : null;
}

test("email() parses and stores a message, fetch() lists and renders it safely", async () => {
  const env = { MAILBOX: new MockKV(), FORWARD_TO: "" };

  await worker.email(fakeMessage(RAW_EMAIL), env, { waitUntil() {} });

  // JSON list endpoint
  const listRes = await worker.fetch(new Request("http://localhost/api/emails"), env);
  assert.equal(listRes.status, 200);
  const listJson = await listRes.json();
  assert.equal(listJson.count, 1);
  assert.equal(listJson.emails[0].from.includes("alice@example.com"), true);
  assert.match(listJson.emails[0].preview, /This is the body/);

  const id = listJson.emails[0].id;

  // Detail page renders the body and escapes the malicious subject.
  const detailRes = await worker.fetch(new Request(`http://localhost/mail/${id}`), env);
  assert.equal(detailRes.status, 200);
  const detailHtml = await detailRes.text();
  assert.match(detailHtml, /This is the body/);
  assert.match(detailHtml, /&lt;script&gt;/);
  assert.doesNotMatch(detailHtml, /<script>alert\(1\)<\/script>/);

  // Search
  const searchRes = await worker.fetch(new Request("http://localhost/?q=body"), env);
  const searchHtml = await searchRes.text();
  assert.match(searchHtml, /This is the body/);

  // Delete via API
  const deleteRes = await worker.fetch(
    new Request(`http://localhost/api/emails/${id}`, { method: "DELETE" }),
    env,
  );
  assert.equal(deleteRes.status, 200);
  const afterRes = await worker.fetch(new Request("http://localhost/api/emails"), env);
  assert.equal((await afterRes.json()).count, 0);
});

test("without INBOX_PASSWORD the inbox stays public", async () => {
  const env = { MAILBOX: new MockKV() };

  const res = await worker.fetch(new Request("http://localhost/"), env);
  assert.equal(res.status, 200);

  // /login bounces straight back to the inbox when no password is configured.
  const login = await worker.fetch(new Request("http://localhost/login"), env);
  assert.equal(login.status, 303);
  assert.equal(new URL(login.headers.get("location"), "http://localhost").pathname, "/");
});

test("unauthenticated web pages redirect to /login, /api/* returns 401", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };

  const root = await worker.fetch(new Request("http://localhost/"), env);
  assert.equal(root.status, 303);
  const loginUrl = new URL(root.headers.get("location"), "http://localhost");
  assert.equal(loginUrl.pathname, "/login");
  // "/" is the default next, so it is not echoed back.
  assert.equal(loginUrl.searchParams.get("next"), null);

  const mail = await worker.fetch(new Request("http://localhost/mail/abc"), env);
  assert.equal(mail.status, 303);
  const mailLoginUrl = new URL(mail.headers.get("location"), "http://localhost");
  assert.equal(mailLoginUrl.pathname, "/login");
  assert.equal(mailLoginUrl.searchParams.get("next"), "/mail/abc");

  const api = await worker.fetch(new Request("http://localhost/api/emails"), env);
  assert.equal(api.status, 401);
  assert.match(api.headers.get("www-authenticate") || "", /Basic/);

  // Health check stays public.
  const health = await worker.fetch(new Request("http://localhost/health"), env);
  assert.equal(health.status, 200);
});

test("login page renders, wrong password errors, correct password sets HttpOnly cookie", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };

  const loginPage = await worker.fetch(new Request("http://localhost/login"), env);
  assert.equal(loginPage.status, 200);
  const loginHtml = await loginPage.text();
  assert.match(loginHtml, /<input[^>]*type="password"/);
  assert.match(loginHtml, /name="password"/);
  assert.match(loginHtml, /登录/);

  const post = (body) =>
    worker.fetch(
      new Request("http://localhost/login", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      }),
      env,
    );

  // Wrong password: redirect back with an error flag and no cookie.
  const bad = await post("password=wrong&next=%2F");
  assert.equal(bad.status, 303);
  const badLocation = new URL(bad.headers.get("location"), "http://localhost");
  assert.equal(badLocation.pathname, "/login");
  assert.equal(badLocation.searchParams.get("error"), "1");
  assert.equal(getSetCookie(bad).length, 0);

  const badPage = await worker.fetch(new Request("http://localhost/login?error=1"), env);
  assert.equal(badPage.status, 200);
  assert.match(await badPage.text(), /密码错误/);

  // Correct password: redirect to the inbox and set a signed HttpOnly cookie.
  const good = await post("password=s3cret&next=%2F");
  assert.equal(good.status, 303);
  assert.equal(new URL(good.headers.get("location"), "http://localhost").pathname, "/");
  const [setCookie] = getSetCookie(good);
  assert.ok(setCookie);
  assert.match(setCookie, /inbox_session=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Path=\//);
  assert.match(setCookie, /SameSite=Lax/);
  assert.doesNotMatch(setCookie, /s3cret/);

  const value = sessionValueFrom(setCookie);
  assert.ok(value);

  // The session cookie unlocks the web UI and the API.
  const authed = await worker.fetch(
    new Request("http://localhost/", { headers: { Cookie: `inbox_session=${value}` } }),
    env,
  );
  assert.equal(authed.status, 200);
  assert.match(await authed.text(), /退出登录/);

  const authedApi = await worker.fetch(
    new Request("http://localhost/api/emails", { headers: { Cookie: `inbox_session=${value}` } }),
    env,
  );
  assert.equal(authedApi.status, 200);

  // Already signed in: /login bounces back to the inbox.
  const already = await worker.fetch(
    new Request("http://localhost/login", { headers: { Cookie: `inbox_session=${value}` } }),
    env,
  );
  assert.equal(already.status, 303);
  assert.equal(new URL(already.headers.get("location"), "http://localhost").pathname, "/");

  // Forged cookies are rejected.
  const forged = await worker.fetch(
    new Request("http://localhost/", {
      headers: { Cookie: `inbox_session=${Date.now() + 86400000}.${"0".repeat(64)}` },
    }),
    env,
  );
  assert.equal(forged.status, 303);
  assert.equal(new URL(forged.headers.get("location"), "http://localhost").pathname, "/login");
});

test("logout clears the session cookie", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };

  const good = await worker.fetch(
    new Request("http://localhost/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "password=s3cret",
    }),
    env,
  );
  const session = sessionValueFrom(getSetCookie(good)[0]);
  assert.ok(session);

  const logout = await worker.fetch(new Request("http://localhost/logout", { method: "POST" }), env);
  assert.equal(logout.status, 303);
  assert.equal(new URL(logout.headers.get("location"), "http://localhost").pathname, "/login");
  const [clear] = getSetCookie(logout);
  assert.match(clear, /inbox_session=;/);
  assert.match(clear, /Max-Age=0/);
  assert.equal(clear.includes(session), false);
});

test("HTTP Basic Auth works for /api/* only, so web logout cannot be undone by cached credentials", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };

  const creds = Buffer.from("admin:s3cret").toString("base64");
  const web = await worker.fetch(
    new Request("http://localhost/", { headers: { Authorization: `Basic ${creds}` } }),
    env,
  );
  assert.equal(web.status, 303);
  assert.equal(new URL(web.headers.get("location"), "http://localhost").pathname, "/login");

  const api = await worker.fetch(
    new Request("http://localhost/api/emails", { headers: { Authorization: `Basic ${creds}` } }),
    env,
  );
  assert.equal(api.status, 200);
});

/* ------------------------------- test helpers ------------------------------- */

async function seedEmail(env, subject, body) {
  const raw = [
    "From: Alice <alice@example.com>",
    "To: hello@example.com",
    `Subject: ${subject}`,
    `Message-ID: <${subject}@example.com>`,
    "Content-Type: text/plain; charset=utf-8",
    "",
    body,
  ].join("\r\n");
  await worker.email(fakeMessage(raw, { subject }), env, { waitUntil() {} });
}

// In-memory stand-in for caches.default (the Workers Cache API).
function installCacheMock() {
  const store = new Map();
  const cache = {
    async match(req) {
      const hit = store.get(req.url);
      return hit === undefined
        ? undefined
        : new Response(hit, { headers: { "Content-Type": "application/json" } });
    },
    async put(req, res) {
      store.set(req.url, await res.text());
    },
    async delete(req) {
      return store.delete(req.url);
    },
  };
  const previous = globalThis.caches;
  globalThis.caches = { default: cache };
  return () => {
    if (previous === undefined) delete globalThis.caches;
    else globalThis.caches = previous;
  };
}

/**
 * Replaces global fetch for Cloudflare API calls. `routes` maps
 * "METHOD /path?query" (path relative to /client/v4) to a function returning
 * { status?, result?, errors? }. Unmatched calls fail the test loudly.
 */
function mockCloudflare(routes) {
  const calls = [];
  const previous = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    const method = init.method || "GET";
    const key = `${method} ${url.pathname.replace("/client/v4", "")}${url.search}`;
    calls.push({
      key,
      body: init.body ? JSON.parse(init.body) : undefined,
      auth: init.headers?.Authorization,
    });
    const pathKey = `${method} ${url.pathname.replace("/client/v4", "")}`;
    const respond = routes[key] || routes[pathKey];
    if (!respond) {
      return new Response(JSON.stringify({ success: false, errors: [{ code: 9999, message: `unmocked ${key}` }] }), { status: 500 });
    }
    const { status = 200, result = null, errors = [], result_info } = respond(url);
    return new Response(
      JSON.stringify({ success: status < 400 && errors.length === 0, errors, result, ...(result_info ? { result_info } : {}) }),
      { status, headers: { "Content-Type": "application/json" } },
    );
  };
  return {
    calls,
    restore() {
      globalThis.fetch = previous;
    },
  };
}

const ZONE = { id: "zone123", name: "ids.loc.cc", account: { id: "acc456" } };

async function loginCookieFor(env) {
  const res = await worker.fetch(
    new Request("http://localhost/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `password=${encodeURIComponent(env.INBOX_PASSWORD)}`,
    }),
    env,
  );
  return `inbox_session=${sessionValueFrom(getSetCookie(res)[0])}`;
}

async function getSettings(env, cookie) {
  const res = await worker.fetch(
    new Request("http://localhost/settings?domain=ids.loc.cc", { headers: { Cookie: cookie } }),
    env,
  );
  return { status: res.status, html: await res.text() };
}

function csrfFrom(html) {
  const m = html.match(/name="csrf" value="([0-9a-f]+)"/);
  assert.ok(m, "settings form should carry a csrf token");
  return m[1];
}

function settingsPost(env, cookie, fields, headers = {}) {
  return worker.fetch(
    new Request("http://localhost/settings", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookie,
        ...headers,
      },
      body: new URLSearchParams(fields).toString(),
    }),
    env,
  );
}

/* ---------------------------- list cache & refresh --------------------------- */

test("list cache: repeat refreshes hit the cache, force=1 bypasses it, ?q= is cached per query", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    await seedEmail(env, "first", "Body one");
    await seedEmail(env, "second", "Body two");
    const reads = env.MAILBOX.listCalls; // seeding also scans for retention

    const miss = await worker.fetch(new Request("http://localhost/"), env);
    assert.match(await miss.text(), /second/);
    assert.equal(env.MAILBOX.listCalls, reads, "list reads the one-key index, no KV scan");

    // Automatic refresh with nothing changed: served from cache, no KV scan.
    const hit = await worker.fetch(new Request("http://localhost/"), env);
    assert.match(await hit.text(), /second/);
    assert.equal(env.MAILBOX.listCalls, reads, "cache hit must not scan KV");

    // Manual refresh bypasses the cache.
    await worker.fetch(new Request("http://localhost/?force=1"), env);
    assert.equal(env.MAILBOX.listCalls, reads);

    // Each search query has its own entry.
    await worker.fetch(new Request("http://localhost/?q=two"), env);
    assert.equal(env.MAILBOX.listCalls, reads);
    await worker.fetch(new Request("http://localhost/?q=two"), env);
    assert.equal(env.MAILBOX.listCalls, reads);
  } finally {
    restore();
  }
});

test("list cache: new mail invalidates every cached list (default and ?q=) immediately", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    await seedEmail(env, "first", "alpha");
    await worker.fetch(new Request("http://localhost/"), env);
    await worker.fetch(new Request("http://localhost/?q=alpha"), env);

    await seedEmail(env, "second", "beta");
    const home = await worker.fetch(new Request("http://localhost/"), env);
    assert.match(await home.text(), /second/);
    const search = await worker.fetch(new Request("http://localhost/?q=alpha"), env);
    assert.match(await search.text(), /first/);
    const searchNew = await worker.fetch(new Request("http://localhost/?q=beta"), env);
    assert.match(await searchNew.text(), /second/);
  } finally {
    restore();
  }
});

test("list cache: deleting a mail purges the default list immediately", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    await seedEmail(env, "doomed", "bye");
    const api = await worker.fetch(new Request("http://localhost/api/emails"), env);
    const { emails } = await api.json();
    assert.equal(emails.length, 1);
    const id = emails[0].id;

    // Delete through the UI form path; the redirect target must not be stale.
    await worker.fetch(
      new Request(`http://localhost/mail/${id}`, { method: "POST" }),
      env,
    );
    const after = await worker.fetch(new Request("http://localhost/"), env);
    assert.doesNotMatch(await after.text(), /doomed/);

    // Re-cache, then delete through the API path.
    // New mail is hidden by the cache until a forced refresh (by design).
    await seedEmail(env, "again", "still here");
    await worker.fetch(new Request("http://localhost/?force=1"), env);
    const api2 = await (await worker.fetch(new Request("http://localhost/api/emails"), env)).json();
    await worker.fetch(
      new Request(`http://localhost/api/emails/${api2.emails[0].id}`, { method: "DELETE" }),
      env,
    );
    const after2 = await worker.fetch(new Request("http://localhost/"), env);
    assert.doesNotMatch(await after2.text(), /again/);
  } finally {
    restore();
  }
});

test("list page: refresh bar, manual refresh link keeps q, nonce-scoped script only on the list", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    await seedEmail(env, "hello world", "searchable body");

    const res = await worker.fetch(new Request("http://localhost/?q=searchable"), env);
    const csp = res.headers.get("content-security-policy");
    const nonce = csp.match(/script-src 'nonce-([0-9a-f]+)'/)?.[1];
    assert.ok(nonce, "list page CSP should allow exactly one nonce'd script");
    const html = await res.text();
    assert.match(html, new RegExp(`<script nonce="${nonce}">`));
    assert.match(html, /id="refresh-bar"/);
    assert.match(html, /上次刷新/);
    assert.match(html, /href="\/\?q=searchable&amp;force=1"/);
    assert.match(html, /id="search-q"/);
    // The search term is kept in the box so auto refresh can't drop it.
    assert.match(html, /name="q" value="searchable"/);

    // Detail page: no scripts at all.
    const id = (await (await worker.fetch(new Request("http://localhost/api/emails"), env)).json()).emails[0].id;
    const detail = await worker.fetch(new Request(`http://localhost/mail/${id}`), env);
    assert.equal(detail.headers.get("content-security-policy").includes("script-src"), false);
    assert.doesNotMatch(await detail.text(), /<script/);
  } finally {
    restore();
  }
});

/* ---------------------------------- settings --------------------------------- */

test("settings: requires login, redirects to /login when signed out", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };
  const res = await worker.fetch(new Request("http://localhost/settings"), env);
  assert.equal(res.status, 303);
  const loc = new URL(res.headers.get("location"), "http://localhost");
  assert.equal(loc.pathname, "/login");
  assert.equal(loc.searchParams.get("next"), "/settings");
});

test("settings: without INBOX_PASSWORD the page is disabled and POST is refused", async () => {
  const env = { MAILBOX: new MockKV(), CF_API_TOKEN: "cf_test_token_xyz" };
  const page = await worker.fetch(new Request("http://localhost/settings"), env);
  const html = await page.text();
  assert.match(html, /请先设置 INBOX_PASSWORD/);
  assert.doesNotMatch(html, /name="csrf"/);

  const post = await worker.fetch(
    new Request("http://localhost/settings", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "action=apply&confirm=1",
    }),
    env,
  );
  assert.equal(post.status, 403);
});

test("settings: shows defaults and missing-token guidance; POST without token makes no API calls", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };
  const cookie = await loginCookieFor(env);
  const { status, html } = await getSettings(env, cookie);
  assert.equal(status, 200);
  assert.doesNotMatch(html, /一键配置|检查状态/);
  assert.match(html, /未配置 CF_API_TOKEN/);
  assert.match(html, /Email Routing Rules · Edit/);
  assert.match(html, /Workers Scripts · Edit/);
  assert.match(html, /wrangler secret put CF_API_TOKEN/);

  const { html: tokenHtml } = await getSettings({ ...env, CF_API_TOKEN: "x" }, cookie);
  const mock = mockCloudflare({});
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(tokenHtml), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.equal(res.status, 400);
    assert.match(await res.text(), /未配置 CF_API_TOKEN/);
    assert.equal(mock.calls.length, 0);
  } finally {
    mock.restore();
  }
});

test("settings: CSRF — missing token or foreign Origin is rejected before any API call", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const csrf = csrfFrom(html);
  const base = { action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" };

  const mock = mockCloudflare({});
  try {
    const noToken = await settingsPost(env, cookie, base);
    assert.equal(noToken.status, 403);

    const badToken = await settingsPost(env, cookie, { ...base, csrf: "0".repeat(64) });
    assert.equal(badToken.status, 403);

    const crossSite = await settingsPost(env, cookie, { ...base, csrf }, { Origin: "https://evil.example" });
    assert.equal(crossSite.status, 403);
    assert.match(await crossSite.text(), /CSRF/);

    assert.equal(mock.calls.length, 0);
  } finally {
    mock.restore();
  }
});

test("settings: check reports all four items and never echoes the token", async () => {
  const env = {
    MAILBOX: new MockKV(),
    INBOX_PASSWORD: "s3cret",
    CF_API_TOKEN: "cf_test_token_DO_NOT_SHOW",
  };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  assert.doesNotMatch(html, /cf_test_token_DO_NOT_SHOW/);

  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone123/email/routing/rules": () => ({
      result: [{
        id: "r1",
        name: "ems",
        enabled: true,
        matchers: [{ type: "literal", field: "to", value: "ems@ids.loc.cc" }],
        actions: [{ type: "worker", value: ["cloudflare-email-inbox"] }],
      }],
    }),
    "GET /accounts/acc456/workers/domains": () => ({
      result: [{ hostname: "ems.ids.loc.cc", service: "cloudflare-email-inbox" }],
    }),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: { id: "ca1", enabled: false, actions: [{ type: "drop" }], matchers: [{ type: "all" }] } }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.equal(res.status, 200);
    const out = await res.text();
    assert.equal((out.match(/✓ 正常/g) || []).length, 4);
    assert.doesNotMatch(out, /cf_test_token_DO_NOT_SHOW/);
    assert.ok(mock.calls.length >= 4);
    for (const c of mock.calls) {
      assert.equal(c.auth, "Bearer cf_test_token_DO_NOT_SHOW");
    }
    assert.equal(mock.calls.every((c) => c.body === undefined), true, "check is read-only");
  } finally {
    mock.restore();
  }
});

test("settings: Cloudflare error messages are shown on the page, not swallowed", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);

  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({
      status: 403,
      errors: [{ code: 10000, message: "Authentication error" }],
    }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    const out = await res.text();
    assert.match(out, /\[10000\] Authentication error/);
    assert.match(out, /GET \/zones\?name=ids\.loc\.cc 失败/);
    // Dependent rows are skipped, not reported as passing.
    assert.match(out, /— 跳过/);
    assert.ok(mock.calls.length >= 1);
    assert.equal(mock.calls.every((c) => c.key === "GET /zones?name=ids.loc.cc"), true);
  } finally {
    mock.restore();
  }
});

test("settings: zone missing gives an actionable message", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({ "GET /zones?name=ids.loc.cc": () => ({ result: [] }) });
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.match(await res.text(), /未找到域名 ids\.loc\.cc 对应的 zone/);
  } finally {
    mock.restore();
  }
});

test("settings: apply requires the MX confirmation checkbox", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({});
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "apply", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.equal(res.status, 400);
    assert.match(await res.text(), /勾选确认/);
    assert.equal(mock.calls.length, 0);
  } finally {
    mock.restore();
  }
});

test("settings: apply enables routing, creates the Worker rule and binds the custom domain, in order", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);

  let enabled = false;
  let ruleCreated = false;
  let domainBound = false;
  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled } }),
    "POST /zones/zone123/email/routing/dns": () => {
      enabled = true;
      return { result: { enabled: true } };
    },
    "GET /zones/zone123/email/routing/rules": () => ({
      result: ruleCreated
        ? [{ id: "r1", name: "Send", enabled: true, matchers: [{ type: "literal", field: "to", value: "ems@ids.loc.cc" }], actions: [{ type: "worker", value: ["cloudflare-email-inbox"] }] }]
        : [],
    }),
    "POST /zones/zone123/email/routing/rules": () => {
      ruleCreated = true;
      return { result: { id: "r1" } };
    },
    "GET /accounts/acc456/workers/domains": () => ({
      result: domainBound ? [{ hostname: "ems.ids.loc.cc", service: "cloudflare-email-inbox" }] : [],
    }),
    "PUT /accounts/acc456/workers/domains": () => {
      domainBound = true;
      return { result: { hostname: "ems.ids.loc.cc" } };
    },
  });
  try {
    const res = await settingsPost(env, cookie, {
      csrf: csrfFrom(html),
      action: "apply",
      confirm: "1",
      domain: "ids.loc.cc",
      localPart: "ems",
      inboxUrl: "https://ems.ids.loc.cc/",
    });
    assert.equal(res.status, 200);
    const out = await res.text();
    assert.match(out, /配置执行结果/);
    assert.equal((out.match(/完成/g) || []).length >= 3, true);
    assert.equal((out.match(/✓ 正常/g) || []).length, 4);

    const writes = mock.calls.filter((c) => c.key.startsWith("POST") || c.key.startsWith("PUT"));
    assert.deepEqual(writes.map((c) => c.key), [
      "POST /zones/zone123/email/routing/dns",
      "POST /zones/zone123/email/routing/rules",
      "PUT /accounts/acc456/workers/domains",
    ]);
    assert.deepEqual(writes[0].body, { name: "ids.loc.cc" });
    assert.deepEqual(writes[1].body, {
      name: "Send ems@ids.loc.cc to cloudflare-email-inbox",
      enabled: true,
      matchers: [{ type: "literal", field: "to", value: "ems@ids.loc.cc" }],
      actions: [{ type: "worker", value: ["cloudflare-email-inbox"] }],
    });
    assert.deepEqual(writes[2].body, {
      hostname: "ems.ids.loc.cc",
      service: "cloudflare-email-inbox",
      zone_id: "zone123",
      zone_name: "ids.loc.cc",
      enabled: true,
      previews_enabled: false,
    });
  } finally {
    mock.restore();
  }
});

test("settings: apply stops at the first failing step and shows Cloudflare's message", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone123/email/routing/rules": () => ({ result: [] }),
    "POST /zones/zone123/email/routing/rules": () => ({
      status: 400,
      errors: [{ code: 2007, message: "Invalid Input: destination not allowed" }],
    }),
  });
  try {
    const res = await settingsPost(env, cookie, {
      csrf: csrfFrom(html),
      action: "apply",
      confirm: "1",
      domain: "ids.loc.cc",
      localPart: "ems",
      inboxUrl: "https://ems.ids.loc.cc/",
    });
    const out = await res.text();
    assert.match(out, /\[2007\] Invalid Input: destination not allowed/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("PUT")), false, "domain binding must not run after a failure");
  } finally {
    mock.restore();
  }
});

test("settings: apply never overwrites an existing rule that points elsewhere", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone123/email/routing/rules": () => ({
      result: [{ id: "old", name: "to-gmail", enabled: true, matchers: [{ type: "literal", field: "to", value: "ems@ids.loc.cc" }], actions: [{ type: "forward", value: ["me@gmail.com"] }] }],
    }),
  });
  try {
    const res = await settingsPost(env, cookie, {
      csrf: csrfFrom(html),
      action: "apply",
      confirm: "1",
      domain: "ids.loc.cc",
      localPart: "ems",
      inboxUrl: "https://ems.ids.loc.cc/",
    });
    const out = await res.text();
    assert.match(out, /未做修改/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("POST") || c.key.startsWith("PUT")), false);
  } finally {
    mock.restore();
  }
});

test("settings: invalid inputs are rejected before any API call", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const csrf = csrfFrom(html);
  const mock = mockCloudflare({});
  try {
    const http = await settingsPost(env, cookie, { csrf, action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "http://ems.ids.loc.cc/" });
    assert.equal(http.status, 400);
    assert.match(await http.text(), /https:\/\//);

    const other = await settingsPost(env, cookie, { csrf, action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://mail.other.com/" });
    assert.match(await other.text(), /子域名/);

    const badLocal = await settingsPost(env, cookie, { csrf, action: "check", domain: "ids.loc.cc", localPart: "e m s", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.match(await badLocal.text(), /本地部分/);

    assert.equal(mock.calls.length, 0);
  } finally {
    mock.restore();
  }
});

test("settings: same-origin POST is accepted behind a proxy where request.url differs from the browser URL", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({ "GET /zones?name=ids.loc.cc": () => ({ status: 403, errors: [{ code: 10000, message: "Authentication error" }] }) });
  try {
    // Worker sees http://localhost, the browser is on https://ems.ids.loc.cc.
    const res = await settingsPost(
      env,
      cookie,
      { csrf: csrfFrom(html), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" },
      { Origin: "https://ems.ids.loc.cc", Host: "ems.ids.loc.cc", "X-Forwarded-Proto": "https" },
    );
    assert.notEqual(res.status, 403);
    assert.ok(mock.calls.length >= 1, "request reached the Cloudflare step");
  } finally {
    mock.restore();
  }
});

test("settings: foreign Origin rejected; literal null Origin relies on the CSRF token", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const csrf = csrfFrom(html);
  const base = { csrf, action: "create_address", newLocal: "x", newDomain: "ids.loc.cc" };
  const mock = mockCloudflare({
    "GET /zones?name=ids.loc.cc": () => ({ result: [{ id: "zone1", name: "ids.loc.cc" }] }),
    "GET /zones/zone1/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone1/email/routing/rules": () => ({ result: [] }),
    "POST /zones/zone1/email/routing/rules": () => ({ result: { id: "r1" } }),
  });
  try {
    const hdrs = { Host: "ems.ids.loc.cc", "X-Forwarded-Proto": "https" };
    const evil = await settingsPost(env, cookie, base, { ...hdrs, Origin: "https://evil.example" });
    assert.equal(evil.status, 403);
    // Some browsers send Origin: null for same-site posts; with a valid
    // token (which a cross-site page cannot read) the post is accepted.
    const nul = await settingsPost(env, cookie, base, { ...hdrs, Origin: "null" });
    assert.notEqual(nul.status, 403);
    // Without a valid token, null Origin is still rejected.
    const nulBad = await settingsPost(env, cookie, { ...base, csrf: "0".repeat(64) }, { ...hdrs, Origin: "null" });
    assert.equal(nulBad.status, 403);
  } finally {
    mock.restore();
  }
});

test("settings: CF_ZONE_ID that points at another zone is refused", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_xyz", CF_ZONE_ID: "zone999" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  const mock = mockCloudflare({
    "GET /zones/zone999": () => ({ result: { id: "zone999", name: "other.com" } }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "check", domain: "ids.loc.cc", localPart: "ems", inboxUrl: "https://ems.ids.loc.cc/" });
    assert.match(await res.text(), /CF_ZONE_ID 对应的 zone 是 other\.com/);
  } finally {
    mock.restore();
  }
});


/* ------------------------------ mailbox management ----------------------------- */

const RULE_ENABLED_WORKER = (id, address) => ({
  id,
  name: `Send ${address} to cloudflare-email-inbox`,
  enabled: true,
  matchers: [{ type: "literal", field: "to", value: address }],
  actions: [{ type: "worker", value: ["cloudflare-email-inbox"] }],
});

const CATCH_ALL = {
  id: "catchall1",
  name: "Catch all",
  enabled: true,
  matchers: [{ type: "all" }],
  actions: [{ type: "forward", value: ["me@gmail.com"] }],
};

// Serves rules in pages of `per_page`, honouring `page` and `per_page`.
function pagedRules(all) {
  return (url) => {
    const page = Number(url.searchParams.get("page") || 1);
    const perPage = Number(url.searchParams.get("per_page") || 20);
    const slice = all.slice((page - 1) * perPage, page * perPage);
    return {
      result: slice,
      result_info: { page, per_page: perPage, count: slice.length, total_count: all.length },
    };
  };
}

async function mailboxEnv() {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", CF_API_TOKEN: "cf_test_token_mb" };
  const cookie = await loginCookieFor(env);
  const { html } = await getSettings(env, cookie);
  return { env, cookie, csrf: csrfFrom(html) };
}

// Routes with a `(url) => body` signature, so handlers can read the query.
function mockCloudflareUrl(routes) {
  const wrapped = {};
  for (const [key, fn] of Object.entries(routes)) {
    wrapped[key] = fn;
  }
  return mockCloudflare(wrapped);
}

test("mailbox: list reads every page of rules (120 rules across 3 pages)", async () => {
  const { env, cookie } = await mailboxEnv();
  const all = Array.from({ length: 120 }, (_, i) => RULE_ENABLED_WORKER(`r${i}`, `user${i}@ids.loc.cc`));
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) => pagedRules(all)(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const { html } = await getSettings(env, cookie);
    const res = await settingsPost(env, cookie, { csrf: csrfFrom(html), action: "create_address", newLocal: "x", newDomain: "ids.loc.cc" });
    assert.equal(res.status, 200);
    const pages = mock.calls.filter((c) => c.key.startsWith("GET /zones/zone123/email/routing/rules?"));
    const seen = new Set(pages.map((c) => c.key.split("?")[1]));
    for (const q of ["page=1&per_page=50", "page=2&per_page=50", "page=3&per_page=50"]) {
      assert.equal(seen.has(q), true, `should read ${q}`);
    }
    const out = await res.text();
    assert.match(out, /user119@ids\.loc\.cc/);
    assert.match(out, /共 120 条收信规则/);
  } finally {
    mock.restore();
  }
});

test("mailbox: catch-all is hidden from the list and cannot be deleted", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) =>
      pagedRules([RULE_ENABLED_WORKER("r1", "ems@ids.loc.cc"), CATCH_ALL])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const { html } = await getSettings(env, cookie);
    assert.doesNotMatch(html, /所有未匹配到具体规则的邮件/);
    assert.match(html, /id="rule-filter"/);
    assert.match(html, /class="rule-scroll"/);
    assert.equal((html.match(/value="delete_ask"/g) || []).length, 1, "only the normal rule is deletable");

    const res = await settingsPost(env, cookie, { csrf, action: "delete_ask", domain: "ids.loc.cc", ruleId: "catchall1" });
    const out = await res.text();
    assert.match(out, /catch-all 规则不能在此页面删除/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("DELETE")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: create succeeds when routing is on and the address is new", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  let created = false;
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone123/email/routing/rules": (url) =>
      pagedRules(created ? [RULE_ENABLED_WORKER("new1", "hello@ids.loc.cc")] : [])(url),
    "POST /zones/zone123/email/routing/rules": () => {
      created = true;
      return { result: { id: "new1" } };
    },
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "create_address", newLocal: "Hello", newDomain: "ids.loc.cc" });
    const out = await res.text();
    assert.match(out, /已新建 hello@ids\.loc\.cc/);
    assert.match(out, /hello@ids\.loc\.cc/); // refreshed list shows the new row
    const post = mock.calls.find((c) => c.key === "POST /zones/zone123/email/routing/rules");
    assert.deepEqual(post.body.matchers, [{ type: "literal", field: "to", value: "hello@ids.loc.cc" }]);
    assert.deepEqual(post.body.actions, [{ type: "worker", value: ["cloudflare-email-inbox"] }]);
  } finally {
    mock.restore();
  }
});

test("mailbox: create refuses an address that already exists and never overwrites it", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: true } }),
    "GET /zones/zone123/email/routing/rules": (url) =>
      pagedRules([{ ...RULE_ENABLED_WORKER("old", "hello@ids.loc.cc"), name: "to-gmail", actions: [{ type: "forward", value: ["me@gmail.com"] }] }])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "create_address", newLocal: "hello", newDomain: "ids.loc.cc" });
    const out = await res.text();
    assert.match(out, /地址 hello@ids\.loc\.cc 已存在/);
    assert.match(out, /未做修改/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("POST") || c.key.startsWith("PUT") || c.key.startsWith("DELETE")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: create asks the user to enable Email Routing first when it is off", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing": () => ({ result: { enabled: false } }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "create_address", newLocal: "hello", newDomain: "ids.loc.cc" });
    assert.match(await res.text(), /尚未开启，无法新建邮箱。请先在 Cloudflare 控制台开启/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("POST")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: delete asks for confirmation naming the address, and makes no DELETE call yet", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) => pagedRules([RULE_ENABLED_WORKER("r1", "ems@ids.loc.cc")])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "delete_ask", domain: "ids.loc.cc", ruleId: "r1" });
    const out = await res.text();
    assert.match(out, /确认删除收信地址 ems@ids\.loc\.cc/);
    assert.match(out, /name="confirmDelete" value="1"/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("DELETE")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: confirmed delete calls the API for that rule and refreshes the list", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  let deleted = false;
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) =>
      pagedRules(deleted ? [] : [RULE_ENABLED_WORKER("r1", "ems@ids.loc.cc")])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
    "DELETE /zones/zone123/email/routing/rules/r1": () => {
      deleted = true;
      return { result: { id: "r1" } };
    },
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "delete_rule", confirmDelete: "1", domain: "ids.loc.cc", ruleId: "r1" });
    const out = await res.text();
    assert.match(out, /已删除 ems@ids\.loc\.cc/);
    // The deleted rule's row is gone.
    assert.doesNotMatch(out, /<td>ems@ids\.loc\.cc<\/td>/);
    assert.match(out, /暂无 Email Routing 规则/);
    const del = mock.calls.filter((c) => c.key.startsWith("DELETE"));
    assert.equal(del.length, 1);
    assert.equal(del[0].key, "DELETE /zones/zone123/email/routing/rules/r1");
  } finally {
    mock.restore();
  }
});

test("mailbox: a failed delete shows Cloudflare's error verbatim", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) => pagedRules([RULE_ENABLED_WORKER("r1", "ems@ids.loc.cc")])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
    "DELETE /zones/zone123/email/routing/rules/r1": () => ({
      status: 400,
      errors: [{ code: 2020, message: "Invalid rule operation" }],
    }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "delete_rule", confirmDelete: "1", domain: "ids.loc.cc", ruleId: "r1" });
    const out = await res.text();
    assert.match(out, /\[2020\] Invalid rule operation/);
    assert.match(out, /DELETE \/zones\/zone123\/email\/routing\/rules\/r1 失败/);
  } finally {
    mock.restore();
  }
});

test("mailbox: delete refuses a rule that belongs to another domain", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) => pagedRules([RULE_ENABLED_WORKER("evil", "ems@other.com")])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "delete_rule", confirmDelete: "1", domain: "ids.loc.cc", ruleId: "evil" });
    assert.match(await res.text(), /不属于 ids\.loc\.cc，已拒绝删除/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("DELETE")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: delete without the confirm field is refused before any DELETE", async () => {
  const { env, cookie, csrf } = await mailboxEnv();
  const mock = mockCloudflareUrl({
    "GET /zones?name=ids.loc.cc": () => ({ result: [ZONE] }),
    "GET /zones/zone123/email/routing/rules": (url) => pagedRules([RULE_ENABLED_WORKER("r1", "ems@ids.loc.cc")])(url),
    "GET /zones/zone123/email/routing/rules/catch_all": () => ({ result: CATCH_ALL }),
  });
  try {
    const res = await settingsPost(env, cookie, { csrf, action: "delete_rule", domain: "ids.loc.cc", ruleId: "r1" });
    assert.match(await res.text(), /请先在确认框中确认删除/);
    assert.equal(mock.calls.some((c) => c.key.startsWith("DELETE")), false);
  } finally {
    mock.restore();
  }
});

test("mailbox: a forged POST without CSRF cannot create or delete", async () => {
  const { env, cookie } = await mailboxEnv();
  const mock = mockCloudflareUrl({});
  try {
    const res = await settingsPost(env, cookie, { action: "delete_rule", confirmDelete: "1", domain: "ids.loc.cc", ruleId: "r1" });
    assert.equal(res.status, 403);
    const res2 = await settingsPost(env, cookie, { action: "create_address", newLocal: "x", newDomain: "ids.loc.cc" });
    assert.equal(res2.status, 403);
    assert.equal(mock.calls.length, 0);
  } finally {
    mock.restore();
  }
});


/* ---------------------------- verification codes, Turnstile ---------------------------- */

test("verification code: keyword proximity finds the code and rejects years, phones and plain numbers", () => {
  const cases = [
    [["Your verification code is 123456.", ""], "123456"],
    [["【某站】验证码 052913 请勿泄露", ""], "052913"],
    [["", "您的验证码为 8371，5 分钟内有效"], "8371"],
    [["客服 1380013800", "验证码：778899"], "778899"],
    [["123456 是您的登录验证码", ""], "123456"],
    [["", "订单 123456 已发货，验证码 654321"], "654321"],
    [["验证码有效期至 2026 年 12 月 31 日", ""], null],
    [["验证码 13800138000", ""], null],
    [["", "订单 123456 已发货"], null],
    [["", "验证码 2026-12-31"], null],
    [["", "https://x.example/cb?code=ABC&id=12345"], null],
  ];
  for (const [[subject, text], expected] of cases) {
    assert.equal(extractVerificationCode(subject, text), expected, `${subject} | ${text}`);
  }
});

test("verification code: stored with the mail, shown on the card and on the detail page with a copy button", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    await seedEmail(env, "Your code", "您的验证码为 445566，5 分钟内有效。");

    const api = await (await worker.fetch(new Request("http://localhost/api/emails"), env)).json();
    assert.equal(api.emails[0].code, "445566");

    const listRes = await worker.fetch(new Request("http://localhost/"), env);
    const listHtml = await listRes.text();
    assert.match(listHtml, /<span class="code">445566<\/span>/);
    assert.match(listHtml, /class="copy-code" data-code="445566"/);

    const id = api.emails[0].id;
    const detail = await worker.fetch(new Request(`http://localhost/mail/${id}`), env);
    const nonce = detail.headers.get("content-security-policy").match(/script-src 'nonce-([0-9a-f]+)'/)?.[1];
    assert.ok(nonce, "detail page with a code allows one nonce'd script for the copy button");
    const detailHtml = await detail.text();
    assert.match(detailHtml, /<div class="code code-big">445566<\/div>/);
    assert.match(detailHtml, /class="copy-code" data-code="445566"/);
    assert.match(detailHtml, new RegExp(`<script nonce="${nonce}">`));
  } finally {
    restore();
  }
});

test("verification code: older index entries without a code render without errors", async () => {
  const restore = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    const old = {
      id: "1800000000001-old",
      receivedAt: "2026-12-01T00:00:00.000Z",
      from: "a@example.com",
      to: "ems@ids.loc.cc, Other <other@ids.loc.cc>",
      subject: "legacy mail",
      preview: "hi",
      attachments: 0,
      read: true,
    };
    await env.MAILBOX.put("index:emails", JSON.stringify([old]));

    const res = await worker.fetch(new Request("http://localhost/"), env);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /legacy mail/);
    assert.doesNotMatch(html, /class="copy-code"/);
  } finally {
    restore();
  }
});

/* ------------------------------ Turnstile on login ------------------------------ */

function turnstileEnv(extra = {}) {
  return {
    MAILBOX: new MockKV(),
    INBOX_PASSWORD: "s3cret",
    TURNSTILE_SITE_KEY: "0x4AAA-site",
    TURNSTILE_SECRET_KEY: "0x4AAA-secret",
    ...extra,
  };
}

// Answers Turnstile siteverify. `result` is true/false, or an Error to simulate a network failure.
function mockSiteverify(result) {
  const calls = [];
  const previous = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    if (String(input) === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      calls.push(new URLSearchParams(init.body));
      if (result instanceof Error) throw result;
      return new Response(JSON.stringify({ success: result }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return previous(input, init);
  };
  return {
    calls,
    restore() {
      globalThis.fetch = previous;
    },
  };
}

function postLogin(env, fields, headers = {}) {
  return worker.fetch(
    new Request("http://localhost/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(fields).toString(),
    }),
    env,
  );
}

test("turnstile: off unless both site key and secret are set; the login page and login flow are unchanged", async () => {
  const onlySite = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret", TURNSTILE_SITE_KEY: "0x4AAA-site" };
  const page = await worker.fetch(new Request("http://localhost/login"), onlySite);
  const html = await page.text();
  assert.doesNotMatch(html, /cf-turnstile/);
  assert.equal(page.headers.get("content-security-policy").includes("challenges.cloudflare.com"), false);

  const sv = mockSiteverify(true);
  try {
    const res = await postLogin(onlySite, { password: "s3cret" });
    assert.equal(res.status, 303);
    assert.equal(new URL(res.headers.get("location"), "http://localhost").pathname, "/");
    assert.equal(sv.calls.length, 0, "no siteverify call when Turnstile is off");
  } finally {
    sv.restore();
  }
});

test("turnstile: enabled login page shows the widget with the site key and allows only Cloudflare's challenge host", async () => {
  const env = turnstileEnv();
  const res = await worker.fetch(new Request("http://localhost/login"), env);
  const html = await res.text();
  assert.match(html, /class="cf-turnstile" data-sitekey="0x4AAA-site"/);
  assert.match(html, /src="https:\/\/challenges\.cloudflare\.com\/turnstile\/v0\/api\.js"/);
  assert.doesNotMatch(html, /0x4AAA-secret/, "the secret key must never be rendered");
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /script-src https:\/\/challenges\.cloudflare\.com/);
  assert.match(csp, /frame-src 'self' https:\/\/challenges\.cloudflare\.com/);
});

test("turnstile: a missing or rejected token refuses login before the password is checked", async () => {
  const env = turnstileEnv();
  const sv = mockSiteverify(false);
  try {
    const noToken = await postLogin(env, { password: "s3cret" });
    assert.equal(noToken.status, 303);
    assert.match(noToken.headers.get("location"), /error=captcha/);
    assert.equal(noToken.headers.get("set-cookie"), null);
    assert.equal(sv.calls.length, 0, "no token means no siteverify call");

    const rejected = await postLogin(env, { password: "s3cret", "cf-turnstile-response": "tok-bad" });
    assert.match(rejected.headers.get("location"), /error=captcha/);
    assert.equal(rejected.headers.get("set-cookie"), null);
    assert.equal(sv.calls.length, 1);
    assert.equal(sv.calls[0].get("secret"), "0x4AAA-secret");
    assert.equal(sv.calls[0].get("response"), "tok-bad");

    const page = await worker.fetch(new Request("http://localhost/login?error=captcha"), env);
    assert.match(await page.text(), /人机验证失败/);
  } finally {
    sv.restore();
  }
});

test("turnstile: a network failure to siteverify fails closed", async () => {
  const env = turnstileEnv();
  const sv = mockSiteverify(new Error("network down"));
  try {
    const res = await postLogin(env, { password: "s3cret", "cf-turnstile-response": "tok" });
    assert.match(res.headers.get("location"), /error=captcha/);
    assert.equal(res.headers.get("set-cookie"), null);
  } finally {
    sv.restore();
  }
});

test("turnstile: a verified token still needs the right password; success sets the session cookie", async () => {
  const env = turnstileEnv();
  const sv = mockSiteverify(true);
  try {
    const wrong = await postLogin(env, { password: "nope", "cf-turnstile-response": "tok-ok" });
    assert.match(wrong.headers.get("location"), /error=1/);
    assert.equal(wrong.headers.get("set-cookie"), null);

    const ok = await postLogin(env, { password: "s3cret", "cf-turnstile-response": "tok-ok" }, { "CF-Connecting-IP": "203.0.113.7" });
    assert.equal(ok.status, 303);
    assert.match(ok.headers.get("set-cookie"), /inbox_session=/);
    assert.match(ok.headers.get("set-cookie"), /HttpOnly/);
    assert.equal(sv.calls.length, 2);
    assert.equal(sv.calls[1].get("remoteip"), "203.0.113.7");
  } finally {
    sv.restore();
  }
});

/* --------------------------------- retention --------------------------------- */

// Gives each arrival a distinct, increasing timestamp so key order is arrival order.
function withMonotonicClock(start = 1_800_000_000_000) {
  const real = Date.now;
  let t = start;
  Date.now = () => (t += 1);
  return () => {
    Date.now = real;
  };
}

async function storedSubjects(env) {
  return [...env.MAILBOX.store.keys()]
    .filter((k) => k.startsWith("mail:"))
    .sort()
    .map((k) => JSON.parse(env.MAILBOX.store.get(k)).subject);
}

test("retention: 105 arrivals leave exactly the newest 100 and delete the oldest 5", async () => {
  const restoreClock = withMonotonicClock();
  const restoreCache = installCacheMock();
  try {
    const env = { MAILBOX: new MockKV() };
    for (let i = 0; i < 105; i++) {
      await seedEmail(env, `mail-${i}`, `body ${i}`);
    }
    const subjects = await storedSubjects(env);
    assert.equal(subjects.length, 100);
    assert.deepEqual(
      subjects,
      Array.from({ length: 100 }, (_, i) => `mail-${i + 5}`),
      "kept messages must be the newest 100, in arrival order",
    );

    // The list page and API show only what was kept.
    const api = await (await worker.fetch(new Request("http://localhost/api/emails"), env)).json();
    assert.equal(api.count, 100);
    const page = await (await worker.fetch(new Request("http://localhost/?force=1"), env)).text();
    assert.match(page, /mail-104/);
    assert.doesNotMatch(page, /mail-0</);
  } finally {
    restoreCache();
    restoreClock();
  }
});

test("retention: at steady state each arrival costs no list scan and one delete", async () => {
  const restoreClock = withMonotonicClock();
  try {
    const env = { MAILBOX: new MockKV() };
    for (let i = 0; i < 100; i++) await seedEmail(env, `full-${i}`, "x");
    assert.equal(env.MAILBOX.store.size, 101); // 100 mails + index key

    const lists = env.MAILBOX.listCalls;
    const deletes = env.MAILBOX.deleteCalls;
    await seedEmail(env, "overflow", "x");
    assert.equal(env.MAILBOX.listCalls - lists, 0, "retention uses the index, no list scan");
    assert.equal(env.MAILBOX.deleteCalls - deletes, 1, "only the single excess message is deleted");
    assert.equal(env.MAILBOX.store.size, 101);
    assert.equal((await storedSubjects(env)).at(-1), "overflow");
  } finally {
    restoreClock();
  }
});

test("retention: a store already over the cap is trimmed on the next arrival", async () => {
  const restoreClock = withMonotonicClock();
  try {
    const env = { MAILBOX: new MockKV() };
    // 130 legacy messages from before the cap existed (oldest first).
    for (let i = 0; i < 130; i++) {
      const ts = String(1_700_000_000_000 + i).padStart(13, "0");
      env.MAILBOX.store.set(
        `mail:${ts}-legacy${i}`,
        JSON.stringify({ id: `legacy${i}`, subject: `legacy-${i}`, receivedAt: new Date(1_700_000_000_000 + i).toISOString() }),
      );
    }
    await seedEmail(env, "newest", "x");
    const subjects = await storedSubjects(env);
    assert.equal(subjects.length, 100);
    assert.equal(subjects.at(-1), "newest");
    assert.equal(subjects.includes("legacy-30"), false, "oldest legacy messages are removed");
    assert.equal(subjects.includes("legacy-31"), true);
  } finally {
    restoreClock();
  }
});

test("retention: a failed delete does not fail delivery and is retried on the next arrival", async () => {
  const restoreClock = withMonotonicClock();
  try {
    const env = { MAILBOX: new MockKV() };
    for (let i = 0; i < 100; i++) await seedEmail(env, `ok-${i}`, "x");

    const realDelete = env.MAILBOX.delete.bind(env.MAILBOX);
    let failOnce = true;
    env.MAILBOX.delete = async (key) => {
      if (failOnce) {
        failOnce = false;
        throw new Error("transient KV error");
      }
      return realDelete(key);
    };
    // Must resolve normally even though the trim delete failed.
    await seedEmail(env, "during-error", "x");
    assert.equal(env.MAILBOX.store.size, 102); // orphan record + index

    await seedEmail(env, "after-error", "x");
    assert.equal(env.MAILBOX.store.size, 102);
  } finally {
    restoreClock();
  }
});

test("bulk: list shows multi-select controls; bulk-delete and clear-all work with CSRF", async () => {
  const env = { MAILBOX: new MockKV(), INBOX_PASSWORD: "s3cret" };
  const cookie = await loginCookieFor(env);
  await seedEmail(env, "one", "a");
  await seedEmail(env, "two", "b");
  await seedEmail(env, "three", "c");
  const list = await worker.fetch(new Request("http://localhost/", { headers: { Cookie: cookie } }), env);
  const html = await list.text();
  for (const label of ["多选", "全选", "删除", "清空"]) assert.match(html, new RegExp(label));
  const csrf = html.match(/data-csrf="([0-9a-f]+)"/)[1];
  const ids = [...env.MAILBOX.store.keys()].filter((k) => k.startsWith("mail:")).map((k) => k.replace("mail:", ""));

  const bad = await worker.fetch(new Request("http://localhost/bulk-delete", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
    body: new URLSearchParams([["csrf", "0".repeat(64)], ["id", ids[0]]]).toString(),
  }), env);
  assert.equal(bad.status, 403);
  assert.equal(env.MAILBOX.store.size, 4);

  const del = await worker.fetch(new Request("http://localhost/bulk-delete", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
    body: new URLSearchParams([["csrf", csrf], ["id", ids[0]], ["id", ids[1]]]).toString(),
  }), env);
  assert.equal(del.status, 303);
  assert.equal(env.MAILBOX.store.size, 2);

  const clear = await worker.fetch(new Request("http://localhost/clear-all", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie },
    body: new URLSearchParams([["csrf", csrf]]).toString(),
  }), env);
  assert.equal(clear.status, 303);
  assert.equal(env.MAILBOX.store.size, 1); // only the empty index key remains
});

test("read/unread: new mail is unread, opening detail marks it read", async () => {
  const env = { MAILBOX: new MockKV() };
  await seedEmail(env, "hello-read", "body");
  const list1 = await (await worker.fetch(new Request("http://localhost/"), env)).text();
  assert.match(list1, /未读/);
  const id = [...env.MAILBOX.store.keys()][0].replace("mail:", "");
  const detail = await worker.fetch(new Request(`http://localhost/mail/${encodeURIComponent(id)}`), env);
  assert.equal(detail.status, 200);
  const stored = JSON.parse(env.MAILBOX.store.get("mail:" + id));
  assert.ok(stored.readAt);
  const list2 = await (await worker.fetch(new Request("http://localhost/?force=1"), env)).text();
  assert.doesNotMatch(list2, /class="badge badge-unread"/);
});
