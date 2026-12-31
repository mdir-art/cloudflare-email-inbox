import PostalMime from "postal-mime";

/**
 * Cloudflare Email Worker inbox
 * --------------------------------
 * - email():  receives mail routed from Cloudflare Email Routing,
 *             parses it (postal-mime), stores it in KV.
 * - fetch():  serves a small protected web inbox (list / detail / search / delete).
 *
 * Required binding:
 * - MAILBOX (KV namespace)
 *
 * Optional environment variables:
 * - FORWARD_TO     verified destination address to also forward a copy to
 * - INBOX_PASSWORD if set, the web UI requires login: users sign in on /login
 *                  with this password and receive an HttpOnly session cookie
 *                  (HMAC-signed, 7-day expiry). HTTP Basic Auth with any
 *                  username and this password is still accepted. Set with:
 *                  npx wrangler secret put INBOX_PASSWORD
 * - CF_API_TOKEN   (secret) Cloudflare API token used by the /settings page to
 *                  check / configure Email Routing, the routing rule and the
 *                  Worker custom domain. Never displayed. See README.
 * - CF_ACCOUNT_ID  (var, optional) account id; discovered from the zone if empty
 * - CF_ZONE_ID     (var, optional) zone id; looked up by domain if empty
 * - TURNSTILE_SITE_KEY (var, optional) with TURNSTILE_SECRET_KEY (secret) turns on
 *                  Turnstile on the login page. Both must be set. See README.
 */

const KEY_PREFIX = "mail:";
const INDEX_KEY = "index:emails"; // one-key summary index: list reads cost 1 KV get
const LIST_LIMIT = 100;
const SCAN_LIMIT = 1000; // KV list scan cap for this starter project
const MAX_EMAILS = 100;  // retention cap: only the newest MAX_EMAILS messages are kept

export default {
  async email(message, env, ctx) {
    // message.raw is a one-time stream: buffer it once, then parse the buffer.
    const raw = await new Response(message.raw).arrayBuffer();

    let parsed = null;
    let parseError = null;
    try {
      parsed = await PostalMime.parse(raw);
    } catch (err) {
      parseError = String(err?.message || err);
      console.error("Failed to parse incoming email:", err);
    }

    const id = `${Date.now()}-${crypto.randomUUID()}`;
    const html = parsed?.html || "";
    const text = parsed?.text || (html ? htmlToText(html) : "");

    const record = {
      id,
      receivedAt: new Date().toISOString(),
      envelopeFrom: message.from || null,
      envelopeTo: message.to || null,
      from: parsed?.from || null,
      to: parsed?.to || [],
      cc: parsed?.cc || [],
      subject:
        parsed?.subject ||
        safeHeader(message, "subject") ||
        "(无主题)",
      text,
      html,
      messageId:
        parsed?.messageId || safeHeader(message, "message-id") || null,
      date: parsed?.date || safeHeader(message, "date") || null,
      headers: normalizeHeaders(parsed?.headers) || headersToObject(message.headers),
      attachments: (parsed?.attachments || []).map((a) => ({
        filename: a.filename || "unnamed",
        mimeType: a.mimeType || a.contentType || "application/octet-stream",
        size: byteLength(a.content),
        disposition: a.disposition || null,
        contentId: a.contentId || null,
      })),
      rawSize: message.rawSize ?? raw.byteLength,
      parseError,
      readAt: null,
    };

    record.code = extractVerificationCode(record.subject, text);

    try {
      await env.MAILBOX.put(KEY_PREFIX + id, JSON.stringify(record));
    } catch (err) {
      console.error("Failed to store email in KV:", err);
      throw err;
    }

    // Retention and cache invalidation run after the message is safely stored.
    // A failure here is logged, not thrown, so it can't cause a bounce.
    try {
      const items = await readIndex(env);
      const next = [toSummary(record), ...items.filter((i) => i.id !== record.id)];
      const excess = next.splice(MAX_EMAILS);
      await writeIndex(env, next);
      if (excess.length) {
        await Promise.allSettled(excess.map((i) => env.MAILBOX.delete(KEY_PREFIX + i.id)));
        console.log(JSON.stringify({ event: "retention_trimmed", removed: excess.length, keep: MAX_EMAILS }));
      }
    } catch (err) {
      console.error("Index update failed (rebuilt on next list):", err);
      try { await env.MAILBOX.delete(INDEX_KEY); } catch {}
    }
    await invalidateListCache();

    console.log(
      JSON.stringify({
        event: "email_received",
        id,
        from: record.envelopeFrom,
        to: record.envelopeTo,
        subject: record.subject,
        rawSize: record.rawSize,
      }),
    );

    // Optional: also forward a copy to a verified address.
    if (env.FORWARD_TO && typeof message.forward === "function") {
      try {
        await message.forward(env.FORWARD_TO);
      } catch (err) {
        console.error("Forwarding failed (mail is still stored in KV):", err);
      }
    }
  },

  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname === "/health") {
        return json({ ok: true, service: "cloudflare-email-inbox" });
      }

      if (!env.MAILBOX) {
        return json(
          { error: "MAILBOX KV binding is not configured. See README." },
          500,
        );
      }

      // Public auth endpoints.
      if (url.pathname === "/login") {
        if (request.method === "GET") {
          if (await isAuthorized(request, env)) {
            return Response.redirect(
              new URL(safeNext(url.searchParams.get("next")), url.origin),
              303,
            );
          }
          return htmlResponse(renderLogin(url, env), 200, { turnstile: turnstileEnabled(env) });
        }
        if (request.method === "POST") {
          return await handleLogin(request, env, url);
        }
        return htmlResponse(renderNotFound("方法不允许。"), 405);
      }

      if (url.pathname === "/logout") {
        if (request.method === "GET" || request.method === "POST") {
          return clearSession(url, env);
        }
        return htmlResponse(renderNotFound("方法不允许。"), 405);
      }

      // Basic Auth only for /api/*: browsers cache Basic credentials and keep
      // resending them, which would make web logout impossible.
      if (!(await isAuthorized(request, env, url.pathname.startsWith("/api/")))) {
        if (url.pathname.startsWith("/api/")) return unauthorized();
        return redirectToLogin(url);
      }

      const showLogout = Boolean(env.INBOX_PASSWORD);

      if (url.pathname === "/settings") {
        if (request.method === "GET") {
          return htmlResponse(await settingsPageForGet(env, url));
        }
        if (request.method === "POST") {
          return await handleSettingsPost(request, env, url);
        }
        return htmlResponse(renderNotFound("方法不允许。"), 405);
      }

      if (request.method === "GET" && url.pathname === "/") {
        const nonce = newNonce();
        return htmlResponse(await renderList(env, url, showLogout, nonce), 200, {
          scriptNonce: nonce,
        });
      }

      if (request.method === "GET" && url.pathname === "/api/emails") {
        const { fetchedAt, items } = await getList(env, url);
        return json({
          count: items.length,
          fetchedAt,
          emails: items,
        });
      }

      const apiMatch = url.pathname.match(/^\/api\/emails\/(.+)$/);
      if (apiMatch && request.method === "GET") {
        const record = await getRecord(env, safeDecode(apiMatch[1]));
        if (!record) return json({ error: "Not found" }, 404);
        return json(record);
      }
      if (apiMatch && request.method === "DELETE") {
        const id = safeDecode(apiMatch[1]);
        await env.MAILBOX.delete(KEY_PREFIX + id);
        await removeFromIndex(env, [id]);
        await invalidateListCache();
        return json({ ok: true, deleted: id });
      }

      if (request.method === "POST" && (url.pathname === "/bulk-delete" || url.pathname === "/clear-all")) {
        return await handleBulkDelete(request, env, url);
      }

      const mailMatch = url.pathname.match(/^\/mail\/(.+)$/);
      if (mailMatch && request.method === "GET") {
        const record = await getRecord(env, safeDecode(mailMatch[1]));
        if (!record) return htmlResponse(renderNotFound(), 404);
        if (!record.readAt) {
          record.readAt = new Date().toISOString();
          try {
            await env.MAILBOX.put(KEY_PREFIX + record.id, JSON.stringify(record));
            const items = await readIndex(env);
            await writeIndex(env, items.map((i) => (i.id === record.id ? { ...i, read: true } : i)));
            await invalidateListCache();
          } catch (err) {
            console.error("Failed to mark email as read:", err);
          }
        }
        const nonce = record.code ? newNonce() : "";
        return htmlResponse(renderDetail(record, showLogout, nonce), 200, { scriptNonce: nonce });
      }
      if (mailMatch && request.method === "POST") {
        // Form-friendly delete from the UI.
        const id = safeDecode(mailMatch[1]);
        await env.MAILBOX.delete(KEY_PREFIX + id);
        await removeFromIndex(env, [id]);
        await invalidateListCache();
        return Response.redirect(new URL("/", url.origin), 303);
      }

      return htmlResponse(renderNotFound(), 404);
    } catch (err) {
      console.error("Request failed:", err);
      if (url.pathname.startsWith("/api/")) {
        return json({ error: "Internal server error" }, 500);
      }
      return htmlResponse(renderNotFound("服务器内部错误，请查看 Worker 日志。"), 500);
    }
  },
};

/* ---------------------------------- storage --------------------------------- */

async function listKeys(env) {
  const keys = [];
  let cursor;
  do {
    const page = await env.MAILBOX.list({
      prefix: KEY_PREFIX,
      limit: SCAN_LIMIT,
      ...(cursor ? { cursor } : {}),
    });
    keys.push(...page.keys.map((k) => k.name));
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && keys.length < SCAN_LIMIT);
  return keys;
}


// Summary index stored in a single KV key. Listing/searching reads only this
// key (1 get) instead of listing keys + reading every record, which burned
// the free-tier KV quota. Rebuilt once from records if missing (migration).
async function readIndex(env) {
  try {
    const items = await env.MAILBOX.get(INDEX_KEY, "json");
    if (Array.isArray(items)) return items;
  } catch {}
  const keys = await listKeys(env);
  if (keys.length > MAX_EMAILS) {
    await Promise.allSettled(keys.slice(0, keys.length - MAX_EMAILS).map((k) => env.MAILBOX.delete(k)));
  }
  const records = await listRecords(env, "");
  const items = records.map(toSummary);
  try { await env.MAILBOX.put(INDEX_KEY, JSON.stringify(items)); } catch {}
  return items;
}

async function writeIndex(env, items) {
  await env.MAILBOX.put(INDEX_KEY, JSON.stringify(items.slice(0, MAX_EMAILS)));
}

async function removeFromIndex(env, ids) {
  const drop = new Set(ids);
  const items = await readIndex(env);
  await writeIndex(env, items.filter((i) => !drop.has(i.id)));
}

async function listRecords(env, rawQ) {
  const q = (rawQ || "").trim().toLowerCase();
  // Keys are prefixed with a millisecond timestamp, so reverse order = newest first.
  const keyNames = (await listKeys(env)).reverse();
  const candidates = keyNames.slice(0, q ? SCAN_LIMIT : LIST_LIMIT);

  const records = (
    await Promise.all(
      candidates.map(async (name) => {
        try {
          return await env.MAILBOX.get(name, "json");
        } catch {
          return null;
        }
      }),
    )
  ).filter(Boolean);

  const filtered = q
    ? records.filter((r) =>
        [r.subject, addressText(r.from), recipientsText(r.to), recipientsText(r.cc), r.text]
          .join("\n")
          .toLowerCase()
          .includes(q),
      )
    : records;

  return filtered.slice(0, LIST_LIMIT);
}

/* ---------------------- retention: keep newest MAX_EMAILS --------------------- */

// Keys start with a millisecond timestamp, so the KV list (lexicographic,
// ascending) returns the oldest messages first. Cost per arrival: one list call
// (names only, no per-key reads) plus one delete per message over the cap,
// which is normally exactly one. A failed delete is logged and retried on the
// next arrival. KV listing is eventually consistent, so a brand-new key may
// occasionally be missed; the next arrival catches up.
async function enforceRetention(env) {
  const keys = await listKeys(env);
  const excess = keys.length - MAX_EMAILS;
  if (excess <= 0) return 0;
  const doomed = keys.slice(0, excess);
  const results = await Promise.allSettled(doomed.map((name) => env.MAILBOX.delete(name)));
  const failed = results.filter((r) => r.status === "rejected").length;
  if (failed) console.error(`Retention: ${failed} delete(s) failed, retried on next email`);
  return excess - failed;
}

/* ------------------------------ list cache (15 s) ----------------------------- */

const LIST_CACHE_TTL = 15; // seconds; automatic page refreshes are served from here
const LIST_CACHE_HOST = "https://list-cache.internal";

function listCache() {
  return typeof caches !== "undefined" && caches.default ? caches.default : null;
}

// Each cached list is keyed by a generation token. Invalidation writes a new
// token, which makes every cached entry for every ?q= unreachable at once. The
// old entries simply expire within LIST_CACHE_TTL. No KV operations are needed.
async function currentGeneration(cache) {
  try {
    const hit = await cache.match(new Request(`${LIST_CACHE_HOST}/generation`));
    if (hit) return await hit.text();
  } catch (err) {
    console.error("List cache generation read failed:", err);
  }
  return "0";
}

function listCacheKey(generation, q) {
  return new Request(
    `${LIST_CACHE_HOST}/list?g=${encodeURIComponent(generation)}&q=${encodeURIComponent(q)}`,
  );
}

// Returns { fetchedAt, items } for the query in ?q=. ?force=1 bypasses the cache.
async function getList(env, url) {
  const q = (url.searchParams.get("q") || "").trim();
  const force = url.searchParams.get("force") === "1";
  const cache = listCache();

  let key = null;
  if (cache) {
    key = listCacheKey(await currentGeneration(cache), q);
    if (!force) {
      try {
        const hit = await cache.match(key);
        if (hit) return await hit.json();
      } catch (err) {
        console.error("List cache read failed, falling back to KV:", err);
      }
    }
  }

  const all = await readIndex(env);
  const ql = q.toLowerCase();
  const items = (ql
    ? all.filter((i) => [i.subject, i.from, i.to, i.preview].join("\n").toLowerCase().includes(ql))
    : all
  ).slice(0, LIST_LIMIT);
  const payload = { fetchedAt: new Date().toISOString(), items };

  if (cache && key) {
    try {
      await cache.put(
        key,
        new Response(JSON.stringify(payload), {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": `max-age=${LIST_CACHE_TTL}`,
          },
        }),
      );
    } catch (err) {
      console.error("List cache write failed:", err);
    }
  }
  return payload;
}

// Called after every change to the mailbox: new mail, trimming, and deletes.
async function invalidateListCache() {
  const cache = listCache();
  if (!cache) return;
  try {
    await cache.put(
      new Request(`${LIST_CACHE_HOST}/generation`),
      new Response(`${Date.now()}-${crypto.randomUUID()}`, {
        headers: { "Cache-Control": "max-age=86400" },
      }),
    );
  } catch (err) {
    console.error("List cache invalidation failed:", err);
  }
}

async function getRecord(env, id) {
  if (!id || id.includes("/") || id.includes("\\")) return null;
  return env.MAILBOX.get(KEY_PREFIX + id, "json");
}

function toSummary(r) {
  return {
    id: r.id,
    receivedAt: r.receivedAt,
    from: addressText(r.from) || r.envelopeFrom || "",
    to: recipientsText(r.to) || r.envelopeTo || "",
    subject: r.subject || "(无主题)",
    preview: (r.text || "").replace(/\s+/g, " ").trim().slice(0, 240),
    attachments: r.attachments?.length || 0,
    rawSize: r.rawSize ?? null,
    read: Boolean(r.readAt),
    code: r.code || null,
  };
}

/* ----------------------------------- views ---------------------------------- */


async function handleBulkDelete(request, env, url) {
  if (!isSameOriginPost(request, url)) {
    return htmlResponse(renderErrorPage("请求被拒绝", "请求来源与当前站点不一致，已拒绝（CSRF 防护）。"), 403);
  }
  let form;
  try { form = await request.formData(); } catch {
    return htmlResponse(renderErrorPage("请求无效", "表单解析失败。"), 400);
  }
  if (env.INBOX_PASSWORD) {
    const expected = await csrfToken(env);
    if (!safeEqual(String(form.get("csrf") ?? ""), expected)) {
      return htmlResponse(renderErrorPage("请求被拒绝", "表单已失效或缺少 CSRF 令牌，请刷新后重试。"), 403);
    }
  }
  if (url.pathname === "/clear-all") {
    const items = await readIndex(env);
    await Promise.allSettled(items.map((i) => env.MAILBOX.delete(KEY_PREFIX + i.id)));
    await writeIndex(env, []);
  } else {
    const ids = form.getAll("id").map(String).filter((id) => id && !id.includes("/"));
    await Promise.allSettled(ids.map((id) => env.MAILBOX.delete(KEY_PREFIX + id)));
    await removeFromIndex(env, ids);
  }
  await invalidateListCache();
  return Response.redirect(new URL("/", url.origin), 303);
}

// Copy-to-clipboard for verification codes. Used on the list and detail pages,
// both under a per-response nonce.
const COPY_CODE_SCRIPT = `
(function () {
  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest(".copy-code") : null;
    if (!btn) return;
    var code = btn.getAttribute("data-code") || "";
    var label = btn.getAttribute("data-label") || btn.textContent;
    btn.setAttribute("data-label", label);
    function done(ok) {
      btn.textContent = ok ? "已复制" : "复制失败，请手动选择";
      setTimeout(function () { btn.textContent = label; }, 1500);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(code).then(function () { done(true); }, function () { done(fallbackCopy(code)); });
    } else {
      done(fallbackCopy(code));
    }
  });
})();
`;

async function renderList(env, url, showLogout = false, nonce = "") {
  const q = (url.searchParams.get("q") || "").trim();
  const { fetchedAt, items: records } = await getList(env, url);
  const csrf = await csrfToken(env);

  const items = records
    .map((r) => {
      const href = "/mail/" + encodeURIComponent(r.id);
      const att =
        r.attachments > 0 ? `<span class="badge">附件 ${r.attachments}</span>` : "";
      const unread = !r.read;
      const codeRow = r.code
        ? `<div class="code-row"><span class="code">${escapeHtml(r.code)}</span><button type="button" class="copy-code" data-code="${escapeAttr(r.code)}">复制验证码</button></div>`
        : "";
      return `<article class="card${unread ? " unread" : " read"}">
        <label class="pick"><input type="checkbox" class="pick-box" value="${escapeAttr(r.id)}" /> 选择</label>
        <div class="card-head">
          <a class="subject" href="${escapeAttr(href)}">${unread ? `<span class="unread-dot" title="未读"></span>` : ""}${escapeHtml(r.subject || "(无主题)")}</a>
          ${unread ? `<span class="badge badge-unread">未读</span>` : ""}${att}
        </div>
        <div class="meta">
          <span>发件人：${escapeHtml(r.from || "-")}</span>
          <span>${escapeHtml(formatDate(r.receivedAt))}</span>
        </div>
        <p class="preview">${escapeHtml(r.preview)}</p>
        ${codeRow}
        <div class="actions">
          <a href="${escapeAttr(href)}">查看全文</a>
          <form method="post" action="${escapeAttr(href)}" class="inline-form">
            <button type="submit" class="danger">删除</button>
          </form>
        </div>
      </article>`;
    })
    .join("");

  const empty = `<div class="empty">
      <h2>收件箱是空的</h2>
      <p>配置好 Email Routing 后，发送一封测试邮件到该地址，邮件就会出现在这里。</p>
    </div>`;
  const refreshParams = new URLSearchParams();
  if (q) refreshParams.set("q", q);
  refreshParams.set("force", "1");
  const fetchedMs = Date.parse(fetchedAt) || Date.now();

  return page("收件箱", `
    <div class="list-head">
      <h1>收件箱 <span class="count">${records.length}</span>${records.some((r) => !r.read) ? ` <span class="count count-unread">${records.filter((r) => !r.read).length} 未读</span>` : ""}</h1>
      <div class="bulk-bar" data-csrf="${escapeAttr(csrf)}">
        <button type="button" id="bulk-toggle">多选</button>
        <button type="button" id="bulk-all" disabled>全选</button>
        <button type="button" id="bulk-delete" class="danger" disabled>删除</button>
        <button type="button" id="bulk-clear" class="danger">清空</button>
      </div>
    </div>
    <div class="refresh-bar" id="refresh-bar" data-fetched-at="${fetchedMs}">
      <span class="muted">上次刷新：<time datetime="${escapeAttr(fetchedAt)}" data-local>${escapeHtml(formatDate(fetchedAt))}</time></span>
      <span class="muted">每 15 秒自动刷新</span>
      <a class="btn" href="${escapeAttr("/?" + refreshParams.toString())}">刷新</a>
    </div>
    <form method="get" action="/" class="search">
      <input id="search-q" type="search" name="q" value="${escapeAttr(q)}" placeholder="搜索主题、发件人或正文…" />
      <button type="submit">搜索</button>
      ${q ? `<a href="/">清除搜索</a>` : ""}
    </form>
    ${records.length ? `<section class="list">${items}</section>` : empty}
  `, { logout: showLogout, script: nonce ? LIST_SCRIPT + COPY_CODE_SCRIPT : "", scriptNonce: nonce });
}

// Client-side behaviour for the list page only. Runs under a per-response nonce.
const LIST_SCRIPT = `
(function () {
  var INTERVAL_MS = 15000;
  var bar = document.getElementById("refresh-bar");
  var fetchedAt = Number(bar && bar.getAttribute("data-fetched-at")) || Date.now();
  var search = document.getElementById("search-q");
  var committed = search ? search.value : "";

  // Pause while the tab is in the background, or while the search box has
  // focus or holds text that has not been submitted yet.
  function shouldPause() {
    if (document.body.classList.contains("multi")) return true;
    if (document.hidden) return true;
    if (search && document.activeElement === search) return true;
    if (search && search.value !== committed) return true;
    return false;
  }

  function refresh() {
    if (shouldPause()) return;
    var u = new URL(location.href);
    u.searchParams.delete("force"); // automatic refreshes may use the server cache
    location.replace(u.toString()); // keeps ?q=... so the search term survives
  }

  setInterval(refresh, INTERVAL_MS);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && Date.now() - fetchedAt >= INTERVAL_MS) refresh();
  });

  var multi = false;
  var toggle = document.getElementById("bulk-toggle");
  var allBtn = document.getElementById("bulk-all");
  var delBtn = document.getElementById("bulk-delete");
  var clearBtn = document.getElementById("bulk-clear");
  var barEl = document.querySelector(".bulk-bar");
  function boxes() { return Array.prototype.slice.call(document.querySelectorAll(".pick-box")); }
  function syncBulk() {
    document.body.classList.toggle("multi", multi);
    var checked = boxes().filter(function (b) { return b.checked; }).length;
    if (allBtn) allBtn.disabled = !multi;
    if (delBtn) { delBtn.disabled = !multi || checked === 0; delBtn.textContent = checked ? "删除(" + checked + ")" : "删除"; }
    if (toggle) toggle.textContent = multi ? "取消多选" : "多选";
  }
  function submitBulk(path, ids) {
    var form = document.createElement("form");
    form.method = "post"; form.action = path;
    var csrf = document.createElement("input");
    csrf.type = "hidden"; csrf.name = "csrf";
    csrf.value = barEl ? barEl.getAttribute("data-csrf") || "" : "";
    form.appendChild(csrf);
    ids.forEach(function (id) {
      var input = document.createElement("input");
      input.type = "hidden"; input.name = "id"; input.value = id;
      form.appendChild(input);
    });
    document.body.appendChild(form);
    form.submit();
  }
  if (toggle) toggle.addEventListener("click", function () {
    multi = !multi;
    if (!multi) boxes().forEach(function (b) { b.checked = false; });
    syncBulk();
  });
  if (allBtn) allBtn.addEventListener("click", function () {
    var bs = boxes();
    var target = bs.some(function (b) { return !b.checked; });
    bs.forEach(function (b) { b.checked = target; });
    syncBulk();
  });
  boxes().forEach(function (b) { b.addEventListener("change", syncBulk); });
  if (delBtn) delBtn.addEventListener("click", function () {
    var ids = boxes().filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
    if (!ids.length) return;
    if (!confirm("确定删除选中的 " + ids.length + " 封邮件？")) return;
    submitBulk("/bulk-delete", ids);
  });
  if (clearBtn) clearBtn.addEventListener("click", function () {
    if (!confirm("确定清空收件箱全部邮件？此操作不可恢复。")) return;
    submitBulk("/clear-all", []);
  });
  syncBulk();

  document.querySelectorAll("time[data-local]").forEach(function (el) {
    var d = new Date(el.getAttribute("datetime"));
    if (!isNaN(d.getTime())) el.textContent = d.toLocaleString("zh-CN", { hour12: false });
  });
})();
`;

function renderDetail(r, showLogout = false, nonce = "") {
  const attachments = (r.attachments || []).length
    ? `<h2>附件</h2><ul class="attachments">${r.attachments
        .map(
          (a) =>
            `<li>${escapeHtml(a.filename)} <span class="muted">(${escapeHtml(a.mimeType)}, ${formatBytes(a.size)})</span></li>`,
        )
        .join("")}</ul>
       <p class="muted">当前版本只保存附件信息，不保存附件内容；如需下载附件，请升级到 R2 存储方案（见 README）。</p>`
    : "";

  const headers = Object.entries(r.headers || {})
    .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
    .join("");

  const bodyText = r.text || (r.html ? htmlToText(r.html) : "") || "(这封邮件没有可显示的文本正文)";
  // HTML mail (activation buttons etc.) renders in a sandboxed iframe: scripts
  // blocked, links open in a new tab. Plain-text mail gets clickable URLs.
  const bodyHtml = r.html
    ? `<iframe class="mail-frame" sandbox="allow-popups allow-popups-to-escape-sandbox" srcdoc="${escapeAttr('<base target="_blank">' + r.html)}"></iframe>`
    : `<pre class="body">${linkify(bodyText)}</pre>`;
  const parseWarning = r.parseError
    ? `<div class="warning">邮件解析出现问题：${escapeHtml(r.parseError)}。以下为尽力恢复的内容。</div>`
    : "";

  const codeBox = r.code
    ? `<div class="code-box">
      <div><div class="muted">验证码</div><div class="code code-big">${escapeHtml(r.code)}</div></div>
      <button type="button" class="copy-code" data-code="${escapeAttr(r.code)}">复制验证码</button>
    </div>`
    : "";

  return page(escapeHtml(r.subject || "(无主题)"), `
    <p><a href="/">← 返回收件箱</a></p>
    <h1 class="detail-subject">${escapeHtml(r.subject || "(无主题)")}</h1>
    ${parseWarning}
    ${codeBox}
    <table class="meta-table">
      <tr><th>发件人</th><td>${escapeHtml(addressText(r.from) || r.envelopeFrom || "-")}</td></tr>
      <tr><th>收件人</th><td>${escapeHtml(recipientsText(r.to) || r.envelopeTo || "-")}</td></tr>
      ${r.cc?.length ? `<tr><th>抄送</th><td>${escapeHtml(recipientsText(r.cc))}</td></tr>` : ""}
      <tr><th>日期</th><td>${escapeHtml(r.date || formatDate(r.receivedAt))}</td></tr>
      <tr><th>接收时间</th><td>${escapeHtml(formatDate(r.receivedAt))}</td></tr>
      ${r.messageId ? `<tr><th>Message-ID</th><td>${escapeHtml(r.messageId)}</td></tr>` : ""}
    </table>
    ${attachments}
    <h2>正文</h2>
    ${bodyHtml}
    <form method="post" action="/mail/${escapeAttr(encodeURIComponent(r.id))}" class="delete-form">
      <button type="submit" class="danger">删除这封邮件</button>
    </form>
    ${headers ? `<details><summary>原始邮件头</summary><table class="meta-table">${headers}</table></details>` : ""}
  `, { logout: showLogout, script: r.code && nonce ? COPY_CODE_SCRIPT : "", scriptNonce: nonce });
}

function renderNotFound(message = "页面不存在。") {
  return renderErrorPage("未找到", message);
}

function renderErrorPage(title, message) {
  return page(title, `<h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p><p><a href="/">返回收件箱</a></p>`);
}

// Browsers always send Origin on a POST. It is the scheme://host the user sees.
// Behind a proxy request.url can differ from that (other scheme or host), so
// the Host / X-Forwarded-* headers are also accepted. An attacker's page cannot
// make the browser send one of these as Origin.
function isSameOriginPost(request, url) {
  const origin = request.headers.get("origin");
  // No Origin, or the literal "null" some browsers/privacy modes send for a
  // same-site post: not proof of a cross-site post. The CSRF token check
  // below is the real guard; only an explicit foreign Origin is rejected.
  if (origin === null || origin === "null") return true;
  const allowed = new Set([url.origin]);
  const host = request.headers.get("x-forwarded-host") || request.headers.get("host");
  if (host) {
    const proto = (request.headers.get("x-forwarded-proto") || url.protocol.slice(0, -1)).split(",")[0].trim();
    allowed.add(`${proto}://${host.split(",")[0].trim()}`);
  }
  return allowed.has(origin);
}

function page(title, bodyHtml, { logout = false, script = "", scriptNonce = "" } = {}) {
  const topbar = logout
    ? `<div class="topbar"><a class="topbar-link" href="/">返回收件箱</a><a class="topbar-link" href="/settings">设置</a><form method="post" action="/logout" class="inline-form"><button type="submit" class="logout">退出登录</button></form></div>`
    : "";
  const scriptTag = script
    ? `<script nonce="${escapeAttr(scriptNonce)}">${script}</script>`
    : "";
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)} · 邮箱收件箱</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; background: #f6f7f9; color: #1f2430; }
  main { max-width: 960px; margin: 0 auto; padding: 24px 16px 64px; }
  h1 { font-size: 28px; margin: 8px 0 16px; }
  h2 { font-size: 18px; margin: 28px 0 10px; }
  a { color: #2563eb; }
  .count { font-size: 14px; background: #e0e7ff; color: #3730a3; border-radius: 999px; padding: 2px 10px; vertical-align: middle; }
  .search { display: flex; gap: 8px; align-items: center; margin-bottom: 20px; flex-wrap: wrap; }
  .search input { flex: 1; min-width: 220px; padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 15px; }
  button { padding: 9px 16px; border: 0; border-radius: 8px; background: #2563eb; color: #fff; cursor: pointer; font-size: 14px; }
  button.danger { background: #fff; color: #dc2626; border: 1px solid #fecaca; }
  .list { display: grid; gap: 12px; }
  .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 16px 18px; }
  .card-head { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .subject { font-size: 17px; font-weight: 600; text-decoration: none; color: #111827; word-break: break-word; }
  .subject:hover { color: #2563eb; }
  .badge { font-size: 12px; background: #fef3c7; color: #92400e; border-radius: 999px; padding: 2px 8px; white-space: nowrap; }
  .meta { display: flex; justify-content: space-between; gap: 12px; color: #64748b; font-size: 13px; margin: 8px 0; flex-wrap: wrap; }
  .card.unread { border-left: 4px solid #2563eb; background: #eff6ff; }
  .card.unread .subject { font-weight: 700; color: #111827; }
  .card.read .subject { font-weight: 400; color: #64748b; }
  .card.read .preview { color: #94a3b8; }
  .unread-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; background: #2563eb; margin-right: 8px; vertical-align: middle; }
  .badge-unread { background: #2563eb; color: #fff; }
  .count-unread { background: #2563eb; color: #fff; }
  .preview { color: #475569; margin: 6px 0 12px; line-height: 1.6; word-break: break-word; }
  .actions { display: flex; justify-content: space-between; align-items: center; }
  .inline-form { margin: 0; }
  .empty, .warning { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 24px; text-align: center; color: #475569; }
  .warning { background: #fffbeb; border-color: #fde68a; color: #92400e; text-align: left; margin-bottom: 16px; }
  .detail-subject { word-break: break-word; }
  .meta-table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; overflow: hidden; }
  .meta-table th, .meta-table td { text-align: left; padding: 10px 14px; border-bottom: 1px solid #eef2f7; font-size: 14px; vertical-align: top; word-break: break-word; }
  .meta-table th { width: 120px; color: #64748b; font-weight: 600; background: #f8fafc; }
  .mail-frame { display: block; width: 100%; height: 70vh; border: 1px solid #ddd; border-radius: 8px; background: #fff; }
  .code-row, .code-box { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .code-row { margin: 8px 0 0; }
  .code-box { justify-content: space-between; background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 12px; padding: 14px 18px; margin: 12px 0; }
  .code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 18px; font-weight: 700; letter-spacing: .12em; color: #047857; background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 8px; padding: 4px 10px; }
  .code-big { font-size: 28px; padding: 6px 14px; }
  .copy-code { background: #059669; }
  .turnstile-box { margin: 4px 0 12px; }
  .body { background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 18px; white-space: pre-wrap; word-break: break-word; font: inherit; line-height: 1.7; }
  .muted { color: #64748b; font-size: 13px; }
  .attachments li { margin: 6px 0; word-break: break-all; }
  .delete-form { margin: 20px 0; }
  details { margin-top: 24px; }
  summary { cursor: pointer; color: #2563eb; }
  details .meta-table { margin-top: 12px; }
  .topbar { display: flex; justify-content: flex-end; margin-bottom: 12px; }
  .logout { background: #fff; color: #475569; border: 1px solid #cbd5e1; }
  .login-box { max-width: 380px; margin: 56px auto; background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 28px; }
  .login-box h1 { font-size: 22px; margin: 0 0 8px; }
  .login-box .muted { margin: 0; }
  .login-form { display: flex; flex-direction: column; gap: 10px; margin-top: 20px; }
  .login-form label { font-size: 14px; color: #475569; }
  .login-form input { padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 15px; }
  .login-form button { width: 100%; }
  .login-box .warning { margin-top: 16px; }
  .topbar-link { display: inline-block; padding: 8px 14px; color: #475569; text-decoration: none; font-size: 14px; border: 1px solid #cbd5e1; border-radius: 8px; background: #fff; }
  .list-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  .bulk-bar { display: flex; gap: 8px; flex-wrap: wrap; }
  .bulk-bar button:disabled { opacity: .45; cursor: default; }
  .pick { display: none; font-size: 13px; color: #475569; margin-bottom: 8px; cursor: pointer; }
  body.multi .pick { display: block; }
  .refresh-bar { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; margin: 0 0 16px; font-size: 13px; }
  a.btn { display: inline-block; padding: 8px 16px; border-radius: 8px; background: #2563eb; color: #fff; text-decoration: none; font-size: 14px; }
  .settings-form { display: flex; flex-direction: column; gap: 10px; background: #fff; border: 1px solid #e5e7eb; border-radius: 12px; padding: 20px; }
  .settings-form label { font-size: 14px; color: #475569; }
  .settings-form input[type="text"], .settings-form input[type="url"] { padding: 10px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 15px; }
  .settings-form .actions-row { display: flex; gap: 8px; margin-top: 4px; }
  .alert-danger { margin-top: 12px; background: #fef2f2; border: 1px solid #fca5a5; border-radius: 12px; padding: 16px 18px; color: #7f1d1d; display: flex; flex-direction: column; gap: 10px; }
  .alert-danger p { margin: 0; line-height: 1.6; }
  .check-row { display: flex; gap: 8px; align-items: center; }
  button.danger-solid { background: #dc2626; align-self: flex-start; }
  .ok { color: #15803d; font-weight: 600; }
  .bad { color: #dc2626; font-weight: 600; }
  .skip { color: #64748b; }
  .warning ul { margin: 0; padding-left: 20px; }
  .warning p { margin: 8px 0 0; }
  .warning code, .muted code, .alert-danger code { background: rgba(0,0,0,0.05); padding: 1px 6px; border-radius: 6px; }
  .mail-table th, .mail-table td { vertical-align: middle; }
  .rule-scroll { max-height: 420px; overflow-y: auto; border: 1px solid #e5e7eb; border-radius: 12px; background: #fff; }
  .rule-scroll .mail-table { border: 0; border-radius: 0; }
  .rule-scroll .mail-table tr:first-child td { position: sticky; top: 0; background: #f8fafc; z-index: 1; }
  .mail-table tr:first-child td { background: #f8fafc; }
  .inline-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 14px; }
  .inline-row input { padding: 9px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 14px; min-width: 200px; }
  .inline-row label { font-size: 14px; color: #475569; }
  .notice-ok { background: #f0fdf4; border: 1px solid #86efac; color: #166534; border-radius: 12px; padding: 12px 16px; margin: 12px 0; }
  .badge-warn { font-size: 12px; background: #fef3c7; color: #92400e; border-radius: 999px; padding: 2px 8px; white-space: nowrap; }
  .btn-link { color: #475569; font-size: 14px; }
  button.danger { background: #fff; color: #dc2626; border: 1px solid #fecaca; }
</style>
</head>
<body>
<main>
${topbar}
${bodyHtml}
</main>
${scriptTag}
</body>
</html>`;
}

/* ----------------------------------- auth ----------------------------------- */

const SESSION_COOKIE = "inbox_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days

async function isAuthorized(request, env, allowBasic = false) {
  if (!env.INBOX_PASSWORD) return true;
  if (allowBasic && basicAuthMatches(request, env.INBOX_PASSWORD)) return true;
  return await sessionCookieValid(request, env.INBOX_PASSWORD);
}

function basicAuthMatches(request, password) {
  const header = request.headers.get("authorization") || "";
  if (!header.startsWith("Basic ")) return false;
  let decoded;
  try {
    decoded = atob(header.slice(6).trim());
  } catch {
    return false;
  }
  const idx = decoded.indexOf(":");
  if (idx < 0) return false;
  return safeEqual(decoded.slice(idx + 1), password);
}

async function sessionCookieValid(request, password) {
  const value = readCookie(request, SESSION_COOKIE);
  if (!value) return false;
  const dot = value.lastIndexOf(".");
  if (dot <= 0) return false;
  const expiry = value.slice(0, dot);
  const sig = value.slice(dot + 1);
  const expiryMs = Number(expiry);
  if (!Number.isFinite(expiryMs) || expiryMs <= Date.now()) return false;
  return safeEqual(sig, await signSession(password, expiryMs));
}

function readCookie(request, name) {
  const header = request.headers.get("cookie");
  if (!header) return null;
  const match = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return match ? match[1] : null;
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function signSession(password, expiryMs) {
  return hmacHex(password, String(expiryMs));
}

async function handleLogin(request, env, url) {
  if (!env.INBOX_PASSWORD) {
    return Response.redirect(new URL("/", url.origin), 303);
  }
  let password = "";
  let next = "/";
  let captchaToken = "";
  try {
    const form = await request.formData();
    password = String(form.get("password") ?? "");
    next = safeNext(form.get("next"));
    captchaToken = String(form.get("cf-turnstile-response") ?? "");
  } catch {
    password = "";
  }

  const loginRedirect = (error) => {
    const loginUrl = new URL("/login", url.origin);
    loginUrl.searchParams.set("error", error);
    if (next !== "/") loginUrl.searchParams.set("next", next);
    return Response.redirect(loginUrl, 303);
  };

  // Turnstile is checked first, so a bot never gets to try passwords.
  if (turnstileEnabled(env) && !(await verifyTurnstile(env, captchaToken, request))) {
    return loginRedirect("captcha");
  }
  if (!safeEqual(password, env.INBOX_PASSWORD)) {
    return loginRedirect("1");
  }
  const expiresMs = Date.now() + SESSION_TTL_SECONDS * 1000;
  const cookie = `${expiresMs}.${await signSession(env.INBOX_PASSWORD, expiresMs)}`;
  return new Response(null, {
    status: 303,
    headers: {
      Location: new URL(next, url.origin).toString(),
      "Set-Cookie": buildSessionCookie(cookie, SESSION_TTL_SECONDS, url.protocol === "https:"),
    },
  });
}

/* ----------------------------- Turnstile (optional) ----------------------------- */

const TURNSTILE_HOST = "https://challenges.cloudflare.com";
const TURNSTILE_SCRIPT = `${TURNSTILE_HOST}/turnstile/v0/api.js`;
const TURNSTILE_VERIFY_URL = `${TURNSTILE_HOST}/turnstile/v0/siteverify`;

// On only when both the site key (var) and the secret key (secret) are set.
function turnstileEnabled(env) {
  return Boolean(env?.TURNSTILE_SITE_KEY && env?.TURNSTILE_SECRET_KEY);
}

// Fails closed: a missing token, a rejected token, or a network error all
// return false. The client IP is sent as Cloudflare documents for siteverify.
async function verifyTurnstile(env, token, request) {
  if (!token) return false;
  const body = new URLSearchParams({ secret: env.TURNSTILE_SECRET_KEY, response: token });
  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) body.set("remoteip", ip);
  try {
    const res = await fetch(TURNSTILE_VERIFY_URL, { method: "POST", body });
    const data = await res.json();
    return data?.success === true;
  } catch (err) {
    console.error("Turnstile verification request failed:", err);
    return false;
  }
}

function clearSession(url, env) {
  const target = env.INBOX_PASSWORD ? "/login" : "/";
  return new Response(null, {
    status: 303,
    headers: {
      Location: new URL(target, url.origin).toString(),
      "Set-Cookie": buildSessionCookie("", 0, url.protocol === "https:"),
    },
  });
}

function buildSessionCookie(value, maxAge, secure) {
  const expires = maxAge === 0 ? "; Expires=Thu, 01 Jan 1970 00:00:00 GMT" : "";
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${expires}${secure ? "; Secure" : ""}`;
}

function redirectToLogin(url) {
  const loginUrl = new URL("/login", url.origin);
  const next = url.pathname + url.search;
  if (next && next !== "/") loginUrl.searchParams.set("next", next);
  return Response.redirect(loginUrl, 303);
}

function renderLogin(url, env = {}) {
  const error = url.searchParams.get("error");
  const next = safeNext(url.searchParams.get("next"));
  const errorText =
    error === "captcha"
      ? "人机验证失败或已过期，请重试。"
      : error
        ? "密码错误，请重新输入。"
        : "";
  const errorHtml = errorText ? `<div class="warning" role="alert">${errorText}</div>` : "";
  const captcha = turnstileEnabled(env)
    ? `<div class="turnstile-box"><script src="${TURNSTILE_SCRIPT}" async defer></script><div class="cf-turnstile" data-sitekey="${escapeAttr(env.TURNSTILE_SITE_KEY)}"></div></div>`
    : "";
  return page("登录", `
    <div class="login-box">
      <h1>登录收件箱</h1>
      <p class="muted">请输入收件箱密码继续。</p>
      ${errorHtml}
      <form method="post" action="/login" class="login-form">
        <input type="hidden" name="next" value="${escapeAttr(next)}" />
        <label for="password">密码</label>
        <input type="password" id="password" name="password" autocomplete="current-password" required autofocus />
        ${captcha}
        <button type="submit">登录</button>
      </form>
    </div>
  `);
}

function safeNext(value) {
  const s = typeof value === "string" ? value.trim() : "";
  if (!s.startsWith("/") || s.startsWith("//") || s.startsWith("/\\")) return "/";
  if (s === "/login") return "/";
  return s;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function unauthorized() {
  return new Response("Authentication required", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Inbox", charset="UTF-8"',
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
}

/* ---------------------------------- settings -------------------------------- */

const CF_API = "https://api.cloudflare.com/client/v4";
// Must match `name` in wrangler.jsonc: the Worker that routing rules and the
// custom domain point at.
const WORKER_NAME = "cloudflare-email-inbox";
const DEFAULT_SETTINGS = {
  domain: "xx.com",
  localPart: "ems",
  inboxUrl: "https://ems.xx.com/",
};
const CSRF_MESSAGE = "settings-csrf-v1";
const RULES_PER_PAGE = 50; // maximum allowed by the routing rules list endpoint
const RULES_MAX_PAGES = 100; // guard against runaway pagination (5,000 rules)
const RULE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const MAILBOX_ACTIONS = new Set(["create_address", "delete_ask", "delete_rule"]);
const TOKEN_MISSING_MESSAGE =
  "未配置 CF_API_TOKEN，无法调用 Cloudflare API。请按页面提示创建 token 并设置 secret。";

// Errors whose message is written for the user and can be shown verbatim.
class CloudflareApiError extends Error {}
class OperationRefused extends Error {}

function newNonce() {
  return crypto.randomUUID().replace(/-/g, "");
}

// Stateless CSRF token derived from the password. Cross-site pages can't read
// it, and it is only rendered into the settings forms of an authenticated user.
async function csrfToken(env) {
  if (!env.INBOX_PASSWORD) return "";
  return hmacHex(env.INBOX_PASSWORD, CSRF_MESSAGE);
}

// Thin wrapper over the Cloudflare REST API. Returns the whole JSON body so
// callers can read result_info for pagination. Errors carry Cloudflare's own
// message text. The token is never logged or rendered.
async function cfApiRaw(env, method, path, body) {
  let res;
  try {
    res = await fetch(CF_API + path, {
      method,
      headers: {
        Authorization: `Bearer ${env.CF_API_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    throw new CloudflareApiError(`${method} ${path} 网络请求失败：${err?.message || err}`);
  }

  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok || !data || data.success === false) {
    const messages = (data?.errors || []).map(
      (e) => `${e.code ? `[${e.code}] ` : ""}${e.message}`,
    );
    const detail = messages.length
      ? messages.join("；")
      : `HTTP ${res.status}${res.statusText ? " " + res.statusText : ""}`;
    throw new CloudflareApiError(`${method} ${path} 失败：${detail}`);
  }
  return data;
}

async function cfApi(env, method, path, body) {
  return (await cfApiRaw(env, method, path, body)).result;
}

function errText(err) {
  if (err instanceof CloudflareApiError || err instanceof OperationRefused) {
    return err.message;
  }
  console.error("Settings operation failed:", err);
  return `意外错误：${err?.message || err}`;
}

function pass(text) {
  return { ok: true, text };
}
function fail(text) {
  return { ok: false, text };
}
function skip(text = "前置步骤未通过，已跳过") {
  return { ok: null, text };
}

async function checkRow(label, fn) {
  try {
    return { label, ...(await fn()) };
  } catch (err) {
    return { label, ok: false, text: errText(err) };
  }
}

// Runs a mutating step and turns any failure into a visible notice.
async function runOperation(fn) {
  try {
    return await fn();
  } catch (err) {
    return fail(errText(err));
  }
}

function normalizeDomain(value) {
  return String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "");
}

function isValidDomain(domain) {
  return /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain);
}

function normalizeLocalPart(value) {
  return String(value ?? "").trim().toLowerCase();
}

function isValidLocalPart(localPart) {
  return /^[a-z0-9][a-z0-9._+-]{0,63}$/.test(localPart);
}

function parseSettingsForm(form) {
  const errors = [];
  const domain = normalizeDomain(form.get("domain"));
  const localPart = normalizeLocalPart(form.get("localPart"));
  const inboxUrl = String(form.get("inboxUrl") ?? "").trim();

  if (!isValidDomain(domain)) {
    errors.push("域名格式不正确，例如 xx.com。");
  }
  if (!isValidLocalPart(localPart)) {
    errors.push("收信地址的本地部分只能包含字母、数字和 . _ + -，例如 ems。");
  }

  let host = "";
  let parsed = null;
  try {
    parsed = new URL(inboxUrl);
  } catch {
    parsed = null;
  }
  const urlOk =
    parsed &&
    parsed.protocol === "https:" &&
    !parsed.port &&
    !parsed.username &&
    !parsed.password &&
    (parsed.pathname === "/" || parsed.pathname === "") &&
    !parsed.search &&
    !parsed.hash;
  if (!urlOk) {
    errors.push("收件箱访问地址必须是 https:// 开头、不带端口和路径的网址，例如 https://ems.xx.com/");
  } else {
    host = parsed.hostname.toLowerCase();
    if (!domain || !host.endsWith("." + domain)) {
      errors.push(`收件箱访问地址必须是 ${domain || "该域名"} 的子域名，例如 ems.${domain || "xx.com"}。`);
    }
  }

  const values = { domain, localPart, inboxUrl };
  const cfg =
    errors.length === 0
      ? {
          domain,
          localPart,
          address: `${localPart}@${domain}`,
          host,
          inboxUrl: `https://${host}/`,
        }
      : null;
  return { values, cfg, errors };
}

/* ------------------------------- zones & config ------------------------------ */

async function findZoneByName(env, domain) {
  const zones = await cfApi(env, "GET", `/zones?name=${encodeURIComponent(domain)}`);
  if (!zones.length) {
    throw new CloudflareApiError(
      `未找到域名 ${domain} 对应的 zone。请确认该域名已添加到这个 Cloudflare 账户，且 token 具有 Zone · Zone 读取权限。`,
    );
  }
  return zones[0];
}

// Configuration flows honour CF_ZONE_ID: it must be the configured domain's zone.
async function resolveZone(env, domain) {
  if (env.CF_ZONE_ID) {
    const zone = await cfApi(env, "GET", `/zones/${encodeURIComponent(env.CF_ZONE_ID)}`);
    if (zone.name !== domain) {
      throw new CloudflareApiError(
        `CF_ZONE_ID 对应的 zone 是 ${zone.name}，与设置的域名 ${domain} 不一致。`,
      );
    }
    return zone;
  }
  return findZoneByName(env, domain);
}

async function resolveContext(env, cfg) {
  const zone = await resolveZone(env, cfg.domain);
  return {
    zoneId: zone.id,
    zoneName: zone.name,
    accountId: env.CF_ACCOUNT_ID || zone.account?.id || null,
  };
}

/* ---------------------------- Email Routing rules ---------------------------- */

function ruleAddress(rule) {
  const m = (rule.matchers || []).find((x) => x.type === "literal" && x.field === "to");
  return m ? String(m.value || "").toLowerCase() : null;
}

function isCatchAllRule(rule) {
  return (rule.matchers || []).some((m) => m.type === "all");
}

function ruleMatchesAddress(rule, address) {
  return ruleAddress(rule) === address;
}

function ruleRunsWorker(rule) {
  return (rule.actions || []).some(
    (a) => a.type === "worker" && (a.value || []).includes(WORKER_NAME),
  );
}

function describeAction(a) {
  const values = a.value || [];
  if (a.type === "worker") return `发送到 Worker ${values.join(", ")}`;
  if (a.type === "forward") return `转发到 ${values.join(", ")}`;
  if (a.type === "drop") return "丢弃";
  return a.type || "未知动作";
}

function describeActions(rule) {
  const parts = (rule.actions || []).map(describeAction);
  return parts.length ? parts.join("；") : "无动作";
}

// Reads every page of a zone's routing rules. Stops on an empty page, or once
// result_info.total_count is reached (or, without a total, on a short page).
async function listEmailRules(env, zoneId) {
  const rules = [];
  for (let page = 1; page <= RULES_MAX_PAGES; page++) {
    const data = await cfApiRaw(
      env,
      "GET",
      `/zones/${zoneId}/email/routing/rules?page=${page}&per_page=${RULES_PER_PAGE}`,
    );
    const batch = data.result || [];
    rules.push(...batch);
    const total = data.result_info?.total_count;
    const done =
      batch.length === 0 ||
      (typeof total === "number" ? rules.length >= total : batch.length < RULES_PER_PAGE);
    if (done) return rules;
  }
  throw new CloudflareApiError(
    `规则超过 ${RULES_MAX_PAGES * RULES_PER_PAGE} 条，已停止分页读取，请到 Cloudflare 控制台检查。`,
  );
}

function getCatchAll(env, zoneId) {
  return cfApi(env, "GET", `/zones/${zoneId}/email/routing/rules/catch_all`);
}

// Read-only check of one address. Every row is independent, so one failing API
// call doesn't hide the others. Each failure shows Cloudflare's message.
async function checkStatus(env, cfg) {
  let ctx = null;
  const rows = [];

  rows.push(
    await checkRow("域名 zone", async () => {
      ctx = await resolveContext(env, cfg);
      return pass(`已找到 zone ${ctx.zoneName}（ID：${ctx.zoneId}）`);
    }),
  );

  rows.push(
    await checkRow("Email Routing", async () => {
      if (!ctx) return skip();
      const routing = await cfApi(env, "GET", `/zones/${ctx.zoneId}/email/routing`);
      return routing.enabled
        ? pass("已开启")
        : fail("未开启");
    }),
  );

  rows.push(
    await checkRow("收信路由规则", async () => {
      if (!ctx) return skip();
      const rules = await listEmailRules(env, ctx.zoneId);
      const rule = rules.find((r) => ruleMatchesAddress(r, cfg.address));
      if (!rule) {
        return fail(`没有收信地址 ${cfg.address} 的路由规则（当前共 ${rules.length} 条规则）`);
      }
      const name = rule.name || rule.id;
      if (rule.enabled && ruleRunsWorker(rule)) {
        return pass(`规则「${name}」已启用，发送到 Worker ${WORKER_NAME}`);
      }
      return fail(
        `规则「${name}」${rule.enabled ? "" : "已停用，"}动作是「${describeActions(rule)}」，不是发送到 Worker ${WORKER_NAME}`,
      );
    }),
  );

  rows.push(
    await checkRow("Worker 自定义域名", async () => {
      if (!ctx) return skip();
      if (!ctx.accountId) return fail("无法确定 Account ID，请设置 CF_ACCOUNT_ID 变量");
      const data = await cfApiRaw(env, "GET", `/accounts/${ctx.accountId}/workers/domains`);
      const hit = (data.result || []).find((d) => d.hostname === cfg.host);
      if (!hit) return fail(`${cfg.host} 尚未绑定到任何 Worker`);
      if (hit.service === WORKER_NAME) {
        return pass(`${cfg.host} 已绑定到 Worker ${WORKER_NAME}`);
      }
      return fail(`${cfg.host} 绑定到了其他 Worker：${hit.service}`);
    }),
  );

  return rows;
}

// Mutating setup. Runs steps in order and stops at the first failure, so a
// failed step never leaves later steps half-applied. It never overwrites an
// existing routing rule that points somewhere else.
async function applySetup(env, cfg) {
  const log = [];
  const record = (label, state, text) => log.push({ label, state, text });
  const failed = () => ({ log, failed: true });

  let ctx;
  try {
    ctx = await resolveContext(env, cfg);
    record("确认 zone", "done", `${ctx.zoneName}（ID：${ctx.zoneId}）`);
  } catch (err) {
    record("确认 zone", "failed", errText(err));
    return failed();
  }

  try {
    const routing = await cfApi(env, "GET", `/zones/${ctx.zoneId}/email/routing`);
    if (routing.enabled) {
      record("开启 Email Routing", "skipped", "已经开启");
    } else {
      // The enable endpoint is deprecated; this one adds and locks MX/SPF.
      await cfApi(env, "POST", `/zones/${ctx.zoneId}/email/routing/dns`, {
        name: cfg.domain,
      });
      record("开启 Email Routing", "done", "已添加并锁定 MX / SPF 记录");
    }
  } catch (err) {
    record("开启 Email Routing", "failed", errText(err));
    return failed();
  }

  try {
    const rules = await listEmailRules(env, ctx.zoneId);
    const rule = rules.find((r) => ruleMatchesAddress(r, cfg.address));
    if (rule && rule.enabled && ruleRunsWorker(rule)) {
      record("创建收信路由规则", "skipped", `规则「${rule.name || rule.id}」已存在`);
    } else if (rule) {
      record(
        "创建收信路由规则",
        "failed",
        `已有规则「${rule.name || rule.id}」（${rule.enabled ? "启用" : "停用"}，${describeActions(rule)}）。为避免覆盖，未做修改，请到「邮箱地址」列表或 Cloudflare 控制台确认后处理。`,
      );
      return failed();
    } else {
      await cfApi(env, "POST", `/zones/${ctx.zoneId}/email/routing/rules`, {
        name: `Send ${cfg.address} to ${WORKER_NAME}`,
        enabled: true,
        matchers: [{ type: "literal", field: "to", value: cfg.address }],
        actions: [{ type: "worker", value: [WORKER_NAME] }],
      });
      record("创建收信路由规则", "done", `${cfg.address} → Worker ${WORKER_NAME}`);
    }
  } catch (err) {
    record("创建收信路由规则", "failed", errText(err));
    return failed();
  }

  try {
    if (!ctx.accountId) {
      throw new CloudflareApiError("无法确定 Account ID，请设置 CF_ACCOUNT_ID 变量");
    }
    // PUT is idempotent: it creates the binding or updates it in place.
    await cfApi(env, "PUT", `/accounts/${ctx.accountId}/workers/domains`, {
      hostname: cfg.host,
      service: WORKER_NAME,
      zone_id: ctx.zoneId,
      zone_name: ctx.zoneName,
      enabled: true,
      previews_enabled: false,
    });
    record("绑定 Worker 自定义域名", "done", `${cfg.host} → Worker ${WORKER_NAME}`);
  } catch (err) {
    record("绑定 Worker 自定义域名", "failed", errText(err));
    return failed();
  }

  return { log, failed: false };
}

/* ------------------------------- mailbox panel ------------------------------- */

// Loads the mailbox panel for one domain. Returns null when the page is
// disabled or has no token. Errors are returned, not thrown, so they show up
// next to the forms.
async function loadMailboxes(env, domain) {
  if (!env.INBOX_PASSWORD || !env.CF_API_TOKEN) return null;
  try {
    const zone = await findZoneByName(env, domain);
    // A failed catch-all read is shown next to the list, not as a whole-panel error.
    let catchAllError = null;
    const [rules, catchAll] = await Promise.all([
      listEmailRules(env, zone.id),
      getCatchAll(env, zone.id).catch((err) => {
        catchAllError = errText(err);
        return null;
      }),
    ]);
    return { zoneId: zone.id, zoneName: zone.name, rules, catchAll, catchAllError, error: null };
  } catch (err) {
    return { error: errText(err), rules: [], catchAll: null };
  }
}

async function mailboxFor(env, domain) {
  return { domain, listing: await loadMailboxes(env, domain) };
}

async function createMailbox(env, domain, localPart) {
  const address = `${localPart}@${domain}`;
  const zone = await findZoneByName(env, domain);

  const routing = await cfApi(env, "GET", `/zones/${zone.id}/email/routing`);
  if (!routing.enabled) {
    return fail(
      `${domain} 的 Email Routing 尚未开启，无法新建邮箱。请先在 Cloudflare 控制台开启。`,
    );
  }

  const rules = await listEmailRules(env, zone.id);
  const existing = rules.find((r) => ruleMatchesAddress(r, address));
  if (existing) {
    return fail(
      `地址 ${address} 已存在（规则「${existing.name || existing.id}」，${describeActions(existing)}），未做修改。`,
    );
  }

  await cfApi(env, "POST", `/zones/${zone.id}/email/routing/rules`, {
    name: `Send ${address} to ${WORKER_NAME}`,
    enabled: true,
    matchers: [{ type: "literal", field: "to", value: address }],
    actions: [{ type: "worker", value: [WORKER_NAME] }],
  });
  return pass(`已新建 ${address}，发往该地址的邮件将投递到 Worker ${WORKER_NAME}。`);
}

// Re-reads the zone's rules and checks the target. Used both to build the
// confirmation and again right before deleting, so a stale form can't delete
// something unexpected. Only rules inside `domain` can be returned.
async function findDeletableRule(env, domain, ruleId) {
  if (!RULE_ID_PATTERN.test(ruleId)) {
    throw new OperationRefused("规则 ID 格式不正确。");
  }
  const zone = await findZoneByName(env, domain);
  const [rules, catchAll] = await Promise.all([
    listEmailRules(env, zone.id),
    getCatchAll(env, zone.id),
  ]);
  if (catchAll && catchAll.id === ruleId) {
    throw new OperationRefused("catch-all 规则不能在此页面删除。");
  }
  const rule = rules.find((r) => r.id === ruleId);
  if (!rule) {
    throw new OperationRefused(`没有找到该规则（ID ${ruleId}），可能已被删除。请刷新列表后重试。`);
  }
  if (isCatchAllRule(rule)) {
    throw new OperationRefused("catch-all 规则不能在此页面删除。");
  }
  const address = ruleAddress(rule);
  if (!address || !address.endsWith(`@${domain}`)) {
    throw new OperationRefused(`该规则不属于 ${domain}，已拒绝删除。`);
  }
  return { zone, rule, address };
}

async function deleteMailboxRule(env, domain, ruleId) {
  const { zone, rule, address } = await findDeletableRule(env, domain, ruleId);
  await cfApi(
    env,
    "DELETE",
    `/zones/${zone.id}/email/routing/rules/${encodeURIComponent(rule.id)}`,
  );
  return pass(`已删除 ${address} 的规则「${rule.name || rule.id}」。`);
}

function statusHtml(enabled) {
  return enabled ? `<span class="ok">启用</span>` : `<span class="skip">停用</span>`;
}

function renderNotice(notice) {
  const cls = notice.ok ? "notice-ok" : "warning";
  return `<div class="${cls}" role="status">${escapeHtml(notice.text)}</div>`;
}

function renderRuleTable(listing, csrf, domain) {
  const catchAll = listing.catchAll;
  // Catch-all is not shown in the list.
  const listed = listing.rules.filter(
    (r) => !(catchAll && r.id === catchAll.id) && !isCatchAllRule(r),
  );

  const rows = listed
    .map((rule) => {
      const address = ruleAddress(rule);
      const catchAllLike = isCatchAllRule(rule);
      const addressCell = catchAllLike
        ? `<span class="badge-warn">catch-all</span> 所有未匹配到具体规则的邮件`
        : escapeHtml(address || "（非地址规则）");
      const actionCell =
        catchAllLike || !address
          ? `<span class="muted">不可在此删除</span>`
          : `<form method="post" action="/settings" class="inline-form">
              <input type="hidden" name="csrf" value="${escapeAttr(csrf)}" />
              <input type="hidden" name="action" value="delete_ask" />
              <input type="hidden" name="domain" value="${escapeAttr(domain)}" />
              <input type="hidden" name="ruleId" value="${escapeAttr(rule.id)}" />
              <button type="submit" class="danger">删除</button>
            </form>`;
      return `<tr data-rule="${escapeAttr(rule.id)}">
        <td>${addressCell}</td>
        <td>${escapeHtml(rule.name || rule.id)}</td>
        <td>${statusHtml(rule.enabled)}</td>
        <td>${escapeHtml(describeActions(rule))}</td>
        <td>${actionCell}</td>
      </tr>`;
    })
    .join("");

  const count = `共 ${listed.length} 条收信规则（已读取全部分页）。`;
  if (!rows) {
    return `<p class="muted">该域名下暂无 Email Routing 规则。</p>`;
  }
  return `<p class="muted" id="rule-count">${escapeHtml(count)}</p>
    <div class="inline-row">
      <label for="rule-filter">快速筛选</label>
      <input id="rule-filter" type="search" placeholder="输入邮箱地址关键词…" autocomplete="off" />
    </div>
    <div class="rule-scroll">
    <table class="meta-table mail-table" id="rule-table">
      <tr><td><strong>收信地址</strong></td><td><strong>规则名</strong></td><td><strong>状态</strong></td><td><strong>动作</strong></td><td><strong>操作</strong></td></tr>
      ${rows}
    </table>
    </div>
    <p class="muted" id="rule-empty" hidden>没有匹配的邮箱地址。</p>`;
}

function renderDeleteConfirm(csrf, confirm) {
  return `<div class="alert-danger" role="alert">
    <strong>确认删除收信地址 ${escapeHtml(confirm.address)}？</strong>
    <p>将永久删除规则「${escapeHtml(confirm.name)}」。删除后发往 ${escapeHtml(confirm.address)} 的邮件将不再发送到本 Worker，改由 catch-all 规则处理。删除后可以重新新建。</p>
    <div class="actions-row">
      <form method="post" action="/settings" class="inline-form">
        <input type="hidden" name="csrf" value="${escapeAttr(csrf)}" />
        <input type="hidden" name="action" value="delete_rule" />
        <input type="hidden" name="confirmDelete" value="1" />
        <input type="hidden" name="domain" value="${escapeAttr(confirm.domain)}" />
        <input type="hidden" name="ruleId" value="${escapeAttr(confirm.ruleId)}" />
        <button type="submit" class="danger-solid">确认删除 ${escapeHtml(confirm.address)}</button>
      </form>
      <a class="btn-link" href="/settings?domain=${encodeURIComponent(confirm.domain)}">取消</a>
    </div>
  </div>`;
}

function renderMailboxSection(env, csrf, mailbox) {
  if (!env.INBOX_PASSWORD) return "";
  if (!env.CF_API_TOKEN) {
    return `<h2>邮箱地址</h2>
      <div class="warning">需先配置 CF_API_TOKEN（见上方说明）后才能查看和管理邮箱地址。</div>`;
  }

  const domain = mailbox?.domain || DEFAULT_SETTINGS.domain;
  const listing = mailbox?.listing;
  let body = "";
  if (mailbox?.notice) body += renderNotice(mailbox.notice);
  if (mailbox?.confirm) body += renderDeleteConfirm(csrf, mailbox.confirm);
  if (listing?.error) {
    body += `<div class="warning" role="alert">读取规则失败：${escapeHtml(listing.error)}</div>`;
  } else if (listing) {
    body += renderRuleTable(listing, csrf, domain);
    if (listing.catchAllError) {
      body += `<div class="warning" role="alert">catch-all 规则读取失败：${escapeHtml(listing.catchAllError)}</div>`;
    }
  }

  return `<h2>邮箱地址（${escapeHtml(domain)}）</h2>
    <form method="get" action="/settings" class="inline-row">
      <label for="mail-domain">域名</label>
      <input id="mail-domain" name="domain" type="text" value="${escapeAttr(domain)}" required />
      <button type="submit">刷新列表</button>
    </form>
    ${body}
    <h3>新建邮箱</h3>
    <form method="post" action="/settings" class="settings-form">
      <input type="hidden" name="csrf" value="${escapeAttr(csrf)}" />
      <input type="hidden" name="action" value="create_address" />
      <label for="new-local">收信地址的本地部分（@ 前面的部分）</label>
      <input id="new-local" name="newLocal" type="text" placeholder="例如 hello" required />
      <label for="new-domain">域名</label>
      <input id="new-domain" name="newDomain" type="text" value="${escapeAttr(domain)}" required />
      <div class="actions-row"><button type="submit">新建邮箱</button></div>
      <p class="muted">会创建一条 Custom address 规则，把该地址的邮件发送到本 Worker。地址已存在时不会覆盖。该域名的 Email Routing 未开启时无法新建，请先在 Cloudflare 控制台开启。</p>
    </form>`;
}

/* ---------------------------------- handlers -------------------------------- */

// GET /settings. ?domain= chooses which domain's mailboxes to list.
function domainFromHostname(hostname, env) {
  const parts = String(hostname || "").toLowerCase().split(".").filter(Boolean);
  if (parts.length >= 3 && !hostname.endsWith(".workers.dev")) return parts.slice(1).join(".");
  if (parts.length === 2) return parts.join(".");
  // Optional MAIL_DOMAIN variable sets the default for workers.dev/localhost.
  return normalizeDomain(env?.MAIL_DOMAIN || "") || DEFAULT_SETTINGS.domain;
}

async function settingsPageForGet(env, url) {
  const raw = url.searchParams.get("domain");
  const domain = raw === null ? domainFromHostname(url.hostname, env) : normalizeDomain(raw);
  if (!isValidDomain(domain)) {
    return renderSettings(env, {
      mailbox: { domain: DEFAULT_SETTINGS.domain, notice: fail("域名格式不正确，例如 xx.com。") },
    });
  }
  return renderSettings(env, { mailbox: await mailboxFor(env, domain) });
}

async function handleSettingsPost(request, env, url) {
  if (!env.INBOX_PASSWORD) {
    return htmlResponse(await renderSettings(env), 403);
  }

  // CSRF check 1: a cross-site form post carries a foreign Origin header.
  if (!isSameOriginPost(request, url)) {
    return htmlResponse(
      renderErrorPage("请求被拒绝", `请求来源（${request.headers.get("origin")}）与当前站点不一致，已拒绝（CSRF 防护）。`),
      403,
    );
  }

  let form;
  try {
    form = await request.formData();
  } catch {
    return htmlResponse(renderErrorPage("请求无效", "表单解析失败。"), 400);
  }

  // CSRF check 2: the form must carry the token rendered into the page.
  const expected = await csrfToken(env);
  if (!safeEqual(String(form.get("csrf") ?? ""), expected)) {
    return htmlResponse(
      renderErrorPage("请求被拒绝", "表单已失效或缺少 CSRF 令牌，请刷新设置页后重试。"),
      403,
    );
  }

  const action = String(form.get("action") ?? "check");
  if (MAILBOX_ACTIONS.has(action)) {
    return htmlResponse(await handleMailboxAction(env, action, form));
  }

  const { values, cfg, errors } = parseSettingsForm(form);
  if (errors.length) {
    return htmlResponse(await renderSettings(env, { values, errors }), 400);
  }

  if (!env.CF_API_TOKEN) {
    return htmlResponse(
      await renderSettings(env, { values, outcome: { error: TOKEN_MISSING_MESSAGE } }),
      400,
    );
  }

  if (action === "apply") {
    if (form.get("confirm") !== "1") {
      return htmlResponse(
        await renderSettings(env, {
          values,
          errors: ["执行一键配置前请勾选确认：该操作会修改域名的 MX 记录。"],
        }),
        400,
      );
    }
    const applied = await applySetup(env, cfg);
    const status = await checkStatus(env, cfg);
    return htmlResponse(
      await renderSettings(env, {
        values,
        outcome: { type: "apply", log: applied.log, status },
        mailbox: await mailboxFor(env, values.domain),
      }),
    );
  }

  const status = await checkStatus(env, cfg);
  return htmlResponse(
    await renderSettings(env, {
      values,
      outcome: { type: "check", status },
      mailbox: await mailboxFor(env, values.domain),
    }),
  );
}

// Create / delete-ask / delete-confirm. Each re-reads the zone before acting.
async function handleMailboxAction(env, action, form) {
  if (!env.CF_API_TOKEN) {
    return renderSettings(env, { outcome: { error: TOKEN_MISSING_MESSAGE } });
  }

  if (action === "create_address") {
    const domain = normalizeDomain(form.get("newDomain"));
    const localPart = normalizeLocalPart(form.get("newLocal"));
    if (!isValidDomain(domain) || !isValidLocalPart(localPart)) {
      return renderSettings(env, {
        mailbox: {
          domain: DEFAULT_SETTINGS.domain,
          notice: fail("域名或本地部分格式不正确（本地部分只能包含字母、数字和 . _ + -）。"),
        },
      });
    }
    const notice = await runOperation(() => createMailbox(env, domain, localPart));
    return renderSettings(env, {
      mailbox: { domain, notice, listing: await loadMailboxes(env, domain) },
    });
  }

  const domain = normalizeDomain(form.get("domain"));
  const ruleId = String(form.get("ruleId") ?? "");
  if (!isValidDomain(domain)) {
    return renderSettings(env, {
      mailbox: { domain: DEFAULT_SETTINGS.domain, notice: fail("域名格式不正确。") },
    });
  }

  if (action === "delete_ask") {
    let confirm = null;
    let notice = null;
    try {
      const { rule, address } = await findDeletableRule(env, domain, ruleId);
      confirm = { domain, ruleId: rule.id, address, name: rule.name || rule.id };
    } catch (err) {
      notice = fail(errText(err));
    }
    return renderSettings(env, {
      mailbox: { domain, notice, confirm, listing: await loadMailboxes(env, domain) },
    });
  }

  // delete_rule
  const notice =
    form.get("confirmDelete") !== "1"
      ? fail("请先在确认框中确认删除。")
      : await runOperation(() => deleteMailboxRule(env, domain, ruleId));
  return renderSettings(env, {
    mailbox: { domain, notice, listing: await loadMailboxes(env, domain) },
  });
}

/* ---------------------------------- rendering ------------------------------- */

function renderStatusTable(rows) {
  const body = rows
    .map((r) => {
      const cls = r.ok === true ? "ok" : r.ok === false ? "bad" : "skip";
      const label = r.ok === true ? "✓ 正常" : r.ok === false ? "✗ 异常" : "— 跳过";
      return `<tr><td>${escapeHtml(r.label)}</td><td class="${cls}">${label}</td><td>${escapeHtml(r.text)}</td></tr>`;
    })
    .join("");
  return `<table class="meta-table">${body}</table>`;
}

function renderLogTable(log) {
  const names = { done: "完成", skipped: "已跳过", failed: "失败" };
  const body = log
    .map((s) => {
      const cls = s.state === "failed" ? "bad" : s.state === "skipped" ? "skip" : "ok";
      return `<tr><td>${escapeHtml(s.label)}</td><td class="${cls}">${names[s.state]}</td><td>${escapeHtml(s.text)}</td></tr>`;
    })
    .join("");
  return `<table class="meta-table">${body}</table>`;
}

function renderOutcome(outcome) {
  if (!outcome) return "";
  if (outcome.error) {
    return `<div class="warning" role="alert">${escapeHtml(outcome.error)}</div>`;
  }
  let html = "";
  if (outcome.type === "apply") {
    html += `<h2>配置执行结果</h2>${renderLogTable(outcome.log)}`;
  }
  html += `<h2>当前状态</h2>${renderStatusTable(outcome.status)}`;
  return html;
}

async function renderSettings(
  env,
  { values = DEFAULT_SETTINGS, errors = [], outcome = null, mailbox = null } = {},
) {
  const disabled = !env.INBOX_PASSWORD;
  const csrf = await csrfToken(env);

  const disabledHtml = disabled
    ? `<div class="warning" role="alert">
        <strong>设置页已禁用：请先设置 INBOX_PASSWORD。</strong>
        <p>设置页可以修改域名的 DNS 与邮件路由，因此只有设置了密码（并登录后）才会开放。执行 <code>npx wrangler secret put INBOX_PASSWORD</code>。</p>
      </div>`
    : "";

  const tokenHtml = env.CF_API_TOKEN
    ? ""
    : `<div class="warning" role="alert">
        <strong>未配置 CF_API_TOKEN，暂时无法检查、配置或管理邮箱地址。</strong>
        <p>1. 在 Cloudflare 控制台创建 API Token（My Profile → API Tokens → Create Token，可用自定义 token）。</p>
        <p>2. 授予以下权限，范围选择该域名所在的 Account / Zone：</p>
        <ul>
          <li>Zone · Zone · Read（读取 zone）</li>
          <li>Zone · Zone Settings · Read（读取 Email Routing 状态）</li>
          <li>Zone · Zone Settings · Edit（开启 Email Routing）</li>
          <li>Zone · DNS · Edit（写入 MX / SPF 记录）</li>
          <li>Zone · Email Routing Rules · Read（列出收信地址与 catch-all）</li>
          <li>Zone · Email Routing Rules · Edit（新建、删除收信规则）</li>
          <li>Account · Workers Scripts · Edit（绑定 Worker 自定义域名）</li>
        </ul>
        <p>3. 在项目目录执行 <code>npx wrangler secret put CF_API_TOKEN</code> 并粘贴 token。token 只存在 Worker 的 secret 中，页面不会显示。</p>
        <p>可选变量 <code>CF_ACCOUNT_ID</code>、<code>CF_ZONE_ID</code> 在 wrangler.jsonc 的 vars 中设置（非机密，留空则自动查找）。</p>
      </div>`;

  const errorHtml = errors.length
    ? `<div class="warning" role="alert"><ul>${errors
        .map((e) => `<li>${escapeHtml(e)}</li>`)
        .join("")}</ul></div>`
    : "";

  return page(
    "域名邮箱设置",
    `<h1>域名邮箱设置</h1>
    <p class="muted">通过 Cloudflare API 管理收信地址。凭据只从 Worker 的 secret / 变量读取，页面不会显示 API Token。</p>
    ${disabledHtml}
    ${tokenHtml}
    ${errorHtml}
    ${renderOutcome(outcome)}
    ${renderMailboxSection(env, csrf, mailbox)}`,
    { logout: !disabled, script: SETTINGS_SCRIPT, scriptNonce: newNonce() },
  );
}


const SETTINGS_SCRIPT = `
(function () {
  var input = document.getElementById("rule-filter");
  var table = document.getElementById("rule-table");
  if (!input || !table) return;
  var rows = Array.prototype.slice.call(table.querySelectorAll("tr[data-rule]"));
  var count = document.getElementById("rule-count");
  var empty = document.getElementById("rule-empty");
  input.addEventListener("input", function () {
    var q = input.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (row) {
      var hit = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
      row.style.display = hit ? "" : "none";
      if (hit) shown++;
    });
    if (count) count.textContent = q ? "筛选到 " + shown + " / " + rows.length + " 条收信规则。" : "共 " + rows.length + " 条收信规则（已读取全部分页）。";
    if (empty) empty.hidden = shown !== 0;
  });
})();
`;

/* ---------------------------------- helpers --------------------------------- */

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function htmlResponse(html, status = 200, { scriptNonce = "", turnstile = false } = {}) {
  const directives = [
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    "img-src https: data:",
    `frame-src 'self'${turnstile ? " " + TURNSTILE_HOST : ""}`,
    "form-action 'self'",
    "base-uri 'none'",
  ];
  // Scripts are blocked everywhere except the list page, which carries a
  // per-response nonce. Mail content is always HTML-escaped, so it can't inject.
  const nonce = scriptNonce || (html.match(/<script nonce="([A-Za-z0-9]+)">/) || [])[1] || "";
  if (nonce) directives.splice(1, 0, `script-src 'nonce-${nonce}'`);
  // Login page only, and only when Turnstile is configured: its script and iframe come from Cloudflare.
  if (turnstile) directives.splice(1, 0, `script-src ${TURNSTILE_HOST}`);
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": directives.join("; "),
    },
  });
}

function safeHeader(message, name) {
  try {
    return message.headers?.get?.(name) || null;
  } catch {
    return null;
  }
}

function headersToObject(headers) {
  const out = {};
  if (!headers) return out;
  headers.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

function normalizeHeaders(headers) {
  if (!headers) return null;
  const out = {};
  if (Array.isArray(headers)) {
    for (const h of headers) {
      const key = h.key || h.name;
      if (key) out[key] = h.value ?? "";
    }
    return out;
  }
  if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) out[k] = String(v);
    return out;
  }
  return null;
}

function byteLength(content) {
  if (!content) return 0;
  if (content instanceof ArrayBuffer) return content.byteLength;
  if (ArrayBuffer.isView(content)) return content.byteLength;
  if (typeof content === "string") return new TextEncoder().encode(content).byteLength;
  if (typeof content.byteLength === "number") return content.byteLength;
  if (typeof content.size === "number") return content.size;
  return 0;
}

function addressText(addr) {
  if (!addr) return "";
  if (typeof addr === "string") return addr;
  if (addr.text) return addr.text;
  if (addr.name && addr.address) return `${addr.name} <${addr.address}>`;
  return addr.address || addr.name || "";
}

function recipientsText(list) {
  if (!list) return "";
  const arr = Array.isArray(list) ? list : [list];
  return arr.map(addressText).filter(Boolean).join(", ");
}

function formatDate(value) {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

function formatBytes(n) {
  if (!n) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/* ------------------------------ verification codes ---------------------------- */

// Words that sit next to a verification code. Matched case-insensitively.
const CODE_WORDS =
  "验证码|校验码|验证代码|动态码|安全码|确认码|激活码|登录码|一次性密码|verification|verify|one[- ]?time|passcode|\\botp\\b|\\bcode\\b|\\bpin\\b";
// Keyword first: "验证码：123456", "your code is 123456".
// The gap may not contain digits, slashes, '=', '&', '?' or '#', so numbers
// inside URLs (?code=ABC&id=12345) are not picked up.
const CODE_AFTER_WORD = new RegExp(
  `(?:${CODE_WORDS})[^\\d/=&?#]{0,20}?(?<!\\d)(\\d{4,8})(?!\\d)`,
  "gi",
);
// Digits first: "123456 是您的登录验证码".
const CODE_BEFORE_WORD = new RegExp(
  `(?<!\\d)(\\d{4,8})(?!\\d)[^\\d/=&?#]{0,10}?(?:${CODE_WORDS})`,
  "gi",
);
// A number followed by a unit, or by "-12" / "/12" / ":30", is a date, time,
// amount or count, not a code. Phone numbers have 11 digits and never match.
const NOT_A_CODE_AFTER = /^\s*[年月日号时分秒元%位个次]|^[-\/.:]\d/;

// Returns the first 4-8 digit code found near a keyword in the subject, then in
// the text. Returns null when nothing looks like a code. Without a keyword
// nothing is returned, so order numbers and similar are never shown as codes.
export function extractVerificationCode(subject, text) {
  const haystacks = [String(subject || ""), String(text || "").slice(0, 5000)];
  for (const hay of haystacks) {
    for (const re of [CODE_AFTER_WORD, CODE_BEFORE_WORD]) {
      for (const m of hay.matchAll(re)) {
        const digits = m[1];
        const digitsEnd = re === CODE_AFTER_WORD ? m.index + m[0].length : m.index + digits.length;
        if (NOT_A_CODE_AFTER.test(hay.slice(digitsEnd, digitsEnd + 4))) continue;
        return digits;
      }
    }
  }
  return null;
}

function htmlToText(html) {
  return html
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|tr|h[1-6])>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&amp;/gi, "&")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function linkify(text) {
  return escapeHtml(text).replace(/https?:\/\/[^\s<>"']+/g, (u) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${u}</a>`);
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );
}

function escapeAttr(value) {
  return escapeHtml(value);
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
