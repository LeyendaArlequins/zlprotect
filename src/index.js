const json = (data, status = 200, env) => new Response(JSON.stringify(data), {
  status,
  headers: {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "access-control-allow-origin": env?.ALLOWED_ORIGIN ?? "*",
    "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "access-control-allow-headers": "content-type, authorization",
  },
});

const fail = (message, status, env) => json({ error: message }, status, env);
const validId = (value) => typeof value === "string" && /^[a-z0-9_-]{1,64}$/i.test(value);

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function newKey() {
  return [...crypto.getRandomValues(new Uint8Array(32))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function isAdmin(request, env) {
  const match = /^Bearer (.+)$/.exec(request.headers.get("authorization") ?? "");
  if (!match || match[1].length !== env.ADMIN_TOKEN.length) return false;
  let diff = 0;
  for (let i = 0; i < match[1].length; i++) diff |= match[1].charCodeAt(i) ^ env.ADMIN_TOKEN.charCodeAt(i);
  return diff === 0;
}

async function readBody(request) {
  try {
    const data = await request.json();
    return data && typeof data === "object" && !Array.isArray(data) ? data : null;
  } catch { return null; }
}

async function findLicense(request, env, scriptId) {
  const match = /^Bearer ([a-f0-9]{64})$/i.exec(request.headers.get("authorization") ?? "");
  if (!match) return null;
  const row = await env.DB.prepare(
    "SELECT id, expires_at FROM licenses WHERE token_hash = ? AND script_id = ? AND active = 1 LIMIT 1",
  ).bind(await sha256(match[1].toLowerCase()), scriptId).first();
  if (!row || (row.expires_at && Date.parse(row.expires_at) <= Date.now())) return null;
  return row;
}

async function adminRoutes(request, env, url) {
  if (!isAdmin(request, env)) return fail("unauthorized", 401, env);

  if (url.pathname === "/admin/scripts" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, name, active, updated_at, length(source) AS source_bytes FROM scripts ORDER BY updated_at DESC",
    ).all();
    return json({ scripts: results }, 200, env);
  }

  if (url.pathname === "/admin/scripts" && request.method === "POST") {
    const data = await readBody(request);
    if (!data || !validId(data.id) || typeof data.name !== "string" || !data.name.trim() || data.name.length > 100 || typeof data.source !== "string" || !data.source.trim() || data.source.length > 500_000) {
      return fail("invalid_script", 400, env);
    }
    try {
      await env.DB.prepare("INSERT INTO scripts (id, name, source, active, updated_at) VALUES (?, ?, ?, 1, datetime('now'))")
        .bind(data.id, data.name.trim(), data.source).run();
    } catch { return fail("script_id_exists", 409, env); }
    return json({ ok: true, id: data.id }, 201, env);
  }

  const scriptMatch = /^\/admin\/scripts\/([a-z0-9_-]{1,64})$/i.exec(url.pathname);
  if (scriptMatch && request.method === "GET") {
    const script = await env.DB.prepare("SELECT id, name, source, active, updated_at FROM scripts WHERE id = ? LIMIT 1").bind(scriptMatch[1]).first();
    return script ? json({ script }, 200, env) : fail("script_not_found", 404, env);
  }
  if (scriptMatch && request.method === "PATCH") {
    const data = await readBody(request);
    if (!data) return fail("invalid_json", 400, env);
    const updates = [];
    const values = [];
    if (data.name !== undefined) {
      if (typeof data.name !== "string" || !data.name.trim() || data.name.length > 100) return fail("invalid_name", 400, env);
      updates.push("name = ?"); values.push(data.name.trim());
    }
    if (data.source !== undefined) {
      if (typeof data.source !== "string" || !data.source.trim() || data.source.length > 500_000) return fail("invalid_source", 400, env);
      updates.push("source = ?"); values.push(data.source);
    }
    if (data.active !== undefined) {
      if (typeof data.active !== "boolean") return fail("invalid_active", 400, env);
      updates.push("active = ?"); values.push(data.active ? 1 : 0);
    }
    if (!updates.length) return fail("nothing_to_update", 400, env);
    updates.push("updated_at = datetime('now')"); values.push(scriptMatch[1]);
    const result = await env.DB.prepare(`UPDATE scripts SET ${updates.join(", ")} WHERE id = ?`).bind(...values).run();
    return result.meta.changes ? json({ ok: true }, 200, env) : fail("script_not_found", 404, env);
  }

  if (scriptMatch && request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM licenses WHERE script_id = ?").bind(scriptMatch[1]).run();
    const result = await env.DB.prepare("DELETE FROM scripts WHERE id = ?").bind(scriptMatch[1]).run();
    return result.meta.changes ? json({ ok: true }, 200, env) : fail("script_not_found", 404, env);
  }

  if (url.pathname === "/admin/licenses" && request.method === "GET") {
    const scriptId = url.searchParams.get("scriptId");
    if (!scriptId || !validId(scriptId)) return fail("invalid_script_id", 400, env);
    const { results } = await env.DB.prepare(
      "SELECT id, script_id, active, expires_at, created_at FROM licenses WHERE script_id = ? ORDER BY created_at DESC",
    ).bind(scriptId).all();
    return json({ licenses: results }, 200, env);
  }

  if (url.pathname === "/admin/licenses" && request.method === "POST") {
    const data = await readBody(request);
    if (!data || !validId(data.scriptId) || !(data.expiresAt === undefined || data.expiresAt === null || (typeof data.expiresAt === "string" && Number.isFinite(Date.parse(data.expiresAt))))) return fail("invalid_license", 400, env);
    const script = await env.DB.prepare("SELECT id FROM scripts WHERE id = ? AND active = 1").bind(data.scriptId).first();
    if (!script) return fail("script_unavailable", 404, env);
    const key = newKey();
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO licenses (id, script_id, token_hash, active, expires_at, created_at) VALUES (?, ?, ?, 1, ?, datetime('now'))")
      .bind(id, data.scriptId, await sha256(key), data.expiresAt ?? null).run();
    return json({ ok: true, licenseId: id, key }, 201, env);
  }

  const revokeMatch = /^\/admin\/licenses\/([0-9a-f-]{36})\/revoke$/i.exec(url.pathname);
  if (revokeMatch && request.method === "POST") {
    const result = await env.DB.prepare("UPDATE licenses SET active = 0 WHERE id = ?").bind(revokeMatch[1]).run();
    return result.meta.changes ? json({ ok: true }, 200, env) : fail("license_not_found", 404, env);
  }
  return fail("not_found", 404, env);
}

async function handle(request, env) {
  const url = new URL(request.url);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: {
    "access-control-allow-origin": env.ALLOWED_ORIGIN ?? "*",
    "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS",
    "access-control-allow-headers": "content-type, authorization",
  }});
  if (request.method === "GET" && url.pathname === "/health") return json({ ok: true, service: "zlprotect" }, 200, env);

  const loaderMatch = /^\/v1\/loader\/([a-z0-9_-]{1,64})$/i.exec(url.pathname);
  if (request.method === "POST" && loaderMatch) {
    if (!await findLicense(request, env, loaderMatch[1])) return fail("invalid_license", 403, env);
    const script = await env.DB.prepare("SELECT source, active FROM scripts WHERE id = ? LIMIT 1").bind(loaderMatch[1]).first();
    if (!script || script.active !== 1) return fail("script_unavailable", 404, env);
    return new Response(script.source, { headers: {
      "content-type": "text/plain; charset=utf-8", "cache-control": "no-store, private", "x-content-type-options": "nosniff",
      "access-control-allow-origin": env.ALLOWED_ORIGIN ?? "*",
    }});
  }
  if (url.pathname.startsWith("/admin/")) return adminRoutes(request, env, url);
  if (request.method === "POST" && url.pathname === "/v1/validate") {
    const data = await readBody(request);
    if (!data || !validId(data.scriptId)) return fail("invalid_request", 400, env);
    const license = await findLicense(request, env, data.scriptId);
    return license ? json({ valid: true, expiresAt: license.expires_at }, 200, env) : fail("invalid_license", 403, env);
  }
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try { return await handle(request, env); }
    catch { return fail("internal_error", 500, env); }
  },
};
