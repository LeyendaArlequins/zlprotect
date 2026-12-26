const SESSION_SECONDS = 60 * 60 * 24 * 7;
const json = (data, status = 200, env) => new Response(JSON.stringify(data), { status, headers: {
  "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
  "access-control-allow-origin": env?.ALLOWED_ORIGIN ?? "*", "access-control-allow-credentials": "true",
  "access-control-allow-methods": "GET, POST, PATCH, DELETE, OPTIONS", "access-control-allow-headers": "content-type, authorization",
}});
const fail = (message, status, env) => json({ error: message }, status, env);
const validId = value => typeof value === "string" && /^[a-z0-9_-]{1,64}$/i.test(value);
const encoder = new TextEncoder();
async function sha256(value) { const b = await crypto.subtle.digest("SHA-256", encoder.encode(value)); return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2,"0")).join(""); }
function randomToken(bytes=32) { return [...crypto.getRandomValues(new Uint8Array(bytes))].map(x=>x.toString(16).padStart(2,"0")).join(""); }
async function passwordHash(password, salt=randomToken(16)) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt:encoder.encode(salt), iterations:210000, hash:"SHA-256" }, key, 256);
  return { salt, hash:[...new Uint8Array(bits)].map(x=>x.toString(16).padStart(2,"0")).join("") };
}
async function verifyPassword(password, salt, expected) { const actual=(await passwordHash(password,salt)).hash; if(actual.length!==expected.length)return false; let diff=0; for(let i=0;i<actual.length;i++)diff|=actual.charCodeAt(i)^expected.charCodeAt(i); return diff===0; }
async function readBody(request) { try { const d=await request.json(); return d&&typeof d==="object"&&!Array.isArray(d)?d:null; } catch { return null; } }
function cookie(request,name) { const raw=request.headers.get("cookie")||""; const part=raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"=")); return part ? decodeURIComponent(part.slice(name.length+1)) : ""; }
function sessionCookie(token,maxAge=SESSION_SECONDS) { return `zl_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
async function currentUser(request,env) {
  const token=cookie(request,"zl_session"); if(!token)return null;
  const row=await env.DB.prepare("SELECT users.id, users.email, users.created_at FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at > datetime('now') LIMIT 1").bind(await sha256(token)).first();
  return row||null;
}
async function requireUser(request,env) { return currentUser(request,env); }
async function publish(env,event) { try { const id=env.EVENTS.idFromName("global"); await env.EVENTS.get(id).fetch("https://events/publish",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(event)}); } catch {} }
async function authRoutes(request,env,url) {
  if(request.method==="POST"&&url.pathname==="/auth/register") {
    const d=await readBody(request); const email=typeof d?.email==="string"?d.email.trim().toLowerCase():""; const password=d?.password;
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254||typeof password!=="string"||password.length<10||password.length>128) return fail("invalid_registration",400,env);
    const id=crypto.randomUUID(), p=await passwordHash(password);
    try { await env.DB.prepare("INSERT INTO users(id,email,password_salt,password_hash,created_at) VALUES(?,?,?,?,datetime('now'))").bind(id,email,p.salt,p.hash).run(); }
    catch { return fail("email_already_registered",409,env); }
    // Adopt pre-authentication scripts exactly once for the first registered account.
    const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
    if(count?.n===1) await env.DB.prepare("UPDATE scripts SET owner_id=? WHERE owner_id IS NULL").bind(id).run();
    const token=randomToken(); await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,datetime('now', '+7 days'),datetime('now'))").bind(crypto.randomUUID(),id,await sha256(token)).run();
    return new Response(JSON.stringify({ok:true,user:{id,email}}),{status:201,headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":sessionCookie(token),"access-control-allow-origin":env.ALLOWED_ORIGIN??"*","access-control-allow-credentials":"true"}});
  }
  if(request.method==="POST"&&url.pathname==="/auth/login") {
    const d=await readBody(request); const email=typeof d?.email==="string"?d.email.trim().toLowerCase():"";
    if(!email||typeof d?.password!=="string")return fail("invalid_credentials",400,env);
    const user=await env.DB.prepare("SELECT id,email,password_salt,password_hash FROM users WHERE email=? LIMIT 1").bind(email).first();
    if(!user||!await verifyPassword(d.password,user.password_salt,user.password_hash))return fail("invalid_credentials",401,env);
    const token=randomToken(); await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,datetime('now', '+7 days'),datetime('now'))").bind(crypto.randomUUID(),user.id,await sha256(token)).run();
    return new Response(JSON.stringify({ok:true,user:{id:user.id,email:user.email}}),{headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":sessionCookie(token),"access-control-allow-origin":env.ALLOWED_ORIGIN??"*","access-control-allow-credentials":"true"}});
  }
  if(request.method==="POST"&&url.pathname==="/auth/logout") {
    const token=cookie(request,"zl_session"); if(token)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","cache-control":"no-store","set-cookie":"zl_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0","access-control-allow-origin":env.ALLOWED_ORIGIN??"*","access-control-allow-credentials":"true"}});
  }
  if(request.method==="GET"&&url.pathname==="/auth/me") { const user=await currentUser(request,env); return user?json({user},200,env):fail("unauthorized",401,env); }
  return fail("not_found",404,env);
}
async function adminRoutes(request,env,url,user) {
  if(!user)return fail("unauthorized",401,env);
  if(url.pathname==="/admin/scripts"&&request.method==="GET") { const {results}=await env.DB.prepare("SELECT id,name,active,updated_at,length(source) AS source_bytes FROM scripts WHERE owner_id=? ORDER BY updated_at DESC").bind(user.id).all(); return json({scripts:results},200,env); }
  if(url.pathname==="/admin/scripts"&&request.method==="POST") {
    const d=await readBody(request); if(!d||!validId(d.id)||typeof d.name!=="string"||!d.name.trim()||d.name.length>100||typeof d.source!=="string"||!d.source.trim()||d.source.length>500000)return fail("invalid_script",400,env);
    try { await env.DB.prepare("INSERT INTO scripts(id,name,source,active,updated_at,owner_id) VALUES(?,?,?,1,datetime('now'),?)").bind(d.id,d.name.trim(),d.source,user.id).run(); } catch { return fail("script_id_exists",409,env); }
    await publish(env,{type:"scripts_changed",userId:user.id}); return json({ok:true,id:d.id},201,env);
  }
  const sm=/^\/admin\/scripts\/([a-z0-9_-]{1,64})$/i.exec(url.pathname);
  if(sm&&request.method==="GET"){const script=await env.DB.prepare("SELECT id,name,source,active,updated_at FROM scripts WHERE id=? AND owner_id=? LIMIT 1").bind(sm[1],user.id).first();return script?json({script},200,env):fail("script_not_found",404,env);}
  if(sm&&request.method==="PATCH"){
    const d=await readBody(request);if(!d)return fail("invalid_json",400,env);const u=[],v=[];
    if(d.name!==undefined){if(typeof d.name!=="string"||!d.name.trim()||d.name.length>100)return fail("invalid_name",400,env);u.push("name=?");v.push(d.name.trim());}
    if(d.source!==undefined){if(typeof d.source!=="string"||!d.source.trim()||d.source.length>500000)return fail("invalid_source",400,env);u.push("source=?");v.push(d.source);}
    if(d.active!==undefined){if(typeof d.active!=="boolean")return fail("invalid_active",400,env);u.push("active=?");v.push(d.active?1:0);}
    if(!u.length)return fail("nothing_to_update",400,env);u.push("updated_at=datetime('now')");v.push(sm[1],user.id);
    const r=await env.DB.prepare(`UPDATE scripts SET ${u.join(",")} WHERE id=? AND owner_id=?`).bind(...v).run();if(!r.meta.changes)return fail("script_not_found",404,env);await publish(env,{type:"scripts_changed",userId:user.id});return json({ok:true},200,env);
  }
  if(sm&&request.method==="DELETE"){await env.DB.prepare("DELETE FROM licenses WHERE script_id=? AND script_id IN (SELECT id FROM scripts WHERE owner_id=?)").bind(sm[1],user.id).run();const r=await env.DB.prepare("DELETE FROM scripts WHERE id=? AND owner_id=?").bind(sm[1],user.id).run();if(!r.meta.changes)return fail("script_not_found",404,env);await publish(env,{type:"scripts_changed",userId:user.id});return json({ok:true},200,env);}
  if(url.pathname==="/admin/licenses"&&request.method==="GET") {const sid=url.searchParams.get("scriptId");if(!sid||!validId(sid))return fail("invalid_script_id",400,env);const {results}=await env.DB.prepare("SELECT id,script_id,active,expires_at,created_at FROM licenses WHERE script_id=? AND script_id IN (SELECT id FROM scripts WHERE owner_id=?) ORDER BY created_at DESC").bind(sid,user.id).all();return json({licenses:results},200,env);}
  if(url.pathname==="/admin/licenses"&&request.method==="POST") {const d=await readBody(request);if(!d||!validId(d.scriptId)||!(d.expiresAt===undefined||d.expiresAt===null||(typeof d.expiresAt==="string"&&Number.isFinite(Date.parse(d.expiresAt)))))return fail("invalid_license",400,env);const s=await env.DB.prepare("SELECT id FROM scripts WHERE id=? AND owner_id=? AND active=1").bind(d.scriptId,user.id).first();if(!s)return fail("script_unavailable",404,env);const key=randomToken(),id=crypto.randomUUID();await env.DB.prepare("INSERT INTO licenses(id,script_id,token_hash,active,expires_at,created_at) VALUES(?,?,?,1,?,datetime('now'))").bind(id,d.scriptId,await sha256(key),d.expiresAt??null).run();return json({ok:true,licenseId:id,key},201,env);}
  const rm=/^\/admin\/licenses\/([0-9a-f-]{36})\/revoke$/i.exec(url.pathname);if(rm&&request.method==="POST"){const r=await env.DB.prepare("UPDATE licenses SET active=0 WHERE id=? AND script_id IN (SELECT id FROM scripts WHERE owner_id=?)").bind(rm[1],user.id).run();return r.meta.changes?json({ok:true},200,env):fail("license_not_found",404,env);}
  return fail("not_found",404,env);
}
async function findLicense(request,env,scriptId){const m=/^Bearer ([a-f0-9]{64})$/i.exec(request.headers.get("authorization")??"");if(!m)return null;const row=await env.DB.prepare("SELECT id,expires_at FROM licenses WHERE token_hash=? AND script_id=? AND active=1 LIMIT 1").bind(await sha256(m[1].toLowerCase()),scriptId).first();return !row||(row.expires_at&&Date.parse(row.expires_at)<=Date.now())?null:row;}
async function handle(request,env){const url=new URL(request.url);if(request.method==="OPTIONS")return new Response(null,{status:204,headers:{"access-control-allow-origin":env.ALLOWED_ORIGIN??"*","access-control-allow-credentials":"true","access-control-allow-methods":"GET, POST, PATCH, DELETE, OPTIONS","access-control-allow-headers":"content-type, authorization"}});
  if(url.pathname.startsWith("/auth/"))return authRoutes(request,env,url);
  if(request.method==="GET"&&url.pathname==="/health")return json({ok:true,service:"zlprotect"},200,env);
  if(url.pathname==="/ws") {if(request.headers.get("upgrade")!=="websocket")return fail("websocket_upgrade_required",426,env);const user=await currentUser(request,env);if(!user)return fail("unauthorized",401,env);const id=env.EVENTS.idFromName("global");return env.EVENTS.get(id).fetch("https://events/connect",{headers:{Upgrade:"websocket","x-user-id":user.id}});}
  const loader=/^\/v1\/loader\/([a-z0-9_-]{1,64})$/i.exec(url.pathname);if(request.method==="POST"&&loader){if(!await findLicense(request,env,loader[1]))return fail("invalid_license",403,env);const s=await env.DB.prepare("SELECT source,active FROM scripts WHERE id=? LIMIT 1").bind(loader[1]).first();if(!s||s.active!==1)return fail("script_unavailable",404,env);return new Response(s.source,{headers:{"content-type":"text/plain; charset=utf-8","cache-control":"no-store, private","x-content-type-options":"nosniff"}});}
  if(url.pathname.startsWith("/admin/")){const user=await requireUser(request,env);return adminRoutes(request,env,url,user);}
  if(request.method==="POST"&&url.pathname==="/v1/validate"){const d=await readBody(request);if(!d||!validId(d.scriptId))return fail("invalid_request",400,env);const l=await findLicense(request,env,d.scriptId);return l?json({valid:true,expiresAt:l.expires_at},200,env):fail("invalid_license",403,env);}
  return env.ASSETS.fetch(request);
}
export class EventsHub {
  constructor(state){this.state=state;this.sockets=new Set();}
  async fetch(request){if(request.headers.get("Upgrade")==="websocket"){const pair=new WebSocketPair();const client=pair[0],server=pair[1];server.accept();server.serializeAttachment({userId:request.headers.get("x-user-id")||""});this.sockets.add(server);server.addEventListener("close",()=>this.sockets.delete(server));server.addEventListener("error",()=>this.sockets.delete(server));server.send(JSON.stringify({type:"ready"}));return new Response(null,{status:101,webSocket:client});}
    if(new URL(request.url).pathname==="/publish"&&request.method==="POST"){const event=await request.json();const message=JSON.stringify(event);for(const ws of this.sockets){if(ws.readyState===1&&(!event.userId||ws.deserializeAttachment()?.userId===event.userId)){try{ws.send(message)}catch{this.sockets.delete(ws)}}}return new Response("ok");}return new Response("not found",{status:404});}
}
export default {async fetch(request,env){try{return await handle(request,env)}catch(error){console.error(error);return fail("internal_error",500,env)}}};
