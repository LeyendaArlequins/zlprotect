const $ = (selector) => document.querySelector(selector);
let authenticated = false;
let eventsSocket = null;
let signupMode = false;
let scripts = [];
let editingId = null;
let licenseScriptId = null;
let toastTimer;

function toast(message) {
  const node = $("#toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove("show"), 2600);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "content-type": "application/json",
      ...(options.headers || {}),
    },
    credentials: "same-origin",
  });
  let data;
  const text = await response.text();
  try { data = text ? JSON.parse(text) : {}; } catch { data = {}; }
  if (!response.ok) throw new Error(data.error || `Error ${response.status}`);
  return data;
}

function setConnected(connected) {
  $("#loginView").hidden = connected;
  $("#dashboardView").hidden = !connected;
  $("#logoutBtn").hidden = !connected;
}

function dateLabel(value) {
  if (!value) return "Sin fecha";
  const date = new Date(value.includes("T") ? value : `${value.replace(" ", "T")}Z`);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString("es-ES", { day: "2-digit", month: "short", year: "numeric" });
}

function make(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function actionButton(label, title, className, onClick) {
  const button = make("button", `row-action ${className || ""}`, label);
  button.type = "button";
  button.title = title;
  button.setAttribute("aria-label", title);
  button.addEventListener("click", onClick);
  return button;
}

function renderScripts() {
  const query = $("#searchInput").value.trim().toLowerCase();
  const filtered = scripts.filter((script) => `${script.name} ${script.id}`.toLowerCase().includes(query));
  const root = $("#scriptList");
  root.replaceChildren();
  $("#emptyState").hidden = scripts.length > 0;
  $("#noResults").hidden = scripts.length === 0 || filtered.length > 0;
  $("#navCount").textContent = String(scripts.length);
  $("#statScripts").textContent = String(scripts.length);
  $("#statActive").textContent = String(scripts.filter((script) => script.active).length);

  for (const script of filtered) {
    const row = make("article", "script-row");
    const info = make("div", "script-info");
    info.append(make("div", "script-avatar", (script.name || script.id).slice(0, 1).toUpperCase()));
    const nameBox = make("div");
    nameBox.append(make("div", "script-name", script.name), make("div", "script-id", `/${script.id}`));
    info.append(nameBox);
    row.append(info);

    const updated = make("div", "row-meta", dateLabel(script.updated_at));
    updated.prepend(make("span", "", "ACTUALIZADO"));
    row.append(updated);
    const size = make("div", "row-meta row-size", `${Math.max(1, Math.round((script.source_bytes || 0) / 1024))} KB`);
    size.prepend(make("span", "", "TAMAÑO"));
    row.append(size);
    row.append(make("div", `state ${script.active ? "" : "off"}`, script.active ? "Activo" : "Pausado"));

    const actions = make("div", "row-actions");
    actions.append(actionButton("✎", "Editar nombre y código", "", () => openEditor(script)));
    actions.append(actionButton("⌘", "Administrar licencias", "", () => openLicenses(script)));
    actions.append(actionButton(script.active ? "Ⅱ" : "▶", script.active ? "Pausar script" : "Activar script", "", async () => {
      try { await api(`/admin/scripts/${encodeURIComponent(script.id)}`, { method: "PATCH", body: JSON.stringify({ active: !script.active }) }); await loadScripts(); toast(script.active ? "Script pausado" : "Script activado"); }
      catch (error) { toast(error.message); }
    }));
    actions.append(actionButton("×", "Eliminar script", "danger", () => deleteScript(script)));
    row.append(actions);
    root.append(row);
  }
}

async function loadScripts() {
  const data = await api("/admin/scripts");
  scripts = data.scripts || [];
  renderScripts();
}

async function connect(showError = true) {
  try {
    await api("/auth/me");
    authenticated = true;
    await loadScripts();
    setConnected(true);
    openEventsSocket();
    $("#loginError").textContent = "";
  } catch (error) {
    authenticated = false;
    setConnected(false);
    if (showError && error.message !== "unauthorized") $("#loginError").textContent = `No se pudo conectar: ${error.message}`;
  }
}

function openEventsSocket() {
  if (eventsSocket && eventsSocket.readyState <= 1) return;
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  eventsSocket = new WebSocket(`${protocol}//${location.host}/ws`);
  eventsSocket.addEventListener("message", async (event) => {
    try {
      const data = JSON.parse(event.data);
      if (data.type === "scripts_changed") await loadScripts();
    } catch {}
  });
  eventsSocket.addEventListener("close", () => {
    if (authenticated) setTimeout(openEventsSocket, 3000);
  });
}

function openModal(id) { $(`#${id}`).hidden = false; }
function closeModal(id) { $(`#${id}`).hidden = true; }

function openEditor(script = null) {
  editingId = script?.id || null;
  $("#scriptModalTitle").textContent = script ? "Editar script" : "Nuevo script";
  $("#saveScriptBtn").textContent = script ? "Guardar cambios" : "Guardar script";
  $("#scriptName").value = script?.name || "";
  $("#scriptId").value = script?.id || "";
  $("#scriptId").disabled = !!script;
  $("#scriptSource").value = "";
  if (script) {
    $("#scriptSource").placeholder = "Cargando código…";
    api(`/admin/scripts/${encodeURIComponent(script.id)}`).then((data) => { if (editingId === script.id) $("#scriptSource").value = data.script.source; }).catch(() => { $("#scriptSource").placeholder = "No se pudo cargar el código"; });
  } else $("#scriptSource").placeholder = "-- Pega aquí tu script Lua";
  openModal("scriptModal");
  $("#scriptName").focus();
}

async function deleteScript(script) {
  if (!confirm(`¿Eliminar “${script.name}” y todas sus licencias?`)) return;
  try {
    await api(`/admin/scripts/${encodeURIComponent(script.id)}`, { method: "DELETE" });
    await loadScripts();
    toast("Script eliminado");
  } catch (error) { toast(error.message); }
}

async function openLicenses(script) {
  licenseScriptId = script.id;
  $("#licenseModalTitle").textContent = `Licencias · ${script.name}`;
  $("#newKeyBox").hidden = true;
  $("#licenseExpiry").value = "";
  openModal("licenseModal");
  try { await loadLicenses(); } catch (error) { toast(error.message); }
}

async function loadLicenses() {
  const data = await api(`/admin/licenses?scriptId=${encodeURIComponent(licenseScriptId)}`);
  const root = $("#licenseList");
  root.replaceChildren();
  const licenses = data.licenses || [];
  $("#licenseCount").textContent = String(licenses.length);
  if (!licenses.length) {
    root.append(make("p", "muted small", "Todavía no se han emitido claves para este script."));
    return;
  }
  for (const license of licenses) {
    const row = make("div", "license-row");
    const info = make("div");
    info.append(make("div", "license-id", license.id), make("div", "license-date", license.expires_at ? `Vence ${dateLabel(license.expires_at)}` : "Sin vencimiento"));
    row.append(info);
    const right = make("div");
    right.style.display = "flex";
    right.style.alignItems = "center";
    right.style.gap = "10px";
    right.append(make("span", `license-status ${license.active ? "" : "off"}`, license.active ? "Activa" : "Revocada"));
    const revoke = make("button", "revoke-button", "Revocar");
    revoke.type = "button";
    revoke.disabled = !license.active;
    revoke.addEventListener("click", async () => {
      try { await api(`/admin/licenses/${license.id}/revoke`, { method: "POST", body: "{}" }); await loadLicenses(); toast("Clave revocada"); }
      catch (error) { toast(error.message); }
    });
    right.append(revoke);
    row.append(right);
    root.append(row);
  }
}

$("#loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const email = $("#accountEmail").value.trim();
  const password = $("#accountPassword").value;
  $("#loginError").textContent = "";
  try {
    await api(signupMode ? "/auth/register" : "/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });
    await connect();
  } catch (error) {
    const messages = { invalid_credentials: "Correo o contraseña incorrectos.", email_already_registered: "Ese correo ya tiene una cuenta.", invalid_registration: "Usa un correo válido y una contraseña de al menos 10 caracteres." };
    $("#loginError").textContent = messages[error.message] || `No se pudo iniciar sesión: ${error.message}`;
  }
});
$("#authModeBtn").addEventListener("click", () => {
  signupMode = !signupMode;
  $("#loginSubmit").innerHTML = signupMode ? 'Crear cuenta <span>→</span>' : 'Iniciar sesión <span>→</span>';
  $("#authModeBtn").textContent = signupMode ? "¿Ya tienes cuenta? Iniciar sesión" : "¿No tienes cuenta? Crear cuenta";
  $("#accountPassword").autocomplete = signupMode ? "new-password" : "current-password";
  $("#loginError").textContent = "";
});
$("#newScriptBtn").addEventListener("click", () => openEditor());
$("#emptyCreateBtn").addEventListener("click", () => openEditor());
$("#searchInput").addEventListener("input", renderScripts);
$("#logoutBtn").addEventListener("click", async () => {
  try { await api("/auth/logout", { method: "POST", body: "{}" }); } catch {}
  authenticated = false; scripts = [];
  if (eventsSocket) eventsSocket.close(); eventsSocket = null;
  setConnected(false); $("#accountPassword").value = "";
});
$("#scriptForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = $("#scriptName").value.trim();
  const source = $("#scriptSource").value;
  try {
    if (editingId) await api(`/admin/scripts/${encodeURIComponent(editingId)}`, { method: "PATCH", body: JSON.stringify({ name, source }) });
    else await api("/admin/scripts", { method: "POST", body: JSON.stringify({ id: $("#scriptId").value.trim(), name, source }) });
    closeModal("scriptModal");
    await loadScripts();
    toast(editingId ? "Cambios guardados" : "Script creado");
  } catch (error) { toast(error.message); }
});
$("#issueLicenseBtn").addEventListener("click", async () => {
  const value = $("#licenseExpiry").value;
  try {
    const result = await api("/admin/licenses", { method: "POST", body: JSON.stringify({ scriptId: licenseScriptId, expiresAt: value ? new Date(value).toISOString() : null }) });
    $("#newKeyText").textContent = result.key;
    $("#newKeyBox").hidden = false;
    await loadLicenses();
    toast("Clave emitida. Cópiala ahora.");
  } catch (error) { toast(error.message); }
});
$("#copyKeyBtn").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("#newKeyText").textContent); toast("Clave copiada"); }
  catch { toast("No se pudo copiar automáticamente"); }
});
document.querySelectorAll("[data-close]").forEach((button) => button.addEventListener("click", () => closeModal(button.dataset.close)));
document.querySelectorAll(".modal-backdrop").forEach((backdrop) => backdrop.addEventListener("click", (event) => { if (event.target === backdrop) closeModal(backdrop.id); }));
document.addEventListener("keydown", (event) => { if (event.key === "Escape") document.querySelectorAll(".modal-backdrop:not([hidden])").forEach((modal) => closeModal(modal.id)); });

connect(false);
