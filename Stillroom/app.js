(() => {
  const $ = id => document.getElementById(id);
  const MAX_FILE_BYTES = 50 * 1024 * 1024;
  let csrf = "", mode = "login", sessionAccount = null, view = "overview";
  let encryptFile = null, decryptFile = null, activity = [], encryptedCount = 0, decryptedCount = 0;

  function showMode(next) {
    mode = next;
    const create = mode === "create";
    $("auth-kicker").textContent = create ? "Create your private space" : "Your private space";
    $("auth-title").textContent = create ? "A vault of your own" : "Welcome back";
    $("auth-sub").textContent = create ? "Set up a local vault on this device." : "Sign in to open your local vault.";
    $("submit-label").textContent = create ? "Create my vault" : "Open my vault";
    $("switch-copy").textContent = create ? "Already have a vault?" : "New to Stillroom?";
    $("switch-mode").textContent = create ? "Sign in instead" : "Create a local vault";
    $("password-hint").textContent = create ? "Use at least 12 characters. This password cannot be recovered." : "Your password is processed only by the local service and never sent online.";
    $("master").autocomplete = create ? "new-password" : "current-password";
    $("master").minLength = create ? 12 : 1;
    $("auth-error").textContent = "";
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("X-CSRF-Token", csrf);
    const response = await fetch(path, { ...options, headers, credentials: "same-origin", cache: "no-store" });
    const contentType = response.headers.get("content-type") || "";
    if (!response.ok) {
      const payload = contentType.includes("application/json") ? await response.json() : null;
      throw new Error(payload?.error || `Request failed (${response.status}).`);
    }
    return contentType.includes("application/json") ? response.json() : response;
  }

  function showWorkspace(account, payload) {
    sessionAccount = account;
    activity = payload?.activity || [];
    encryptedCount = payload?.encrypted || 0;
    decryptedCount = payload?.decrypted || 0;
    $("user-name").textContent = account;
    $("avatar").textContent = (account.trim()[0] || "A").toUpperCase();
    $("auth").classList.add("hidden");
    $("app").classList.remove("hidden");
    render();
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function fmtBytes(size) {
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
    return `${(size / 1024 / 1024).toFixed(1)} MB`;
  }

  function icon(name) {
    const paths = {
      grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
      shield: '<path d="m12 2 8 4v6c0 5.4-3.3 8-8 10-4.7-2-8-4.6-8-10V6z"/><path d="m8 12 2.5 2.5L16 9"/>',
      lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
      up: '<path d="M12 16V4m-5 5 5-5 5 5M4 15v5h16v-5"/>',
      down: '<path d="M12 4v12m-5-5 5 5 5-5M4 19v1h16v-1"/>',
      file: '<path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M13 2v7h7M8 14h8m-8 4h8"/>',
      clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'
    };
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">${paths[name] || paths.file}</svg>`;
  }

  function activityHtml() {
    if (!activity.length) return `<div class="empty-activity"><div class="empty-icon">${icon("clock")}</div><b>Nothing here just yet</b><p>Your recent file activity will appear here. Start by encrypting a file.</p></div>`;
    return `<ul class="activity-list">${activity.slice(0, 5).map(item => `<li><span class="activity-bullet">${icon(item.action === "Encrypted" ? "shield" : "lock")}</span><span class="activity-desc"><b>${escapeHtml(item.action)}</b> · ${escapeHtml(item.fileName)}</span><span class="activity-time">${new Date(item.at).toLocaleDateString()}</span></li>`).join("")}</ul>`;
  }

  const infoPanel = () => `<aside class="info-card"><div class="info-art"><div class="paper-art"><span></span><span></span><span></span></div><div class="paper-lock">${icon("lock")}</div></div><p class="page-kicker mono">How it works</p><h3>Your key never leaves.</h3><p>The local Python service derives your key on this device. Each file uses a fresh salt and nonce, and file contents are never sent online.</p><div class="steps-list"><div class="step-line"><i>01</i> Argon2id · password-based key derivation</div><div class="step-line"><i>02</i> AES-256 · GCM authenticated encryption</div><div class="step-line"><i>03</i> Random salt + one-time nonce</div></div><div class="warning">⚠ &nbsp;No password recovery. If your password is lost, the encrypted file cannot be opened.</div></aside>`;

  function dashboard() {
    return `<div class="dashboard-title"><div><h1>Your private workspace</h1><p>A calm place to protect the files that matter.</p></div><button class="new-action" data-go="encrypt">＋ &nbsp;Protect a file</button></div><div class="stats"><div class="stat"><div class="stat-top"><span>Files encrypted</span><span class="stat-ico">${icon("shield")}</span></div><div class="stat-num">${encryptedCount}</div><div class="stat-foot">On this device</div></div><div class="stat"><div class="stat-top"><span>Files unlocked</span><span class="stat-ico">${icon("lock")}</span></div><div class="stat-num">${decryptedCount}</div><div class="stat-foot">On this device</div></div><div class="stat secure"><div class="stat-top"><span>Vault status</span><span class="stat-ico">${icon("shield")}</span></div><div class="stat-num">AES-256</div><div class="stat-foot">Protected on your device</div></div></div><div class="dash-grid"><section class="card"><div class="card-head"><span>Recent activity</span><small>Latest actions</small></div>${activityHtml()}</section><section class="card"><div class="card-head">Quick actions</div><div class="quick-list"><div class="quick-item"><span class="quick-icon">${icon("shield")}</span><div><b>Encrypt a file</b><p>Protect any file up to 50 MB.</p></div></div><div class="quick-item"><span class="quick-icon">${icon("lock")}</span><div><b>Unlock a file</b><p>Restore a Stillroom encrypted file.</p></div></div><div class="quick-item"><span class="quick-icon">${icon("file")}</span><div><b>Keep your key safe</b><p>Your master password is never stored.</p></div></div></div></section></div>`;
  }

  function workflow(which) {
    const decrypt = which === "decrypt", chosen = decrypt ? decryptFile : encryptFile;
    const selected = chosen ? `<div class="selected-file">${icon("file")}<strong>${escapeHtml(chosen.name)}</strong><span>${fmtBytes(chosen.size)}</span><button type="button" data-remove="${which}" aria-label="Remove file">×</button></div>` : "";
    return `<div class="page-heading"><div><p class="page-kicker mono">Private by design</p><h1>${decrypt ? "Unlock a file" : "Protect a file"}</h1><p>${decrypt ? "Decrypt a Stillroom file locally and save the original." : "Encrypt locally, then save a protected copy wherever you like."}</p></div><div class="algorithm-tag mono"><i></i> AES-256 GCM</div></div><div class="workflow-grid"><section class="work-card"><div class="work-tabs"><button class="${decrypt ? "" : "active"}" data-go="encrypt">${icon("shield")} Encrypt</button><button class="${decrypt ? "active" : ""}" data-go="decrypt">${icon("lock")} Decrypt</button></div><div class="work-inner"><div class="step-title"><span class="step-num">01</span><div><b>Choose a file</b><p>Files are processed on this device and never uploaded to a remote service.</p></div></div><div class="dropzone ${decrypt ? "unlock-zone" : ""}" id="dropzone" tabindex="0" role="button" aria-label="Choose a file"><div><div class="upload-mark">${icon(decrypt ? "lock" : "up")}</div><div class="drop-main">${chosen ? escapeHtml(chosen.name) : decrypt ? "Drop your encrypted file here" : "Drop your file here"}</div><div class="drop-sub">or <span class="browse-link">browse files</span> on your device</div><div class="drop-meta mono">Up to 50 MB &nbsp;·&nbsp; Any file type</div>${selected}</div></div><button class="wide-action" id="file-action" ${chosen ? "" : "disabled"}>${decrypt ? "Unlock & download" : "Encrypt & download"} &nbsp; ${icon("down")}</button><div class="secure-caption">${icon("lock")} AES-256-GCM with Argon2id key derivation. Save your password securely.</div><div id="file-result"></div></div></section>${infoPanel()}</div>`;
  }

  function render() {
    const content = $("page-content");
    content.innerHTML = view === "overview" ? dashboard() : workflow(view);
    $("crumb-current").textContent = view === "overview" ? "Overview" : view === "encrypt" ? "Encrypt a file" : "Unlock a file";
    document.querySelectorAll(".nav button").forEach(button => button.classList.toggle("active", button.dataset.view === view));
    $("encrypted-count").textContent = encryptedCount;
    content.querySelectorAll("[data-go]").forEach(button => button.addEventListener("click", () => go(button.dataset.go)));
    if (view === "overview") return;
    const dropzone = $("dropzone"), fileInput = $(view === "encrypt" ? "encrypt-file" : "decrypt-file");
    dropzone.addEventListener("click", event => { if (!event.target.closest("[data-remove]")) fileInput.click(); });
    dropzone.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); fileInput.click(); } });
    dropzone.addEventListener("dragover", event => { event.preventDefault(); dropzone.classList.add("drag"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
    dropzone.addEventListener("drop", event => { event.preventDefault(); dropzone.classList.remove("drag"); chooseFile(event.dataTransfer.files[0]); });
    fileInput.onchange = () => chooseFile(fileInput.files[0]);
    const remove = content.querySelector("[data-remove]");
    if (remove) remove.addEventListener("click", event => { event.stopPropagation(); if (view === "encrypt") encryptFile = null; else decryptFile = null; render(); });
    $("file-action").addEventListener("click", processFile);
  }

  function go(next) { view = next; encryptFile = null; decryptFile = null; render(); window.scrollTo({ top: 0, behavior: "smooth" }); }
  document.querySelectorAll(".nav button").forEach(button => button.addEventListener("click", () => go(button.dataset.view)));

  function chooseFile(file) {
    if (!file) return;
    const allowedSize = MAX_FILE_BYTES + (view === "decrypt" ? 8192 : 0);
    if (file.size > allowedSize) { showResult("Files must be 50 MB or smaller.", "bad"); return; }
    if (view === "encrypt") encryptFile = file; else decryptFile = file;
    render();
  }

  function showResult(message, type) {
    const target = $("file-result");
    if (target) target.innerHTML = `<div class="result-message ${type}">${message}</div>`;
  }

  function filenameFrom(response, fallback) {
    const disposition = response.headers.get("content-disposition") || "";
    const utf8 = disposition.match(/filename\*=UTF-8''([^;]+)/i);
    if (utf8) { try { return decodeURIComponent(utf8[1]); } catch {} }
    const plain = disposition.match(/filename="?([^";]+)"?/i);
    return plain?.[1] || fallback;
  }

  async function processFile() {
    const decrypting = view === "decrypt", file = decrypting ? decryptFile : encryptFile;
    if (!file) return;
    const button = $("file-action");
    button.disabled = true;
    button.textContent = decrypting ? "Unlocking…" : "Encrypting…";
    try {
      const data = new FormData();
      data.append("file", file, file.name);
      const response = await api(decrypting ? "/api/decrypt" : "/api/encrypt", { method: "POST", body: data });
      const blob = await response.blob();
      const fallback = decrypting ? file.name.replace(/\.stillroom$/i, "") || "unlocked-file" : `${file.name}.stillroom`;
      const filename = filenameFrom(response, fallback);
      const url = URL.createObjectURL(blob), anchor = document.createElement("a");
      anchor.href = url; anchor.download = filename; document.body.appendChild(anchor); anchor.click(); anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      const status = await api("/api/status");
      activity = status.activity || []; encryptedCount = status.encrypted || 0; decryptedCount = status.decrypted || 0;
      render();
      showResult(`${decrypting ? "File unlocked" : "File encrypted"} successfully. Your download is ready: <b>${escapeHtml(filename)}</b>.`, "good");
    } catch (error) {
      button.disabled = false;
      button.innerHTML = `${decrypting ? "Unlock & download" : "Encrypt & download"} &nbsp; ${icon("down")}`;
      showResult(escapeHtml(error.message || "The file could not be processed."), "bad");
    }
  }

  $("switch-mode").addEventListener("click", () => showMode(mode === "login" ? "create" : "login"));
  $("peek").addEventListener("click", () => {
    const field = $("master"), visible = field.type === "password";
    field.type = visible ? "text" : "password";
    $("peek").setAttribute("aria-label", visible ? "Hide password" : "Show password");
  });
  $("auth-form").addEventListener("submit", async event => {
    event.preventDefault();
    const account = $("account").value.trim(), password = $("master").value;
    $("auth-error").textContent = ""; $("auth-submit").disabled = true;
    $("submit-label").textContent = mode === "create" ? "Creating vault…" : "Checking…";
    try {
      if (mode === "create" && password.length < 12) throw new Error("Use a master password with at least 12 characters.");
      const result = await api(mode === "create" ? "/api/auth/create" : "/api/auth/login", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ account, password })
      });
      csrf = result.csrf; $("master").value = "";
      showWorkspace(result.account, { activity: [], encrypted: 0, decrypted: 0 });
      const status = await api("/api/status");
      activity = status.activity || []; encryptedCount = status.encrypted || 0; decryptedCount = status.decrypted || 0; render();
    } catch (error) {
      $("auth-error").textContent = error.message || "Could not open the vault.";
    } finally {
      $("auth-submit").disabled = false;
      $("submit-label").textContent = mode === "create" ? "Create my vault" : "Open my vault";
    }
  });

  $("logout").addEventListener("click", async () => {
    try { const result = await api("/api/auth/logout", { method: "POST" }); csrf = result.csrf; } catch {}
    sessionAccount = null; encryptFile = null; decryptFile = null; view = "overview";
    $("app").classList.add("hidden"); $("auth").classList.remove("hidden"); $("master").value = ""; showMode("login");
  });
  $("help").addEventListener("click", () => alert("Stillroom runs on this device. Files are encrypted with AES-256-GCM and a key derived using Argon2id. Your password is not written to disk. Keep it safe because encrypted files cannot be recovered without it."));

  async function initialize() {
    showMode("login");
    try {
      const status = await fetch("/api/status", { credentials: "same-origin", cache: "no-store" }).then(async response => {
        if (!response.ok) throw new Error("Could not connect to the local Stillroom service.");
        return response.json();
      });
      csrf = status.csrf;
      if (status.authenticated && status.account) showWorkspace(status.account, status);
      else showMode("login");
    } catch (error) {
      $("auth-error").textContent = error.message;
      $("auth-submit").disabled = true;
    }
  }
  initialize();
})();
