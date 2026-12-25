import {
  assertCryptoAvailable,
  createEncryptedTask,
  createMemberCryptoBundle,
  createSealedReshuffle,
  decryptHybridEnvelope,
  decryptTaskReply,
  deriveAuthKeyForMember,
  encryptForPublicKey,
  encryptTaskReply,
  formatShortFingerprint,
  tryDecryptTaskForMe,
  unwrapPrivateKey,
} from "/crypto.js";
import {
  disableBiometricForMember,
  enableBiometricForMember,
  hasBiometricForMember,
  isBiometricAvailable,
  resizeAvatarFile,
  unlockPinWithBiometric,
} from "/device.js";

// ---------------------------------------------------------------------------
// State (all decrypted portal data stays strictly in JS memory, never storage)
// ---------------------------------------------------------------------------

const STORAGE_LAST_ROOM = "chrismom:lastRoom";
const STORAGE_HOST_CODE_PREFIX = "chrismom:hostCode:";

const state = {
  room: null,
  activeMember: null, // Selected on lobby before login/register
  regAvatar: null, // Resized data URL picked during registration
  bioSupported: false,
  draftNames: ["", "", "", "", "", "", ""], // Default 7 cousins
  portal: null, // { memberId, memberName, avatar, publicKey, authKey, sessionPin, privateKey, child: {id,name}|null, sentTasks: [], incomingTasks: [], taskBox: [], showChildName: false, bioEnabled: false, activeTab: "incoming", pendingChildId: null, changingChild: false, selectedDay: "Anytime" }
  pollTimer: null,
  toastTimer: null,
};

// ---------------------------------------------------------------------------
// DOM Helpers
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);
const show = (el) => el?.classList.remove("hidden");
const hide = (el) => el?.classList.add("hidden");

function showToast(msg, durationMs = 2800) {
  const toast = $("toast");
  toast.textContent = msg;
  show(toast);
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => hide(toast), durationMs);
}

function setBtnBusy(btn, busy, busyText) {
  if (!btn) return;
  if (busy) {
    btn.dataset.origText = btn.textContent;
    btn.textContent = busyText;
    btn.disabled = true;
  } else {
    if (btn.dataset.origText) btn.textContent = btn.dataset.origText;
    btn.disabled = false;
  }
}

function showError(el, msg) {
  el.textContent = msg;
  show(el);
}

function clearError(el) {
  el.textContent = "";
  hide(el);
}

function getRoomIdFromUrl() {
  return new URLSearchParams(window.location.search).get("c") || "";
}

function setRoomUrl(roomId) {
  const url = new URL(window.location.href);
  if (roomId) url.searchParams.set("c", roomId);
  else url.searchParams.delete("c");
  window.history.replaceState({}, "", url.toString());
}

function inviteUrlFor(roomId) {
  const url = new URL(window.location.origin + window.location.pathname);
  url.searchParams.set("c", roomId);
  return url.toString();
}

function saveLastRoom(room) {
  try {
    localStorage.setItem(STORAGE_LAST_ROOM, JSON.stringify({ id: room.id, title: room.title }));
  } catch {
    // ignore
  }
}

function loadLastRoom() {
  try {
    const raw = localStorage.getItem(STORAGE_LAST_ROOM);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function saveHostCode(roomId, hostCode) {
  try {
    localStorage.setItem(STORAGE_HOST_CODE_PREFIX + roomId, hostCode);
  } catch {
    // ignore
  }
}

function loadHostCode(roomId) {
  try {
    return localStorage.getItem(STORAGE_HOST_CODE_PREFIX + roomId) || "";
  } catch {
    return "";
  }
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    cache: "no-store",
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    // ignore
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

async function copyText(text, msg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(msg);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    showToast(msg);
  }
}

const initialsFor = (name) => ((name || "?").trim().charAt(0) || "?").toUpperCase();

function fillAvatarEl(el, name, avatarUrl) {
  el.innerHTML = "";
  if (avatarUrl && /^data:image\/(?:jpeg|png|webp);base64,/.test(avatarUrl)) {
    const img = document.createElement("img");
    img.className = "avatar-img";
    img.src = avatarUrl;
    img.alt = name || "Photo";
    el.appendChild(img);
  } else {
    el.textContent = initialsFor(name);
  }
}

function initSnow() {
  const layer = $("snow-layer");
  if (!layer) return;
  for (let i = 0; i < 22; i++) {
    const flake = document.createElement("span");
    flake.className = "snowflake";
    const size = 2 + Math.random() * 3.5;
    flake.style.width = `${size}px`;
    flake.style.height = `${size}px`;
    flake.style.left = `${Math.random() * 100}%`;
    flake.style.animationDuration = `${9 + Math.random() * 10}s`;
    flake.style.animationDelay = `${-Math.random() * 15}s`;
    layer.appendChild(flake);
  }
}

function showView(viewId) {
  ["view-loading", "view-create", "view-lobby", "view-portal"].forEach((id) => {
    if (id === viewId) show($(id));
    else hide($(id));
  });
}

function openModal(id) {
  show($(id));
}

function closeModal(id) {
  hide($(id));
}

function lockAndClearPortal() {
  if (state.portal) {
    state.portal.authKey = "";
    state.portal.sessionPin = "";
    state.portal.privateKey = null;
    state.portal.child = null;
    state.portal.sentTasks = [];
    state.portal.incomingTasks = [];
    state.portal = null;
  }
  $("portal-child-name").textContent = "••••••";
  $("portal-child-avatar").textContent = "🎁";
  $("portal-avatar-inner").textContent = "?";
  $("incoming-tasks-list").innerHTML = "";
  $("sent-tasks-list").innerHTML = "";
  $("task-text-input").value = "";
}

// ---------------------------------------------------------------------------
// Create Circle View
// ---------------------------------------------------------------------------

function renderNameInputs() {
  const list = $("names-list");
  list.innerHTML = "";
  $("name-count").textContent = String(state.draftNames.length);
  $("btn-remove-name").disabled = state.draftNames.length <= 3;
  $("btn-add-name").disabled = state.draftNames.length >= 20;

  state.draftNames.forEach((val, idx) => {
    const wrap = document.createElement("div");
    wrap.className = "name-slot";

    const num = document.createElement("span");
    num.className = "slot-num";
    num.textContent = String(idx + 1);

    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 40;
    input.placeholder = `Cousin ${idx + 1}`;
    input.value = val;
    input.autocomplete = "off";
    input.addEventListener("input", (e) => {
      state.draftNames[idx] = e.target.value;
    });

    wrap.append(num, input);
    list.appendChild(wrap);
  });
}

function showCreateView() {
  stopPolling();
  lockAndClearPortal();
  state.room = null;
  const last = loadLastRoom();
  if (last?.id) {
    $("resume-title").textContent = last.title || "Open last circle";
    show($("resume-banner"));
  } else {
    hide($("resume-banner"));
  }
  renderNameInputs();
  showView("view-create");
}

async function handleCreateSubmit(e) {
  e.preventDefault();
  const errEl = $("create-error");
  clearError(errEl);

  const title = $("input-title").value.trim() || "7 Cousins Christmas";
  const note = $("input-note").value.trim();
  const names = state.draftNames.map((n) => n.trim());

  if (names.some((n) => !n)) {
    return showError(errEl, "Please fill in all cousin names.");
  }
  const seen = new Set();
  for (const n of names) {
    const k = n.toLowerCase();
    if (seen.has(k)) {
      return showError(errEl, `Duplicate name "${n}". Every name must be unique.`);
    }
    seen.add(k);
  }

  const btn = $("btn-create");
  setBtnBusy(btn, true, "Creating portals…");
  try {
    const data = await api("/api/rooms", {
      method: "POST",
      body: JSON.stringify({ title, note, names }),
    });
    state.room = data.room;
    saveLastRoom(data.room);
    saveHostCode(data.room.id, data.hostCode);
    setRoomUrl(data.room.id);
    showHostCreatedBanner(data.room, data.hostCode);
    renderLobby();
    showView("view-lobby");
    startPolling();
  } catch (err) {
    showError(errEl, err.message);
  } finally {
    setBtnBusy(btn, false);
  }
}

function showHostCreatedBanner(room, hostCode) {
  const url = inviteUrlFor(room.id);
  $("share-url-input").value = url;
  $("host-code-display").textContent = hostCode;
  const waText = encodeURIComponent(
    `🎄 *${room.title} — Chris Mom & Chris Child Portal*\n\nAfter picking your paper slip, open this link, tap your name, set your private PIN, and start the game! Nobody (not even the host) can see who picked whom.\n\n${url}`
  );
  $("btn-whatsapp-share").href = `https://wa.me/?text=${waText}`;
  show($("host-created-banner"));
}

// ---------------------------------------------------------------------------
// Lobby View
// ---------------------------------------------------------------------------

async function loadRoom(roomId, { silent = false } = {}) {
  if (!silent) showView("view-loading");
  try {
    const data = await api(`/api/rooms/${encodeURIComponent(roomId)}`);
    state.room = data.room;
    saveLastRoom(data.room);
    if (!state.portal) {
      renderLobby();
      if (!silent) showView("view-lobby");
    }
    startPolling();
  } catch (err) {
    if (!silent) {
      showCreateView();
      showToast(err.message || "Circle not found.");
    }
  }
}

function renderLobby() {
  const room = state.room;
  if (!room) return;

  $("room-title").textContent = room.title;
  const noteEl = $("room-note");
  if (room.note) {
    noteEl.textContent = room.note;
    show(noteEl);
  } else {
    hide(noteEl);
  }

  const total = room.totalCount || room.members.length;
  $("stat-joined").textContent = `${room.registeredCount} / ${total}`;
  $("stat-tasks").textContent = String(room.taskCount || 0);
  $("stat-done").textContent = String(room.completedTaskCount || 0);

  const badge = $("lobby-status-badge");
  if (room.registeredCount === total && total > 0) {
    badge.className = "badge badge-gold";
    badge.textContent = "Game Live";
  } else {
    badge.className = "badge badge-open";
    badge.textContent = "Setting Up";
  }

  const sealBanner = $("shuffle-seal-banner");
  if (room.drawRound > 0 && room.commitmentHash) {
    $("lobby-round-badge").textContent = `Draw Round ${room.drawRound}`;
    $("lobby-seal-code").textContent = formatShortFingerprint(room.commitmentHash);
    show(sealBanner);
  } else {
    hide(sealBanner);
  }

  const grid = $("members-grid");
  grid.innerHTML = "";
  room.members.forEach((member) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "member-card";
    if (member.registered) btn.classList.add("is-ready");

    const avatar = document.createElement("span");
    avatar.className = "member-avatar";
    fillAvatarEl(avatar, member.name, member.avatar);

    const info = document.createElement("span");
    info.className = "member-info";
    const nameEl = document.createElement("span");
    nameEl.className = "member-name";
    nameEl.textContent = member.name;
    const statusEl = document.createElement("span");
    statusEl.className = "member-status";
    statusEl.textContent = member.registered ? "Open Portal 🔒" : "Tap to set PIN";
    info.append(nameEl, statusEl);

    const chev = document.createElement("span");
    chev.className = "member-chevron";
    chev.setAttribute("aria-hidden", "true");
    chev.textContent = member.registered ? "→" : "+";

    btn.append(avatar, info, chev);
    btn.addEventListener("click", () => handleLobbyMemberClick(member));
    grid.appendChild(btn);
  });
}

async function handleLobbyMemberClick(member) {
  state.activeMember = member;
  if (member.registered) {
    $("login-title").textContent = `${member.name}'s Portal`;
    $("login-pin").value = "";
    clearError($("login-error"));
    const bioReady = state.bioSupported && state.room
      ? await hasBiometricForMember(state.room.id, member.id)
      : false;
    if (bioReady) show($("login-bio-wrap"));
    else hide($("login-bio-wrap"));
    openModal("modal-login");
    if (!bioReady) setTimeout(() => $("login-pin").focus(), 100);
  } else {
    state.regAvatar = null;
    fillAvatarEl($("reg-avatar-preview"), member.name, null);
    $("reg-avatar-input").value = "";
    hide($("btn-reg-avatar-clear"));
    $("reg-title").textContent = `Hi, ${member.name}!`;
    $("reg-pin").value = "";
    $("reg-pin-confirm").value = "";
    clearError($("reg-error"));
    openModal("modal-register");
    setTimeout(() => $("reg-pin").focus(), 100);
  }
}

// ---------------------------------------------------------------------------
// Register PIN & Immediately Enter Portal
// ---------------------------------------------------------------------------

async function handleRegisterSubmit(e) {
  e.preventDefault();
  const errEl = $("reg-error");
  clearError(errEl);

  const member = state.activeMember;
  if (!member || !state.room) return;

  const pin = $("reg-pin").value.trim();
  const confirmPin = $("reg-pin-confirm").value.trim();
  if (!/^\d{4}$/.test(pin)) {
    return showError(errEl, "Please enter exactly 4 digits (0–9).");
  }
  if (pin !== confirmPin) {
    return showError(errEl, "Both 4-digit PINs must match.");
  }

  const btn = $("btn-reg-submit");
  setBtnBusy(btn, true, "Setting up your encrypted portal…");
  try {
    const bundle = await createMemberCryptoBundle(pin);
    const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/register`, {
      method: "POST",
      body: JSON.stringify({
        memberId: member.id,
        salt: bundle.salt,
        publicKey: bundle.publicKey,
        wrappedPrivateKey: bundle.wrappedPrivateKey,
        authKey: bundle.authKey,
        avatar: state.regAvatar || null,
      }),
    });
    state.room = data.room;
    state.regAvatar = null;
    closeModal("modal-register");
    $("reg-pin").value = "";
    $("reg-pin-confirm").value = "";
    // Unlock straight into their new portal
    const updatedMember = state.room.members.find((m) => m.id === member.id);
    await enterPortal(updatedMember, pin);
    showToast("Portal created! Now select your Chris Child from your paper slip.");
  } catch (err) {
    showError(errEl, err.message);
  } finally {
    setBtnBusy(btn, false);
  }
}

// ---------------------------------------------------------------------------
// Unlock Portal with PIN
// ---------------------------------------------------------------------------

async function handleLoginSubmit(e) {
  e.preventDefault();
  const errEl = $("login-error");
  clearError(errEl);

  const member = state.activeMember;
  if (!member || !state.room) return;
  const pin = $("login-pin").value.trim();
  if (!/^\d{4}$/.test(pin)) return showError(errEl, "Enter your 4-digit PIN.");

  const btn = $("btn-login-submit");
  setBtnBusy(btn, true, "Unlocking portal…");
  try {
    await enterPortal(member, pin);
    $("login-pin").value = "";
    closeModal("modal-login");
  } catch (err) {
    showError(errEl, err.message || "Wrong PIN or secret code.");
  } finally {
    setBtnBusy(btn, false);
  }
}

async function handleBioLogin() {
  const errEl = $("login-error");
  clearError(errEl);
  const member = state.activeMember;
  if (!member || !state.room) return;

  const btn = $("btn-login-bio");
  setBtnBusy(btn, true, "Waiting for Fingerprint / Face ID…");
  try {
    const pin = await unlockPinWithBiometric(state.room.id, member.id);
    try {
      await enterPortal(member, pin);
      closeModal("modal-login");
    } catch (authErr) {
      // PIN was likely reset by the host — clean up stale biometric entry
      await disableBiometricForMember(state.room.id, member.id);
      hide($("login-bio-wrap"));
      throw new Error(authErr.message || "Your PIN changed. Enter your 4-digit PIN.");
    }
  } catch (err) {
    showError(errEl, err.message || "Biometric unlock failed.");
  } finally {
    setBtnBusy(btn, false);
  }
}

async function enterPortal(member, pin) {
  const { authKey, wrapKey } = await deriveAuthKeyForMember(pin, member.salt);
  const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/portal`, {
    method: "POST",
    body: JSON.stringify({ memberId: member.id, authKey }),
  });

  state.room = data.room;
  const freshMember = state.room.members.find((m) => m.id === member.id) || member;
  const privateKey = await unwrapPrivateKey(data.portal.wrappedPrivateKey, wrapKey);
  const bioEnabled = state.bioSupported
    ? await hasBiometricForMember(state.room.id, member.id)
    : false;

  state.portal = {
    memberId: member.id,
    memberName: freshMember.name,
    avatar: freshMember.avatar || null,
    publicKey: freshMember.publicKey,
    authKey,
    sessionPin: pin, // In-memory only while portal is unlocked; scrubbed on Lock & Exit
    privateKey,
    child: null,
    sentTasks: [],
    incomingTasks: [],
    taskBox: data.portal.taskBox || [],
    showChildName: false,
    bioEnabled,
    activeTab: "incoming",
    pendingChildId: null,
    changingChild: false,
    selectedDay: "Anytime",
  };

  await decryptPortalData(data.portal);
  renderPortal();
  showView("view-portal");
}

async function refreshPortalData() {
  if (!state.portal || !state.room) return;
  const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/portal`, {
    method: "POST",
    body: JSON.stringify({
      memberId: state.portal.memberId,
      authKey: state.portal.authKey,
    }),
  });
  state.room = data.room;
  const freshMe = state.room.members.find((m) => m.id === state.portal.memberId);
  if (freshMe) state.portal.avatar = freshMe.avatar || null;
  state.portal.taskBox = data.portal.taskBox || [];
  await decryptPortalData(data.portal);
  renderPortal();
}

async function decryptPortalData(portalPayload) {
  const p = state.portal;
  if (!p) return;

  // 1. Decrypt who I picked as my Chris Child
  if (portalPayload.sealedChild) {
    try {
      const obj = await decryptHybridEnvelope(portalPayload.sealedChild, p.privateKey);
      if (obj && obj.childId && obj.childName) {
        p.child = { id: obj.childId, name: obj.childName };
      }
    } catch {
      p.child = null;
    }
  } else {
    p.child = null;
  }

  // 2. Decrypt my private sent-tasks list & join with live taskBox status
  const boxById = new Map();
  for (const t of portalPayload.taskBox || []) {
    boxById.set(t.id, t);
  }

  let sentRecords = [];
  if (portalPayload.sealedSentTasks) {
    try {
      const parsed = await decryptHybridEnvelope(portalPayload.sealedSentTasks, p.privateKey);
      if (Array.isArray(parsed?.tasks)) sentRecords = parsed.tasks;
    } catch {
      sentRecords = [];
    }
  }

  p.sentTasks = await Promise.all(
    sentRecords.map(async (rec) => {
      const boxItem = boxById.get(rec.taskId);
      const done = Boolean(boxItem?.done);
      let replyNote = "";
      if (done && boxItem?.replyCiphertext) {
        replyNote = (await decryptTaskReply(boxItem.replyCiphertext, rec.taskKeyB64)) || "";
      }
      return { ...rec, done, replyNote };
    })
  );

  // 3. Scan blind taskBox and decrypt ONLY tasks encrypted for me
  const incoming = [];
  for (const item of portalPayload.taskBox || []) {
    const dec = await tryDecryptTaskForMe(item.envelope, p.privateKey);
    if (dec) {
      let replyNote = "";
      if (item.done && item.replyCiphertext) {
        replyNote = (await decryptTaskReply(item.replyCiphertext, dec.taskKeyB64)) || "";
      }
      incoming.push({
        taskId: dec.taskId,
        text: dec.text,
        dayLabel: dec.dayLabel || "",
        taskKeyB64: dec.taskKeyB64,
        completeToken: dec.completeToken,
        done: Boolean(item.done),
        replyNote,
      });
    }
  }
  // Show pending tasks first so nothing gets missed
  incoming.sort((a, b) => Number(a.done) - Number(b.done));
  p.incomingTasks = incoming;
}

// ---------------------------------------------------------------------------
// Render Portal
// ---------------------------------------------------------------------------

function renderPortal() {
  const p = state.portal;
  if (!p || !state.room) return;

  $("portal-welcome").textContent = `Welcome, ${p.memberName}`;
  fillAvatarEl($("portal-avatar-inner"), p.memberName, p.avatar);
  $("change-photo-label").textContent = p.avatar ? "Change Photo" : "Add Photo";

  const bioBtn = $("btn-bio-toggle");
  if (state.bioSupported) {
    show(bioBtn);
    bioBtn.classList.toggle("is-enabled", Boolean(p.bioEnabled));
    $("bio-toggle-label").textContent = p.bioEnabled
      ? "Fingerprint / Face ID On ✓"
      : "Enable Fingerprint / Face ID";
  } else {
    hide(bioBtn);
  }

  if (!p.child || p.changingChild) {
    show($("portal-select-child"));
    hide($("portal-tabs-view"));
    renderChildPicker();
  } else {
    hide($("portal-select-child"));
    show($("portal-tabs-view"));
    renderPortalTabs();
  }
}

function renderChildPicker() {
  const p = state.portal;
  const grid = $("child-picker-grid");
  grid.innerHTML = "";

  const others = state.room.members.filter((m) => m.id !== p.memberId);
  others.forEach((m) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "child-pick-btn";
    if (p.pendingChildId === m.id) btn.classList.add("is-selected");

    const av = document.createElement("span");
    av.className = "child-pick-avatar";
    fillAvatarEl(av, m.name, m.avatar);

    const nm = document.createElement("span");
    nm.className = "child-pick-name";
    nm.textContent = m.name;

    const sub = document.createElement("span");
    sub.className = "child-pick-sub";
    sub.textContent = m.registered ? "Portal ready" : "Not joined yet";

    btn.append(av, nm, sub);
    btn.addEventListener("click", () => {
      p.pendingChildId = m.id;
      $("child-confirm-name").textContent = m.name;
      if (p.child && p.child.id !== m.id && p.sentTasks.length > 0) {
        show($("child-confirm-warn"));
      } else {
        hide($("child-confirm-warn"));
      }
      show($("child-confirm-box"));
      renderChildPicker();
    });
    grid.appendChild(btn);
  });

  if (p.changingChild && p.child) {
    show($("cancel-change-wrap"));
  } else {
    hide($("cancel-change-wrap"));
  }
}

async function handleConfirmChild() {
  const p = state.portal;
  if (!p || !p.pendingChildId) return;
  const target = state.room.members.find((m) => m.id === p.pendingChildId);
  if (!target) return;

  const btn = $("btn-confirm-child");
  setBtnBusy(btn, true, "Locking in…");
  try {
    const sealedChild = await encryptForPublicKey(p.publicKey, {
      childId: target.id,
      childName: target.name,
    });
    const isSwitching = p.child && p.child.id !== target.id;
    const body = {
      memberId: p.memberId,
      authKey: p.authKey,
      sealedChild,
    };
    if (isSwitching) {
      body.sealedSentTasks = null;
    }

    await api(`/api/rooms/${encodeURIComponent(state.room.id)}/child`, {
      method: "POST",
      body: JSON.stringify(body),
    });

    p.child = { id: target.id, name: target.name };
    if (isSwitching) p.sentTasks = [];
    p.pendingChildId = null;
    p.changingChild = false;
    p.showChildName = false;
    p.activeTab = "child";
    hide($("child-confirm-box"));
    renderPortal();
    showToast("Locked in privately! Let the game begin! 🎄");
  } catch (err) {
    showToast(err.message || "Could not save selection.");
  } finally {
    setBtnBusy(btn, false);
  }
}

function renderPortalTabs() {
  const p = state.portal;
  const isIncoming = p.activeTab === "incoming";

  $("tab-my-tasks").classList.toggle("is-active", isIncoming);
  $("tab-my-tasks").setAttribute("aria-selected", String(isIncoming));
  $("tab-my-child").classList.toggle("is-active", !isIncoming);
  $("tab-my-child").setAttribute("aria-selected", String(!isIncoming));

  if (isIncoming) {
    show($("panel-my-tasks"));
    hide($("panel-my-child"));
  } else {
    hide($("panel-my-tasks"));
    show($("panel-my-child"));
  }

  const pendingIncomingCount = p.incomingTasks.filter((t) => !t.done).length;
  const badge = $("incoming-badge");
  if (pendingIncomingCount > 0) {
    badge.textContent = String(pendingIncomingCount);
    show(badge);
  } else {
    hide(badge);
  }

  renderIncomingTasks();
  renderMyChildPanel();
}

function renderIncomingTasks() {
  const p = state.portal;
  const list = $("incoming-tasks-list");
  list.innerHTML = "";

  if (!p.incomingTasks.length) {
    show($("incoming-empty"));
    return;
  }
  hide($("incoming-empty"));

  p.incomingTasks.forEach((task) => {
    const card = document.createElement("div");
    card.className = "task-card" + (task.done ? " is-done" : "");

    const top = document.createElement("div");
    top.className = "task-card-top";
    const badges = document.createElement("div");
    badges.className = "task-badges";
    if (task.dayLabel) {
      const tag = document.createElement("span");
      tag.className = "badge badge-tag";
      tag.textContent = task.dayLabel;
      badges.appendChild(tag);
    }
    const status = document.createElement("span");
    status.className = "badge " + (task.done ? "badge-done" : "badge-pending");
    status.textContent = task.done ? "Done ✓" : "To Do";
    top.append(badges, status);

    const text = document.createElement("p");
    text.className = "task-text";
    text.textContent = task.text;

    card.append(top, text);

    if (task.done) {
      if (task.replyNote) {
        const reply = document.createElement("div");
        reply.className = "task-reply-box";
        const lbl = document.createElement("strong");
        lbl.textContent = "Your note to Chris Mom";
        const body = document.createElement("span");
        body.textContent = task.replyNote;
        reply.append(lbl, body);
        card.appendChild(reply);
      }
    } else {
      const actions = document.createElement("div");
      actions.className = "complete-actions";
      const doneBtn = document.createElement("button");
      doneBtn.type = "button";
      doneBtn.className = "btn btn-primary btn-sm";
      doneBtn.textContent = "Mark as Done ✓";

      const form = document.createElement("form");
      form.className = "complete-form hidden";
      const noteInput = document.createElement("input");
      noteInput.type = "text";
      noteInput.maxLength = 160;
      noteInput.placeholder = "Optional note for your Chris Mom (e.g. Done! 😄)";
      const submitRow = document.createElement("div");
      submitRow.className = "confirm-btn-row";
      submitRow.style.justifyContent = "flex-start";
      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn btn-gold-soft btn-sm";
      cancelBtn.textContent = "Cancel";
      const confirmBtn = document.createElement("button");
      confirmBtn.type = "submit";
      confirmBtn.className = "btn btn-primary btn-sm";
      confirmBtn.textContent = "Confirm Done";

      submitRow.append(confirmBtn, cancelBtn);
      form.append(noteInput, submitRow);

      doneBtn.addEventListener("click", () => {
        hide(actions);
        show(form);
        noteInput.focus();
      });
      cancelBtn.addEventListener("click", () => {
        hide(form);
        show(actions);
      });
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        setBtnBusy(confirmBtn, true, "Sending…");
        try {
          const replyCiphertext = await encryptTaskReply(
            task.taskKeyB64,
            noteInput.value.trim()
          );
          const data = await api(
            `/api/rooms/${encodeURIComponent(state.room.id)}/tasks/${encodeURIComponent(task.taskId)}/complete`,
            {
              method: "POST",
              body: JSON.stringify({
                memberId: p.memberId,
                authKey: p.authKey,
                completeToken: task.completeToken,
                replyCiphertext,
              }),
            }
          );
          if (data.room) state.room = data.room;
          task.done = true;
          task.replyNote = noteInput.value.trim();
          renderPortalTabs();
          showToast("Task marked done! Your Chris Mom can see your update. ✓");
        } catch (err) {
          showToast(err.message || "Could not mark task done.");
          setBtnBusy(confirmBtn, false);
        }
      });

      actions.appendChild(doneBtn);
      card.append(actions, form);
    }

    list.appendChild(card);
  });
}

function renderMyChildPanel() {
  const p = state.portal;
  const childMember = state.room.members.find((m) => m.id === p.child.id);
  const drawRound = Number(state.room.drawRound || 0);
  $("portal-child-label").textContent =
    drawRound > 0 ? `Your Chris Child (Round ${drawRound})` : "Your Chris Child";
  $("portal-child-name").textContent = p.showChildName ? p.child.name : "••••••";
  $("btn-toggle-child-name").textContent = p.showChildName ? "Hide" : "Show";
  const childAv = $("portal-child-avatar");
  if (p.showChildName) {
    fillAvatarEl(childAv, p.child.name, childMember?.avatar || null);
  } else {
    childAv.textContent = "🎁";
  }

  const changeBtn = $("btn-change-child");
  const sealNote = $("portal-seal-note");
  if (drawRound > 0) {
    hide(changeBtn);
    if (state.room.commitmentHash) {
      sealNote.textContent = `Assigned by secret shuffle • Seal ${formatShortFingerprint(state.room.commitmentHash)}`;
      show(sealNote);
    } else {
      hide(sealNote);
    }
  } else {
    show(changeBtn);
    hide(sealNote);
  }

  const childReady = Boolean(childMember && childMember.registered && childMember.publicKey);
  if (childReady) {
    hide($("child-not-ready-box"));
    show($("send-task-form"));
  } else {
    show($("child-not-ready-box"));
    hide($("send-task-form"));
  }

  // Sent tasks list
  $("sent-count-label").textContent = `${p.sentTasks.length} sent`;
  const list = $("sent-tasks-list");
  list.innerHTML = "";
  if (!p.sentTasks.length) {
    show($("sent-empty"));
    return;
  }
  hide($("sent-empty"));

  // Show newest first
  p.sentTasks
    .slice()
    .reverse()
    .forEach((t) => {
      const card = document.createElement("div");
      card.className = "task-card" + (t.done ? " is-done" : "");

      const top = document.createElement("div");
      top.className = "task-card-top";
      const badges = document.createElement("div");
      badges.className = "task-badges";
      if (t.dayLabel) {
        const tag = document.createElement("span");
        tag.className = "badge badge-tag";
        tag.textContent = t.dayLabel;
        badges.appendChild(tag);
      }
      const status = document.createElement("span");
      status.className = "badge " + (t.done ? "badge-done" : "badge-pending");
      status.textContent = t.done ? "Done ✓" : "Pending";
      top.append(badges, status);

      const text = document.createElement("p");
      text.className = "task-text";
      text.textContent = t.text;

      card.append(top, text);

      if (t.done && t.replyNote) {
        const reply = document.createElement("div");
        reply.className = "task-reply-box";
        const lbl = document.createElement("strong");
        lbl.textContent = "Note from your Chris Child";
        const body = document.createElement("span");
        body.textContent = t.replyNote;
        reply.append(lbl, body);
        card.appendChild(reply);
      }

      list.appendChild(card);
    });
}

async function handleSendTask(e) {
  e.preventDefault();
  const errEl = $("task-error");
  clearError(errEl);

  const p = state.portal;
  if (!p || !p.child) return;

  const text = $("task-text-input").value.trim();
  if (!text) return showError(errEl, "Write a task before sending!");

  const childMember = state.room.members.find((m) => m.id === p.child.id);
  if (!childMember || !childMember.publicKey) {
    return showError(errEl, "Your Chris Child needs to set up their portal PIN first.");
  }

  const btn = $("btn-send-task");
  setBtnBusy(btn, true, "Encrypting & dropping task…");
  try {
    const encrypted = await createEncryptedTask(childMember.publicKey, {
      text,
      dayLabel: p.selectedDay,
    });
    const nextRecords = [
      ...p.sentTasks.map((s) => ({
        taskId: s.taskId,
        text: s.text,
        dayLabel: s.dayLabel,
        taskKeyB64: s.taskKeyB64,
      })),
      encrypted.sentRecord,
    ];
    const sealedSentTasks = await encryptForPublicKey(p.publicKey, {
      tasks: nextRecords,
    });

    const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/tasks`, {
      method: "POST",
      body: JSON.stringify({
        memberId: p.memberId,
        authKey: p.authKey,
        taskId: encrypted.taskId,
        envelope: encrypted.envelope,
        completeTokenHash: encrypted.completeTokenHash,
        sealedSentTasks,
      }),
    });

    if (data.room) state.room = data.room;
    p.sentTasks.push({ ...encrypted.sentRecord, done: false, replyNote: "" });
    $("task-text-input").value = "";
    renderMyChildPanel();
    showToast("Secret task dropped anonymously! 🎁");
  } catch (err) {
    showError(errEl, err.message || "Could not send task.");
  } finally {
    setBtnBusy(btn, false);
  }
}

// ---------------------------------------------------------------------------
// Host Controls
// ---------------------------------------------------------------------------

function openHostModal() {
  if (!state.room) return;
  clearError($("host-error"));
  const saved = loadHostCode(state.room.id);
  if (saved) $("host-code-input").value = saved;

  const list = $("host-member-list");
  list.innerHTML = "";
  const joined = state.room.members.filter((m) => m.registered);
  if (!joined.length) {
    const p = document.createElement("p");
    p.className = "tiny muted";
    p.textContent = "Nobody has set a PIN yet.";
    list.appendChild(p);
  } else {
    joined.forEach((m) => {
      const row = document.createElement("div");
      row.className = "host-member-row";
      const span = document.createElement("span");
      span.textContent = m.name;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-gold-soft btn-sm";
      btn.textContent = "Reset PIN";
      btn.addEventListener("click", () => handleHostUnlockMember(m));
      row.append(span, btn);
      list.appendChild(row);
    });
  }

  // Show shuffle readiness message
  const shuffleBtn = $("btn-host-shuffle");
  const shuffleStatus = $("host-shuffle-status");
  const missing = state.room.members.filter((m) => !m.registered || !m.publicKey).map((m) => m.name);
  if (missing.length > 0) {
    shuffleBtn.disabled = true;
    shuffleStatus.textContent = `Waiting for ${missing.join(", ")} to set a 4-digit PIN before everyone can be reshuffled.`;
  } else {
    shuffleBtn.disabled = false;
    const round = Number(state.room.drawRound || 0);
    shuffleStatus.textContent = round > 0
      ? `All ${state.room.members.length} ready! Round ${round} is active. Reshuffling replaces every child privately and clears old tasks (keeps PINs, photos & biometrics).`
      : `All ${state.room.members.length} ready! Assigns every cousin a secret Chris Child right inside their portal — not even the host can peek.`;
  }

  openModal("modal-host");
}

async function handleHostShuffle() {
  const errEl = $("host-error");
  clearError(errEl);
  const hostCode = $("host-code-input").value.trim();
  if (!hostCode) return showError(errEl, "Enter your Host Control Code first.");

  const members = state.room.members;
  const missing = members.filter((m) => !m.registered || !m.publicKey).map((m) => m.name);
  if (missing.length > 0) {
    return showError(errEl, `Waiting for ${missing.join(", ")} to set a 4-digit PIN first.`);
  }

  const ok = window.confirm(
    `Shuffle & assign new secret Chris Children to all ${members.length} cousins?\n\n` +
      "• Nobody gets themselves\n" +
      "• Every cousin's new child appears privately inside their portal\n" +
      "• Old tasks are cleared (all PINs, photos & biometrics stay safe)\n" +
      "• Even you as host will NOT see who got whom"
  );
  if (!ok) return;

  const btn = $("btn-host-shuffle");
  setBtnBusy(btn, true, "Shuffling & encrypting…");
  try {
    const { sealedAssignments, commitmentHash } = await createSealedReshuffle(members);
    const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/shuffle`, {
      method: "POST",
      body: JSON.stringify({ hostCode, sealedAssignments, commitmentHash }),
    });
    saveHostCode(state.room.id, hostCode);
    state.room = data.room;
    closeModal("modal-host");
    if (state.portal) {
      await refreshPortalData();
      state.portal.showChildName = false;
      state.portal.activeTab = "child";
      renderPortal();
    } else {
      renderLobby();
    }
    showToast(
      `Reshuffled (Round ${data.room.drawRound})! Every cousin can now open their portal and tap Show.`,
      4200
    );
  } catch (err) {
    showError(errEl, err.message || "Could not reshuffle.");
  } finally {
    setBtnBusy(btn, false);
  }
}

async function handleHostUnlockMember(member) {
  const errEl = $("host-error");
  clearError(errEl);
  const hostCode = $("host-code-input").value.trim();
  if (!hostCode) return showError(errEl, "Enter your Host Control Code first.");
  const ok = window.confirm(
    `Reset ${member.name}'s PIN?\n\nThey will need to create a new PIN and select their Chris Child from their paper slip again.`
  );
  if (!ok) return;

  try {
    const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/unlock-member`, {
      method: "POST",
      body: JSON.stringify({ hostCode, memberId: member.id }),
    });
    saveHostCode(state.room.id, hostCode);
    state.room = data.room;
    renderLobby();
    openHostModal();
    showToast(`${member.name}'s portal was reset.`);
  } catch (err) {
    showError(errEl, err.message);
  }
}

async function handleResetRoom() {
  const errEl = $("host-error");
  clearError(errEl);
  const hostCode = $("host-code-input").value.trim();
  if (!hostCode) return showError(errEl, "Enter your Host Control Code first.");
  const ok = window.confirm(
    "Reset the entire circle?\n\nAll PINs, child selections, and tasks will be wiped permanently."
  );
  if (!ok) return;

  const btn = $("btn-reset-room");
  setBtnBusy(btn, true, "Resetting…");
  try {
    const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/reset`, {
      method: "POST",
      body: JSON.stringify({ hostCode }),
    });
    saveHostCode(state.room.id, hostCode);
    state.room = data.room;
    closeModal("modal-host");
    renderLobby();
    showToast("Circle reset! Ready for a fresh game.");
  } catch (err) {
    showError(errEl, err.message);
  } finally {
    setBtnBusy(btn, false);
  }
}

// ---------------------------------------------------------------------------
// Auto-refresh polling
// ---------------------------------------------------------------------------

function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(async () => {
    if (document.visibilityState !== "visible" || !state.room) return;
    const anyModal = Array.from(document.querySelectorAll(".modal-backdrop")).some(
      (el) => !el.classList.contains("hidden")
    );
    if (anyModal) return;

    if (state.portal) {
      // Skip background refresh if user is actively typing a task or completion note
      const activeTag = document.activeElement?.tagName;
      if (activeTag === "TEXTAREA" || activeTag === "INPUT") return;
      try {
        await refreshPortalData();
      } catch {
        // ignore transient errors
      }
    } else {
      await loadRoom(state.room.id, { silent: true });
    }
  }, 20_000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

// ---------------------------------------------------------------------------
// Event Wiring & Bootstrap
// ---------------------------------------------------------------------------

function wireEvents() {
  $("btn-add-name").addEventListener("click", () => {
    if (state.draftNames.length < 20) {
      state.draftNames.push("");
      renderNameInputs();
    }
  });
  $("btn-remove-name").addEventListener("click", () => {
    if (state.draftNames.length > 3) {
      state.draftNames.pop();
      renderNameInputs();
    }
  });

  $("create-form").addEventListener("submit", handleCreateSubmit);
  $("register-form").addEventListener("submit", handleRegisterSubmit);
  $("login-form").addEventListener("submit", handleLoginSubmit);
  $("btn-login-bio").addEventListener("click", handleBioLogin);
  $("send-task-form").addEventListener("submit", handleSendTask);

  // Registration photo picker
  $("reg-avatar-input").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    clearError($("reg-error"));
    try {
      const dataUrl = await resizeAvatarFile(file);
      state.regAvatar = dataUrl;
      fillAvatarEl($("reg-avatar-preview"), state.activeMember?.name, dataUrl);
      show($("btn-reg-avatar-clear"));
    } catch (err) {
      showError($("reg-error"), err.message || "Could not load photo.");
      e.target.value = "";
    }
  });
  $("btn-reg-avatar-clear").addEventListener("click", () => {
    state.regAvatar = null;
    $("reg-avatar-input").value = "";
    fillAvatarEl($("reg-avatar-preview"), state.activeMember?.name, null);
    hide($("btn-reg-avatar-clear"));
  });

  // Change avatar inside portal
  const openPortalPhotoPicker = () => $("portal-avatar-input").click();
  $("btn-portal-avatar").addEventListener("click", openPortalPhotoPicker);
  $("btn-change-photo").addEventListener("click", openPortalPhotoPicker);
  $("portal-avatar-input").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file || !state.portal || !state.room) return;
    try {
      const dataUrl = await resizeAvatarFile(file);
      const data = await api(`/api/rooms/${encodeURIComponent(state.room.id)}/avatar`, {
        method: "POST",
        body: JSON.stringify({
          memberId: state.portal.memberId,
          authKey: state.portal.authKey,
          avatar: dataUrl,
        }),
      });
      if (data.room) state.room = data.room;
      state.portal.avatar = dataUrl;
      renderPortal();
      showToast("Photo updated! Looking festive! 📸");
    } catch (err) {
      showToast(err.message || "Could not upload photo.");
    } finally {
      e.target.value = "";
    }
  });

  // Biometric (Fingerprint / Face ID) toggle inside portal
  $("btn-bio-toggle").addEventListener("click", async () => {
    const p = state.portal;
    if (!p || !state.room) return;
    const btn = $("btn-bio-toggle");
    if (p.bioEnabled) {
      await disableBiometricForMember(state.room.id, p.memberId);
      p.bioEnabled = false;
      renderPortal();
      showToast("Fingerprint / Face ID unlock turned off on this phone.");
      return;
    }
    if (!p.sessionPin) {
      showToast("Log out and back in with your 4-digit PIN once to enable biometrics.");
      return;
    }
    btn.disabled = true;
    try {
      await enableBiometricForMember({
        roomId: state.room.id,
        memberId: p.memberId,
        memberName: p.memberName,
        pin: p.sessionPin,
      });
      p.bioEnabled = true;
      renderPortal();
      showToast("Fingerprint / Face ID enabled! Next time tap to unlock.");
    } catch (err) {
      showToast(err.message || "Could not enable biometric unlock.");
    } finally {
      btn.disabled = false;
    }
  });

  $("btn-resume").addEventListener("click", () => {
    const last = loadLastRoom();
    if (last?.id) {
      setRoomUrl(last.id);
      loadRoom(last.id);
    }
  });

  $("btn-copy-link").addEventListener("click", () => {
    if (state.room) copyText(inviteUrlFor(state.room.id), "Invite link copied!");
  });
  $("btn-share-inline").addEventListener("click", () => {
    if (state.room) copyText(inviteUrlFor(state.room.id), "Invite link copied!");
  });
  $("btn-copy-host-code").addEventListener("click", () => {
    copyText($("host-code-display").textContent, "Host code copied!");
  });
  $("btn-dismiss-banner").addEventListener("click", () => hide($("host-created-banner")));

  $("btn-refresh-lobby").addEventListener("click", async () => {
    if (!state.room) return;
    const btn = $("btn-refresh-lobby");
    btn.classList.add("spinning");
    await loadRoom(state.room.id, { silent: true });
    setTimeout(() => btn.classList.remove("spinning"), 420);
  });

  $("btn-refresh-portal").addEventListener("click", async () => {
    if (!state.portal) return;
    const btn = $("btn-refresh-portal");
    btn.classList.add("spinning");
    try {
      await refreshPortalData();
      showToast("Portal refreshed");
    } catch (err) {
      showToast(err.message || "Could not refresh.");
    } finally {
      setTimeout(() => btn.classList.remove("spinning"), 420);
    }
  });

  $("btn-lock-portal").addEventListener("click", () => {
    lockAndClearPortal();
    renderLobby();
    showView("view-lobby");
    showToast("Portal locked");
  });

  $("btn-cancel-child").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.pendingChildId = null;
    hide($("child-confirm-box"));
    renderChildPicker();
  });
  $("btn-confirm-child").addEventListener("click", handleConfirmChild);
  $("btn-back-to-tabs").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.changingChild = false;
    state.portal.pendingChildId = null;
    hide($("child-confirm-box"));
    renderPortal();
  });

  $("tab-my-tasks").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.activeTab = "incoming";
    renderPortalTabs();
  });
  $("tab-my-child").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.activeTab = "child";
    renderPortalTabs();
  });

  $("btn-toggle-child-name").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.showChildName = !state.portal.showChildName;
    renderMyChildPanel();
  });
  $("btn-change-child").addEventListener("click", () => {
    if (!state.portal) return;
    state.portal.changingChild = true;
    state.portal.pendingChildId = null;
    hide($("child-confirm-box"));
    renderPortal();
  });

  // Day chips
  $("day-chips").querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      if (!state.portal) return;
      state.portal.selectedDay = chip.dataset.day;
      $("day-chips").querySelectorAll(".chip").forEach((c) => {
        c.classList.toggle("is-selected", c === chip);
      });
    });
  });

  // Quick idea chips
  $("idea-chips").querySelectorAll(".idea-chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ta = $("task-text-input");
      ta.value = btn.textContent;
      ta.focus();
    });
  });

  $("btn-open-host").addEventListener("click", openHostModal);
  $("btn-host-shuffle").addEventListener("click", handleHostShuffle);
  $("btn-reset-room").addEventListener("click", handleResetRoom);
  $("btn-new-circle").addEventListener("click", () => {
    setRoomUrl("");
    hide($("host-created-banner"));
    showCreateView();
  });

  // Modals
  document.querySelectorAll("[data-close-modal]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
  });
  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal-backdrop").forEach((el) => {
        if (!el.classList.contains("hidden")) closeModal(el.id);
      });
    }
  });

  // Restrict PIN fields to digits only for clean 4-digit entry on all devices
  ["reg-pin", "reg-pin-confirm", "login-pin"].forEach((id) => {
    const el = $(id);
    if (!el) return;
    el.addEventListener("input", () => {
      el.value = el.value.replace(/\D/g, "").slice(0, 4);
    });
  });

  // Show/hide password toggles
  document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = $(btn.dataset.togglePw);
      if (!input) return;
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
    });
  });
}

async function bootstrap() {
  initSnow();
  wireEvents();

  try {
    assertCryptoAvailable();
  } catch (err) {
    $("crypto-warning-text").textContent = err.message;
    show($("crypto-warning"));
    hide($("view-loading"));
    return;
  }

  state.bioSupported = await isBiometricAvailable();

  const roomId = getRoomIdFromUrl();
  if (roomId) {
    loadRoom(roomId);
  } else {
    showCreateView();
  }
}

bootstrap();
