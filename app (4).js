const memStore = {};
const safeStorage = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return memStore[k] || null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} memStore[k] = v; },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} delete memStore[k]; }
};

const ICE_CFG = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:global.stun.twilio.com:3478' }
  ],
  iceCandidatePoolSize: 8
};

let authMode = 'login';
let currentUser = null;
let contacts = {};
let rooms = {};
let messages = {};
let blockedUsers = [];
let activeChatId = null;
let peerObj = null;
let conns = {};
let directPC = null;
let directDC = null;
let selectedMsgId = null;
let editingMsgId = null;
let replyingTo = null;
let createRoomType = 'group';
let mediaRec = null;
let audioChunks = [];
let localStream = null;
let activeCall = null;
let retryTimer = null;
let pinBuffer = '';
let pendingPinUser = null;

function fallbackHash(str) {
  let h = 2166136261 >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ('00000000' + (h >>> 0).toString(16)).slice(-8) + '_' + str.length;
}

async function hashPass(pass) {
  try {
    if (window.crypto && crypto.subtle) {
      const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pass));
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }
  } catch (e) {}
  return fallbackHash(pass);
}

function xorCrypt(str, key) {
  let out = '';
  for (let i = 0; i < str.length; i++) {
    out += String.fromCharCode(str.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  }
  return out;
}

function encodePayload(obj, secret) {
  const raw = unescape(encodeURIComponent(JSON.stringify(obj)));
  return btoa(xorCrypt(raw, secret || 'teleclone_e2ee'));
}

function decodePayload(b64, secret) {
  const raw = xorCrypt(atob(b64), secret || 'teleclone_e2ee');
  return JSON.parse(decodeURIComponent(escape(raw)));
}

/* PIN Lock Logic */
function getUserPin(username) {
  return safeStorage.get('tc_pin_' + username) || '';
}

function showPinLock(userObj) {
  pendingPinUser = userObj;
  pinBuffer = '';
  updatePinDots();
  document.getElementById('pin-err').textContent = '';
  document.getElementById('pin-sub').textContent = 'Аккаунт: @' + userObj.username;
  document.getElementById('auth-view').classList.add('hidden');
  document.getElementById('app-view').classList.add('hidden');
  document.getElementById('pin-lock').classList.remove('hidden');
}

function updatePinDots() {
  for (let i = 0; i < 4; i++) {
    document.getElementById('pd-' + i).classList.toggle('filled', i < pinBuffer.length);
  }
}

async function pressPinDigit(d) {
  if (!pendingPinUser || pinBuffer.length >= 4) return;
  pinBuffer += d;
  updatePinDots();
  document.getElementById('pin-err').textContent = '';

  if (pinBuffer.length === 4) {
    const savedHash = getUserPin(pendingPinUser.username);
    const enteredHash = await hashPass('pin_' + pinBuffer);
    if (enteredHash === savedHash) {
      const u = pendingPinUser;
      pendingPinUser = null;
      pinBuffer = '';
      document.getElementById('pin-lock').classList.add('hidden');
      startApp(u);
    } else {
      document.getElementById('pin-err').textContent = 'Неверный PIN-код';
      setTimeout(() => {
        pinBuffer = '';
        updatePinDots();
      }, 300);
    }
  }
}

function backspacePin() {
  if (pinBuffer.length > 0) {
    pinBuffer = pinBuffer.slice(0, -1);
    updatePinDots();
  }
}

function lockAppNow() {
  if (!currentUser || !getUserPin(currentUser.username)) return;
  showPinLock(currentUser);
}

function logoutFromPin() {
  pendingPinUser = null;
  pinBuffer = '';
  safeStorage.del('tc_session');
  location.reload();
}

async function saveUserPin() {
  const val = document.getElementById('new-pin-inp').value.trim();
  if (!/^\d{4}$/.test(val)) {
    alert('PIN-код должен состоять ровно из 4 цифр');
    return;
  }
  const h = await hashPass('pin_' + val);
  safeStorage.set('tc_pin_' + currentUser.username, h);
  document.getElementById('new-pin-inp').value = '';
  refreshPinUI();
  alert('4-значный PIN-код установлен!');
}

function disableUserPin() {
  if (!confirm('Отключить защиту PIN-кодом?')) return;
  safeStorage.del('tc_pin_' + currentUser.username);
  refreshPinUI();
}

function refreshPinUI() {
  if (!currentUser) return;
  const hasPin = !!getUserPin(currentUser.username);
  document.getElementById('pin-status-lbl').textContent = hasPin ? 'Включён' : 'Выкл';
  document.getElementById('disable-pin-btn').classList.toggle('hidden', !hasPin);
  document.getElementById('quick-lock-btn').classList.toggle('hidden', !hasPin);
}

/* Auth */
function setAuthMode(m) {
  authMode = m;
  document.getElementById('tab-login').classList.toggle('active', m === 'login');
  document.getElementById('tab-reg').classList.toggle('active', m === 'reg');
  document.getElementById('name-wrap').classList.toggle('hidden', m === 'login');
  document.getElementById('auth-submit').textContent = m === 'login' ? 'Войти' : 'Создать аккаунт';
  document.getElementById('auth-err').textContent = '';
}

async function handleAuth() {
  const errEl = document.getElementById('auth-err');
  errEl.textContent = '';
  let user = document.getElementById('auth-user').value.trim().toLowerCase().replace(/^@/, '');
  const pass = document.getElementById('auth-pass').value;
  const name = document.getElementById('auth-name').value.trim();

  if (!/^[a-z0-9_]{3,20}$/.test(user)) {
    errEl.textContent = 'Логин: 3-20 символов (латиница a-z, цифры, _)';
    return;
  }
  if (pass.length < 4) {
    errEl.textContent = 'Пароль должен быть не короче 4 символов';
    return;
  }

  const users = JSON.parse(safeStorage.get('tc_users') || '{}');
  const pHash = await hashPass(pass);

  if (authMode === 'reg') {
    if (users[user]) {
      errEl.textContent = 'Этот @username уже занят в этом браузере';
      return;
    }
    users[user] = { username: user, name: name || user, passHash: pHash, avatar: '' };
    safeStorage.set('tc_users', JSON.stringify(users));
  } else {
    if (!users[user]) {
      errEl.textContent = 'Аккаунт не найден. Переключитесь на «Регистрация»';
      return;
    }
    if (users[user].passHash !== pHash) {
      errEl.textContent = 'Неверный пароль';
      return;
    }
  }

  safeStorage.set('tc_session', user);
  startApp(users[user]);
}

function loadUserData() {
  const u = currentUser.username;
  contacts = JSON.parse(safeStorage.get('tc_contacts_' + u) || '{}');
  rooms = JSON.parse(safeStorage.get('tc_rooms_' + u) || '{}');
  messages = JSON.parse(safeStorage.get('tc_msgs_' + u) || '{}');
  blockedUsers = JSON.parse(safeStorage.get('tc_blocked_' + u) || '[]');
}

function saveUserData() {
  const u = currentUser.username;
  safeStorage.set('tc_contacts_' + u, JSON.stringify(contacts));
  safeStorage.set('tc_rooms_' + u, JSON.stringify(rooms));
  safeStorage.set('tc_msgs_' + u, JSON.stringify(messages));
  safeStorage.set('tc_blocked_' + u, JSON.stringify(blockedUsers));
}

function renderAvatar(el, name, av) {
  if (av) {
    el.innerHTML = `<img src="${av}" alt="">`;
  } else {
    el.textContent = (name || '?').slice(0, 2).toUpperCase();
  }
}

function isRoomId(id) {
  return String(id || '').startsWith('room_');
}

function startApp(userObj) {
  currentUser = userObj;
  loadUserData();
  refreshPinUI();
  document.getElementById('auth-view').classList.add('hidden');
  document.getElementById('pin-lock').classList.add('hidden');
  document.getElementById('app-view').classList.remove('hidden');

  document.getElementById('me-name').textContent = currentUser.name;
  renderAvatar(document.getElementById('me-av'), currentUser.name, currentUser.avatar);

  const params = new URLSearchParams(location.search);
  const addParam = params.get('add');
  if (addParam) {
    const clean = addParam.trim().toLowerCase().replace(/^@/, '');
    if (clean && clean !== currentUser.username) {
      ensureContact(clean);
      openChat(clean);
    }
  }

  const joinParam = params.get('join');
  if (joinParam) {
    try {
      const info = decodePayload(joinParam, 'tc_invite');
      if (info && info.id && info.title) {
        const mems = Array.from(new Set([...(info.members || []), info.owner, currentUser.username]));
        rooms[info.id] = {
          id: info.id,
          type: info.type || 'group',
          title: info.title,
          owner: info.owner,
          members: mems
        };
        mems.forEach(m => { if (m && m !== currentUser.username) ensureContact(m); });
        saveUserData();
        openChat(info.id);
      }
    } catch (e) {}
  }

  renderChatList();
  if (!peerObj || peerObj.destroyed) connectGateway(false);
  startQueueLoop();
}

function logout() {
  safeStorage.del('tc_session');
  location.reload();
}

function setGwStatus(state, text) {
  const dot = document.getElementById('gw-dot');
  dot.className = 'dot ' + state;
  document.getElementById('gw-text').textContent = text;
}

function getAllTargetPeers() {
  const set = new Set(Object.keys(contacts));
  Object.values(rooms).forEach(r => (r.members || []).forEach(m => {
    if (m && m !== currentUser.username) set.add(m);
  }));
  return Array.from(set);
}

function connectGateway(manual) {
  if (peerObj) { try { peerObj.destroy(); } catch (e) {} peerObj = null; }
  const customHost = (safeStorage.get('tc_custom_gw') || '').trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const peerId = 'tc_' + currentUser.username;
  setGwStatus('warn', customHost ? 'Подключение к шлюзу...' : 'Поиск шлюза...');

  const opts = customHost
    ? { host: customHost, port: 443, path: '/', secure: true, config: ICE_CFG }
    : { config: ICE_CFG };

  let settled = false;
  const timer = setTimeout(() => {
    if (!settled) {
      settled = true;
      setGwStatus('warn', 'Автономный P2P режим (⚡)');
    }
  }, 6000);

  try {
    const p = new Peer(peerId, opts);
    peerObj = p;

    p.on('open', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      setGwStatus('on', customHost ? 'В сети • Свой шлюз' : 'В сети • P2P');
      getAllTargetPeers().forEach(cid => {
        if (!blockedUsers.includes(cid)) connectToPeer(cid);
      });
    });

    p.on('connection', conn => setupDataConn(conn));
    p.on('call', call => handleIncomingCall(call));

    p.on('error', () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        setGwStatus('warn', 'Автономный P2P режим (⚡)');
      }
    });

    p.on('disconnected', () => {
      setGwStatus('warn', 'Переподключение...');
      setTimeout(() => { if (peerObj && !peerObj.destroyed) try { peerObj.reconnect(); } catch (e) {} }, 2000);
    });
  } catch (e) {
    setGwStatus('warn', 'Автономный P2P режим (⚡)');
  }
}

function connectToPeer(cid) {
  if (!cid || cid === currentUser.username || isRoomId(cid)) return;
  if (!peerObj || peerObj.disconnected || peerObj.destroyed) return;
  if (blockedUsers.includes(cid)) return;
  if (conns[cid] && conns[cid].open) return;
  try {
    const conn = peerObj.connect('tc_' + cid, { reliable: true });
    setupDataConn(conn);
  } catch (e) {}
}

function reconnectPeer() {
  if (!activeChatId) return;
  if (isRoomId(activeChatId)) {
    const r = rooms[activeChatId];
    if (r) (r.members || []).forEach(m => { if (m !== currentUser.username) connectToPeer(m); });
    updateChatHeader();
    return;
  }
  if (conns[activeChatId]) { try { conns[activeChatId].close(); } catch (e) {} delete conns[activeChatId]; }
  connectToPeer(activeChatId);
  updateChatHeader();
}

function setupDataConn(conn) {
  const cid = conn.peer.replace(/^tc_/, '');
  if (blockedUsers.includes(cid)) { conn.close(); return; }
  conns[cid] = conn;

  conn.on('open', () => {
    ensureContact(cid);
    sendRawTo(cid, {
      t: 'hello',
      name: currentUser.name,
      avatar: currentUser.avatar || ''
    });
    Object.values(rooms).forEach(r => {
      if ((r.members || []).includes(cid)) {
        sendRawTo(cid, { t: 'room_sync', room: r });
      }
    });
    flushQueueForPeer(cid);
    renderChatList();
    if (activeChatId) updateChatHeader();
  });

  conn.on('data', data => handleIncomingPacket(cid, data));
  conn.on('close', () => {
    if (activeChatId) updateChatHeader();
    renderChatList();
  });
}

function sendRawTo(cid, obj) {
  const secret = [currentUser.username, cid].sort().join(':');
  const packet = { enc: encodePayload(obj, secret) };
  if (cid === 'direct_peer' && directDC && directDC.readyState === 'open') {
    directDC.send(JSON.stringify(packet));
    return true;
  }
  if (conns[cid] && conns[cid].open) {
    conns[cid].send(packet);
    return true;
  }
  return false;
}

function broadcastRoomPacket(roomId, obj) {
  const r = rooms[roomId];
  if (!r) return false;
  let sentAny = false;
  (r.members || []).forEach(m => {
    if (m && m !== currentUser.username && !blockedUsers.includes(m)) {
      if (sendRawTo(m, { ...obj, roomId })) sentAny = true;
    }
  });
  return sentAny;
}

const chunkBuffers = {};

function handleIncomingPacket(cid, raw) {
  if (blockedUsers.includes(cid)) return;
  let data = raw;
  try {
    if (typeof raw === 'string') raw = JSON.parse(raw);
    if (raw && raw.enc) {
      const secret = [currentUser.username, cid].sort().join(':');
      data = decodePayload(raw.enc, secret);
    }
  } catch (e) { return; }

  ensureContact(cid);

  if (data.t === 'hello') {
    contacts[cid].name = data.name || cid;
    contacts[cid].avatar = data.avatar || '';
    saveUserData();
    renderChatList();
    if (activeChatId === cid) updateChatHeader();
    return;
  }

  if (data.t === 'room_sync' && data.room && data.room.id) {
    const r = data.room;
    const prev = rooms[r.id];
    const mergedMembers = Array.from(new Set([...(prev?.members || []), ...(r.members || []), currentUser.username]));
    rooms[r.id] = { ...r, members: mergedMembers };
    mergedMembers.forEach(m => {
      if (m && m !== currentUser.username) {
        ensureContact(m);
        connectToPeer(m);
      }
    });
    saveUserData();
    renderChatList();
    if (activeChatId === r.id) updateChatHeader();
    return;
  }

  const targetThread = data.roomId || cid;

  if (data.t === 'ack') {
    const list = messages[targetThread] || [];
    const m = list.find(x => x.id === data.id);
    if (m) {
      m.status = 'delivered';
      saveUserData();
      if (activeChatId === targetThread) renderMessages();
    }
    return;
  }

  if (data.t === 'edit') {
    const list = messages[targetThread] || [];
    const m = list.find(x => x.id === data.id);
    if (m) {
      m.text = data.text;
      m.edited = true;
      saveUserData();
      if (activeChatId === targetThread) renderMessages();
      renderChatList();
    }
    return;
  }

  if (data.t === 'del') {
    messages[targetThread] = (messages[targetThread] || []).filter(x => x.id !== data.id);
    saveUserData();
    if (activeChatId === targetThread) renderMessages();
    renderChatList();
    return;
  }

  if (data.t === 'react') {
    const list = messages[targetThread] || [];
    const m = list.find(x => x.id === data.id);
    if (m) {
      if (!m.reactions) m.reactions = {};
      if (data.emoji) m.reactions[cid] = data.emoji;
      else delete m.reactions[cid];
      saveUserData();
      if (activeChatId === targetThread) renderMessages();
    }
    return;
  }

  if (data.t === 'chunk') {
    if (!chunkBuffers[data.id]) chunkBuffers[data.id] = { parts: [], total: data.total, meta: data.meta };
    chunkBuffers[data.id].parts[data.idx] = data.chunk;
    const received = chunkBuffers[data.id].parts.filter(Boolean).length;
    if (received === data.total) {
      const fullDataUrl = chunkBuffers[data.id].parts.join('');
      const meta = chunkBuffers[data.id].meta;
      delete chunkBuffers[data.id];
      acceptIncomingMsg(cid, targetThread, {
        id: data.id,
        kind: meta.kind,
        fileName: meta.fileName,
        dataUrl: fullDataUrl,
        replyTo: meta.replyTo || null,
        ts: meta.ts
      });
    }
    return;
  }

  if (data.t === 'msg') {
    acceptIncomingMsg(cid, targetThread, data);
  }
}

function acceptIncomingMsg(senderCid, threadId, msgObj) {
  if (isRoomId(threadId)) {
    const r = rooms[threadId];
    if (r && r.type === 'channel' && r.owner !== senderCid) return;
  }
  sendRawTo(senderCid, { t: 'ack', id: msgObj.id, roomId: isRoomId(threadId) ? threadId : undefined });
  if (!messages[threadId]) messages[threadId] = [];
  if (messages[threadId].some(x => x.id === msgObj.id)) return;

  messages[threadId].push({
    id: msgObj.id,
    from: senderCid,
    kind: msgObj.kind || 'text',
    text: msgObj.text || '',
    dataUrl: msgObj.dataUrl || '',
    fileName: msgObj.fileName || '',
    replyTo: msgObj.replyTo || null,
    reactions: {},
    ts: msgObj.ts || Date.now(),
    status: 'delivered',
    edited: false
  });
  saveUserData();
  renderChatList();
  if (activeChatId === threadId) renderMessages();
}

function ensureContact(cid) {
  if (!cid || cid === currentUser.username || isRoomId(cid)) return;
  if (!contacts[cid]) {
    contacts[cid] = { username: cid, name: cid, avatar: '' };
    saveUserData();
  }
}

function addContactByInput() {
  const inp = document.getElementById('add-user-inp');
  const cid = inp.value.trim().toLowerCase().replace(/^@/, '');
  if (!cid || cid === currentUser.username) return;
  inp.value = '';
  ensureContact(cid);
  renderChatList();
  openChat(cid);
  connectToPeer(cid);
}

function isPeerOnline(cid) {
  if (cid === 'direct_peer') return directDC && directDC.readyState === 'open';
  if (isRoomId(cid)) {
    const r = rooms[cid];
    if (!r) return false;
    return (r.members || []).some(m => m !== currentUser.username && isPeerOnline(m));
  }
  return !!(conns[cid] && conns[cid].open);
}

function getMsgSnippet(m) {
  if (!m) return '';
  if (m.kind === 'image') return '🖼️ Фото';
  if (m.kind === 'audio') return '🎤 Голосовое';
  if (m.kind === 'file') return '📎 ' + (m.fileName || 'Файл');
  return m.text || '';
}

function renderChatList() {
  const listEl = document.getElementById('chat-list');
  const ids = [...Object.keys(rooms), ...Object.keys(contacts)];
  if (!ids.length) {
    listEl.innerHTML = '<div style="text-align:center;color:var(--mt);font-size:13px;padding:24px">Список чатов пуст. Нажмите ✎ снизу, чтобы создать группу или канал</div>';
    return;
  }
  ids.sort((a, b) => {
    const la = (messages[a] || []).slice(-1)[0]?.ts || (rooms[a]?.createdAt || 0);
    const lb = (messages[b] || []).slice(-1)[0]?.ts || (rooms[b]?.createdAt || 0);
    return lb - la;
  });

  listEl.innerHTML = ids.map(id => {
    const isRoom = isRoomId(id);
    const r = isRoom ? rooms[id] : null;
    const c = !isRoom ? contacts[id] : null;
    const title = isRoom ? (r.type === 'channel' ? '📢 ' : '👥 ') + r.title : (c.name || id);
    const last = (messages[id] || []).slice(-1)[0];
    const preview = !isRoom && blockedUsers.includes(id)
      ? '🚫 Заблокирован'
      : last
        ? (isRoom && r.type === 'group' ? (last.from === currentUser.username ? 'Вы: ' : '@' + last.from + ': ') : '') + getMsgSnippet(last)
        : isRoom ? (r.type === 'channel' ? 'Канал • ' : 'Группа • ') + (r.members?.length || 1) + ' уч.' : '@' + id;
    const timeStr = last ? new Date(last.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '';
    const online = isPeerOnline(id);
    const avHtml = isRoom
      ? (r.type === 'channel' ? '📢' : '👥')
      : (c.avatar ? `<img src="${c.avatar}">` : (c.name || id).slice(0, 2).toUpperCase());

    return `<div class="chat-item ${activeChatId === id ? 'active' : ''}" onclick="openChat('${id}')">
      <div class="av">${avHtml}</div>
      <div class="ci-body">
        <div class="ci-top">
          <div class="ci-name">${escapeHtml(title)} ${online ? '🟢' : ''}</div>
          <div class="ci-time">${timeStr}</div>
        </div>
        <div class="ci-last">${escapeHtml(preview)}</div>
      </div>
    </div>`;
  }).join('');
}

function openChat(id) {
  activeChatId = id;
  cancelEdit();
  cancelReply();
  document.getElementById('empty-chat').classList.add('hidden');
  document.getElementById('active-chat').classList.remove('hidden');
  document.getElementById('chat-area').classList.add('open');
  updateChatHeader();
  renderMessages();
  renderChatList();
  if (isRoomId(id)) {
    const r = rooms[id];
    if (r) (r.members || []).forEach(m => { if (m !== currentUser.username) connectToPeer(m); });
  } else {
    connectToPeer(id);
  }
}

function closeChatMobile() {
  document.getElementById('chat-area').classList.remove('open');
  activeChatId = null;
  cancelEdit();
  cancelReply();
  renderChatList();
}

function updateChatHeader() {
  if (!activeChatId) return;
  const isRoom = isRoomId(activeChatId);
  const dot = document.getElementById('peer-dot');
  const st = document.getElementById('peer-status');

  document.getElementById('call-a-btn').classList.toggle('hidden', isRoom);
  document.getElementById('call-v-btn').classList.toggle('hidden', isRoom);
  document.getElementById('block-btn').classList.toggle('hidden', isRoom);
  document.getElementById('room-info-btn').classList.toggle('hidden', !isRoom);

  if (isRoom) {
    const r = rooms[activeChatId];
    if (!r) return;
    document.getElementById('peer-name').textContent = (r.type === 'channel' ? '📢 ' : '👥 ') + r.title;
    renderAvatar(document.getElementById('peer-av'), r.type === 'channel' ? '📢' : '👥', '');
    document.getElementById('blocked-bar').classList.add('hidden');

    const readOnlyChannel = r.type === 'channel' && r.owner !== currentUser.username;
    document.getElementById('channel-ro-bar').classList.toggle('hidden', !readOnlyChannel);
    document.getElementById('composer').classList.toggle('hidden', readOnlyChannel);

    const onlineCount = (r.members || []).filter(m => m !== currentUser.username && isPeerOnline(m)).length;
    dot.className = onlineCount > 0 ? 'dot on' : 'dot warn';
    st.textContent = `${r.members?.length || 1} уч. • в сети: ${onlineCount}`;
    return;
  }

  document.getElementById('channel-ro-bar').classList.add('hidden');
  const c = contacts[activeChatId] || { name: activeChatId, avatar: '' };
  document.getElementById('peer-name').textContent = c.name || activeChatId;
  renderAvatar(document.getElementById('peer-av'), c.name || activeChatId, c.avatar);

  const isBlocked = blockedUsers.includes(activeChatId);
  document.getElementById('blocked-bar').classList.toggle('hidden', !isBlocked);
  document.getElementById('composer').classList.toggle('hidden', isBlocked);
  document.getElementById('block-btn').style.color = isBlocked ? 'var(--er)' : '';

  if (isBlocked) {
    dot.className = 'dot off';
    st.textContent = 'Заблокирован';
  } else if (isPeerOnline(activeChatId)) {
    dot.className = 'dot on';
    st.textContent = '🔒 E2EE соединение активно';
  } else {
    dot.className = 'dot warn';
    st.textContent = 'Оффлайн (сообщения в очереди)';
  }
}

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

function scrollToMsg(id) {
  const el = document.getElementById('msg-' + id);
  if (!el) return;
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.add('msg-hl');
  setTimeout(() => el.classList.remove('msg-hl'), 1200);
}

function renderReactionsHtml(m) {
  const map = m.reactions || {};
  const entries = Object.entries(map);
  if (!entries.length) return '';
  const grouped = {};
  entries.forEach(([uid, emoji]) => {
    if (!grouped[emoji]) grouped[emoji] = [];
    grouped[emoji].push(uid);
  });
  return `<div class="react-row">${Object.entries(grouped).map(([emoji, users]) => {
    const mine = users.includes(currentUser.username);
    return `<span class="react-pill ${mine ? 'mine' : ''}" onclick="event.stopPropagation();quickToggleReaction('${m.id}','${emoji}')">${emoji} ${users.length}</span>`;
  }).join('')}</div>`;
}

function renderMessages() {
  if (!activeChatId) return;
  const box = document.getElementById('msgs');
  const list = messages[activeChatId] || [];
  const isGroup = isRoomId(activeChatId) && rooms[activeChatId]?.type === 'group';

  box.innerHTML = list.map(m => {
    const isMe = m.from === currentUser.username;
    const senderHeader = (!isMe && isGroup)
      ? `<div style="font-size:11.5px;font-weight:800;color:var(--yl);margin-bottom:3px">${escapeHtml(contacts[m.from]?.name || '@' + m.from)}</div>`
      : '';
    let quoteHtml = '';
    if (m.replyTo && m.replyTo.id) {
      quoteHtml = `<div class="reply-quote" onclick="event.stopPropagation();scrollToMsg('${m.replyTo.id}')">
        <div class="rq-author">${escapeHtml(m.replyTo.author || '')}</div>
        <div class="rq-txt">${escapeHtml(m.replyTo.snippet || '')}</div>
      </div>`;
    }
    let body = '';
    if (m.kind === 'image') {
      body = `<img class="chat-img" src="${m.dataUrl}" onclick="event.stopPropagation();window.open('${m.dataUrl}')">`;
    } else if (m.kind === 'audio') {
      body = `<audio controls src="${m.dataUrl}" onclick="event.stopPropagation()"></audio>`;
    } else if (m.kind === 'file') {
      body = `<a href="${m.dataUrl}" download="${escapeHtml(m.fileName)}" style="text-decoration:underline;font-weight:700" onclick="event.stopPropagation()">📎 ${escapeHtml(m.fileName)}</a>`;
    } else {
      body = `<div>${escapeHtml(m.text)}</div>`;
    }
    const reactHtml = renderReactionsHtml(m);
    const time = new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const tick = isMe ? (m.status === 'delivered' ? '✓✓' : '🕒') : '';
    const ed = m.edited ? 'изм. ' : '';
    return `<div id="msg-${m.id}" class="msg ${isMe ? 'me' : 'them'}" onclick="openMsgCtx('${m.id}')">
      ${senderHeader}
      ${quoteHtml}
      ${body}
      ${reactHtml}
      <div class="msg-meta"><span>${ed}${time}</span><span>${tick}</span></div>
    </div>`;
  }).join('');
  box.scrollTop = box.scrollHeight;
}

function genId() {
  return Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 7);
}

function sendPacketToThread(threadId, packetObj) {
  if (isRoomId(threadId)) {
    return broadcastRoomPacket(threadId, packetObj);
  }
  return sendRawTo(threadId, packetObj);
}

function canPostInActiveChat() {
  if (!activeChatId) return false;
  if (isRoomId(activeChatId)) {
    const r = rooms[activeChatId];
    return r && (r.type !== 'channel' || r.owner === currentUser.username);
  }
  return !blockedUsers.includes(activeChatId);
}

function sendText() {
  if (!canPostInActiveChat()) return;
  const inp = document.getElementById('msg-inp');
  const text = inp.value.trim();
  if (!text) return;
  inp.value = '';

  if (editingMsgId) {
    const list = messages[activeChatId] || [];
    const m = list.find(x => x.id === editingMsgId);
    if (m) {
      m.text = text;
      m.edited = true;
      saveUserData();
      sendPacketToThread(activeChatId, { t: 'edit', id: editingMsgId, text });
    }
    cancelEdit();
    renderMessages();
    renderChatList();
    return;
  }

  const replyPayload = replyingTo ? { ...replyingTo } : null;
  cancelReply();

  const msg = {
    id: genId(),
    from: currentUser.username,
    kind: 'text',
    text,
    replyTo: replyPayload,
    reactions: {},
    ts: Date.now(),
    status: 'queued',
    edited: false
  };
  if (!messages[activeChatId]) messages[activeChatId] = [];
  messages[activeChatId].push(msg);
  saveUserData();
  renderMessages();
  renderChatList();
  dispatchMsg(activeChatId, msg);
}

function dispatchMsg(threadId, msg) {
  if (msg.kind === 'text') {
    sendPacketToThread(threadId, {
      t: 'msg',
      id: msg.id,
      kind: 'text',
      text: msg.text,
      replyTo: msg.replyTo || null,
      ts: msg.ts
    });
  } else {
    const CHUNK = 14000;
    const total = Math.ceil(msg.dataUrl.length / CHUNK);
    for (let i = 0; i < total; i++) {
      sendPacketToThread(threadId, {
        t: 'chunk',
        id: msg.id,
        idx: i,
        total,
        chunk: msg.dataUrl.slice(i * CHUNK, (i + 1) * CHUNK),
        meta: {
          kind: msg.kind,
          fileName: msg.fileName,
          replyTo: msg.replyTo || null,
          ts: msg.ts
        }
      });
    }
  }
}

function flushQueueForPeer(cid) {
  if (messages[cid]) {
    messages[cid].filter(m => m.from === currentUser.username && m.status !== 'delivered').forEach(m => dispatchMsg(cid, m));
  }
  Object.values(rooms).forEach(r => {
    if ((r.members || []).includes(cid) && messages[r.id]) {
      messages[r.id].filter(m => m.from === currentUser.username && m.status !== 'delivered').forEach(m => dispatchMsg(r.id, m));
    }
  });
}

function startQueueLoop() {
  if (retryTimer) clearInterval(retryTimer);
  retryTimer = setInterval(() => {
    Object.keys(messages).forEach(threadId => {
      if (isPeerOnline(threadId)) {
        messages[threadId].filter(m => m.from === currentUser.username && m.status !== 'delivered').forEach(m => dispatchMsg(threadId, m));
      }
    });
  }, 3000);
}

/* Groups & Channels */
function openCreateRoomModal() {
  setRoomType('group');
  document.getElementById('room-title-inp').value = '';
  document.getElementById('room-members-inp').value = '';
  document.getElementById('create-room-modal').classList.remove('hidden');
}

function setRoomType(t) {
  createRoomType = t;
  document.getElementById('rtab-group').classList.toggle('active', t === 'group');
  document.getElementById('rtab-channel').classList.toggle('active', t === 'channel');
  document.getElementById('room-type-hint').textContent = t === 'group'
    ? 'В группе писать и отправлять файлы могут все участники'
    : 'В канале посты публикуете только вы, остальные читают и ставят реакции';
}

function createRoom() {
  const title = document.getElementById('room-title-inp').value.trim();
  if (!title) { alert('Введите название'); return; }
  const rawMembers = document.getElementById('room-members-inp').value.split(',');
  const members = [currentUser.username];
  rawMembers.forEach(item => {
    const clean = item.trim().toLowerCase().replace(/^@/, '');
    if (clean && clean !== currentUser.username && !members.includes(clean)) {
      members.push(clean);
      ensureContact(clean);
    }
  });

  const roomId = 'room_' + genId();
  const roomObj = {
    id: roomId,
    type: createRoomType,
    title,
    owner: currentUser.username,
    members,
    createdAt: Date.now()
  };
  rooms[roomId] = roomObj;
  messages[roomId] = [];
  saveUserData();
  closeModal('create-room-modal');
  renderChatList();
  openChat(roomId);
  members.forEach(m => {
    if (m !== currentUser.username) {
      connectToPeer(m);
      sendRawTo(m, { t: 'room_sync', room: roomObj });
    }
  });
}

function openRoomInfo() {
  if (!activeChatId || !isRoomId(activeChatId)) return;
  const r = rooms[activeChatId];
  if (!r) return;
  document.getElementById('ri-title').textContent = (r.type === 'channel' ? '📢 ' : '👥 ') + r.title;
  document.getElementById('ri-sub').textContent = (r.type === 'channel' ? 'Канал' : 'Группа') + ' • Владелец: @' + r.owner;
  document.getElementById('ri-add-box').classList.toggle('hidden', r.owner !== currentUser.username);
  renderRoomMembersList();
  document.getElementById('room-info-modal').classList.remove('hidden');
}

function renderRoomMembersList() {
  const r = rooms[activeChatId];
  if (!r) return;
  const box = document.getElementById('ri-members');
  box.innerHTML = (r.members || []).map(m => {
    const isMe = m === currentUser.username;
    const name = isMe ? currentUser.name + ' (Вы)' : (contacts[m]?.name || '@' + m);
    const online = isMe || isPeerOnline(m);
    return `<div style="display:flex;justify-content:space-between;align-items:center;padding:5px 0;font-size:13px">
      <span>${escapeHtml(name)} ${m === r.owner ? '👑' : ''}</span>
      <span>${online ? '🟢' : '⚪'}</span>
    </div>`;
  }).join('');
}

function addMemberToRoom() {
  const r = rooms[activeChatId];
  if (!r || r.owner !== currentUser.username) return;
  const inp = document.getElementById('ri-add-inp');
  const clean = inp.value.trim().toLowerCase().replace(/^@/, '');
  if (!clean || (r.members || []).includes(clean)) return;
  inp.value = '';
  r.members.push(clean);
  ensureContact(clean);
  saveUserData();
  renderRoomMembersList();
  updateChatHeader();
  connectToPeer(clean);
  broadcastRoomPacket(r.id, { t: 'room_sync', room: r });
}

function copyRoomInvite() {
  const r = rooms[activeChatId];
  if (!r) return;
  const token = encodePayload({ id: r.id, type: r.type, title: r.title, owner: r.owner, members: r.members }, 'tc_invite');
  const url = location.origin + location.pathname + '?join=' + encodeURIComponent(token);
  copyText(url);
}

/* Reactions, Reply, Edit & Delete Messages */
function openMsgCtx(msgId) {
  if (!activeChatId) return;
  const m = (messages[activeChatId] || []).find(x => x.id === msgId);
  if (!m) return;
  selectedMsgId = msgId;
  const canWrite = canPostInActiveChat();
  const isMeText = m.from === currentUser.username && m.kind === 'text' && canWrite;
  const canDel = m.from === currentUser.username || (isRoomId(activeChatId) && rooms[activeChatId]?.owner === currentUser.username);
  document.getElementById('ctx-reply-btn').classList.toggle('hidden', !canWrite);
  document.getElementById('ctx-edit-btn').classList.toggle('hidden', !isMeText);
  document.getElementById('ctx-del-btn').classList.toggle('hidden', !canDel);
  document.getElementById('msg-ctx').classList.remove('hidden');
}

function closeMsgCtx() {
  document.getElementById('msg-ctx').classList.add('hidden');
  selectedMsgId = null;
}

function toggleReaction(emoji) {
  const id = selectedMsgId;
  closeMsgCtx();
  if (!id || !activeChatId) return;
  quickToggleReaction(id, emoji);
}

function quickToggleReaction(msgId, emoji) {
  if (!activeChatId) return;
  const m = (messages[activeChatId] || []).find(x => x.id === msgId);
  if (!m) return;
  if (!m.reactions) m.reactions = {};
  const prev = m.reactions[currentUser.username];
  const next = prev === emoji ? '' : emoji;
  if (next) m.reactions[currentUser.username] = next;
  else delete m.reactions[currentUser.username];

  saveUserData();
  renderMessages();
  sendPacketToThread(activeChatId, { t: 'react', id: msgId, emoji: next });
}

function startReplyMsg() {
  const m = (messages[activeChatId] || []).find(x => x.id === selectedMsgId);
  closeMsgCtx();
  if (!m || !canPostInActiveChat()) return;
  cancelEdit();
  const author = m.from === currentUser.username
    ? currentUser.name
    : (contacts[m.from]?.name || m.from);
  const snippet = getMsgSnippet(m).slice(0, 60);
  replyingTo = { id: m.id, author, snippet };
  document.getElementById('reply-author').textContent = author;
  document.getElementById('reply-preview').textContent = snippet;
  document.getElementById('reply-banner').classList.remove('hidden');
  document.getElementById('msg-inp').focus();
}

function cancelReply() {
  replyingTo = null;
  document.getElementById('reply-banner').classList.add('hidden');
}

function startEditMsg() {
  const m = (messages[activeChatId] || []).find(x => x.id === selectedMsgId);
  closeMsgCtx();
  if (!m || m.kind !== 'text') return;
  cancelReply();
  editingMsgId = m.id;
  document.getElementById('edit-preview').textContent = m.text.slice(0, 28);
  document.getElementById('edit-banner').classList.remove('hidden');
  const inp = document.getElementById('msg-inp');
  inp.value = m.text;
  inp.focus();
}

function cancelEdit() {
  editingMsgId = null;
  document.getElementById('edit-banner').classList.add('hidden');
  document.getElementById('msg-inp').value = '';
}

function deleteMsgForAll() {
  const id = selectedMsgId;
  closeMsgCtx();
  if (!id || !activeChatId) return;
  messages[activeChatId] = (messages[activeChatId] || []).filter(x => x.id !== id);
  saveUserData();
  renderMessages();
  renderChatList();
  sendPacketToThread(activeChatId, { t: 'del', id });
}

/* Images & Files */
function compressImage(file, maxSide, quality) {
  return new Promise(resolve => {
    const reader = new FileReader();
    reader.onload = e => {
      const img = new Image();
      img.onload = () => {
        let w = img.width, h = img.height;
        if (w > maxSide || h > maxSide) {
          if (w > h) { h = Math.round(h * maxSide / w); w = maxSide; }
          else { w = Math.round(w * maxSide / h); h = maxSide; }
        }
        const c = document.createElement('canvas');
        c.width = w; c.height = h;
        c.getContext('2d').drawImage(img, 0, 0, w, h);
        resolve(c.toDataURL('image/jpeg', quality));
      };
      img.src = e.target.result;
    };
    reader.readAsDataURL(file);
  });
}

async function handleFileSelect(ev) {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file || !canPostInActiveChat()) return;

  let kind = 'file';
  let dataUrl = '';
  if (file.type.startsWith('image/')) {
    kind = 'image';
    dataUrl = await compressImage(file, 1280, 0.78);
  } else {
    if (file.size > 4 * 1024 * 1024) { alert('Максимальный размер файла: 4 МБ'); return; }
    dataUrl = await new Promise(res => {
      const r = new FileReader();
      r.onload = e => res(e.target.result);
      r.readAsDataURL(file);
    });
  }

  const replyPayload = replyingTo ? { ...replyingTo } : null;
  cancelReply();

  const msg = {
    id: genId(),
    from: currentUser.username,
    kind,
    fileName: file.name,
    dataUrl,
    replyTo: replyPayload,
    reactions: {},
    ts: Date.now(),
    status: 'queued'
  };
  if (!messages[activeChatId]) messages[activeChatId] = [];
  messages[activeChatId].push(msg);
  saveUserData();
  renderMessages();
  renderChatList();
  dispatchMsg(activeChatId, msg);
}

/* Voice Recording */
async function toggleRecord() {
  if (!canPostInActiveChat()) return;
  const btn = document.getElementById('mic-btn');
  if (mediaRec && mediaRec.state === 'recording') {
    mediaRec.stop();
    btn.classList.remove('rec-active');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    audioChunks = [];
    mediaRec = new MediaRecorder(stream);
    mediaRec.ondataavailable = e => { if (e.data.size > 0) audioChunks.push(e.data); };
    mediaRec.onstop = () => {
      stream.getTracks().forEach(t => t.stop());
      const blob = new Blob(audioChunks, { type: 'audio/webm' });
      const r = new FileReader();
      r.onload = e => {
        if (!activeChatId) return;
        const replyPayload = replyingTo ? { ...replyingTo } : null;
        cancelReply();
        const msg = {
          id: genId(),
          from: currentUser.username,
          kind: 'audio',
          fileName: 'voice.webm',
          dataUrl: e.target.result,
          replyTo: replyPayload,
          reactions: {},
          ts: Date.now(),
          status: 'queued'
        };
        if (!messages[activeChatId]) messages[activeChatId] = [];
        messages[activeChatId].push(msg);
        saveUserData();
        renderMessages();
        dispatchMsg(activeChatId, msg);
      };
      r.readAsDataURL(blob);
    };
    mediaRec.start();
    btn.classList.add('rec-active');
  } catch (e) {
    alert('Нет доступа к микрофону (нужен HTTPS)');
  }
}

/* Block & Delete Chat */
function toggleBlockPeer() {
  if (!activeChatId || isRoomId(activeChatId)) return;
  const idx = blockedUsers.indexOf(activeChatId);
  if (idx >= 0) {
    blockedUsers.splice(idx, 1);
    connectToPeer(activeChatId);
  } else {
    blockedUsers.push(activeChatId);
    if (conns[activeChatId]) { try { conns[activeChatId].close(); } catch (e) {} delete conns[activeChatId]; }
  }
  saveUserData();
  updateChatHeader();
  renderChatList();
}

function deleteCurrentChat() {
  if (!activeChatId) return;
  const isRoom = isRoomId(activeChatId);
  if (!confirm(isRoom ? 'Выйти из комнаты и удалить историю?' : 'Удалить всю переписку и этот чат?')) return;
  const id = activeChatId;
  delete messages[id];
  if (isRoom) delete rooms[id];
  else delete contacts[id];
  saveUserData();
  closeChatMobile();
  document.getElementById('active-chat').classList.add('hidden');
  document.getElementById('empty-chat').classList.remove('hidden');
  renderChatList();
}

/* Profile & Avatars */
function openProfile() {
  document.getElementById('prof-name').textContent = currentUser.name;
  document.getElementById('prof-user').textContent = '@' + currentUser.username + ' (нажмите, чтобы скопировать)';
  renderAvatar(document.getElementById('prof-av'), currentUser.name, currentUser.avatar);
  document.getElementById('custom-gw-inp').value = safeStorage.get('tc_custom_gw') || '';
  refreshPinUI();

  const qrBox = document.getElementById('qr-box');
  qrBox.innerHTML = '';
  const inviteUrl = location.origin + location.pathname + '?add=' + currentUser.username;
  new QRCode(qrBox, { text: inviteUrl, width: 150, height: 150 });
  document.getElementById('profile-modal').classList.remove('hidden');
}

function closeModal(id) {
  document.getElementById(id).classList.add('hidden');
}

async function uploadAvatar(ev) {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file) return;
  const dataUrl = await compressImage(file, 160, 0.8);
  currentUser.avatar = dataUrl;
  const users = JSON.parse(safeStorage.get('tc_users') || '{}');
  if (users[currentUser.username]) {
    users[currentUser.username].avatar = dataUrl;
    safeStorage.set('tc_users', JSON.stringify(users));
  }
  renderAvatar(document.getElementById('me-av'), currentUser.name, dataUrl);
  renderAvatar(document.getElementById('prof-av'), currentUser.name, dataUrl);
  Object.keys(conns).forEach(cid => sendRawTo(cid, { t: 'hello', name: currentUser.name, avatar: dataUrl }));
}

function removeAvatar() {
  currentUser.avatar = '';
  const users = JSON.parse(safeStorage.get('tc_users') || '{}');
  if (users[currentUser.username]) {
    users[currentUser.username].avatar = '';
    safeStorage.set('tc_users', JSON.stringify(users));
  }
  renderAvatar(document.getElementById('me-av'), currentUser.name, '');
  renderAvatar(document.getElementById('prof-av'), currentUser.name, '');
}

function saveCustomGateway() {
  const val = document.getElementById('custom-gw-inp').value.trim();
  safeStorage.set('tc_custom_gw', val);
  closeModal('profile-modal');
  connectGateway(true);
}

function copyText(txt) {
  if (!txt) return;
  navigator.clipboard?.writeText(txt);
  alert('Скопировано!');
}

/* Direct Serverless WebRTC */
function openDirectModal() {
  document.getElementById('direct-modal').classList.remove('hidden');
}

function setDirectTab(n) {
  document.getElementById('dtab-1').classList.toggle('active', n === 1);
  document.getElementById('dtab-2').classList.toggle('active', n === 2);
  document.getElementById('direct-step-1').classList.toggle('hidden', n !== 1);
  document.getElementById('direct-step-2').classList.toggle('hidden', n !== 2);
}

function setupDirectChannel(dc) {
  directDC = dc;
  dc.onopen = () => {
    ensureContact('direct_peer');
    contacts['direct_peer'].name = 'Прямой P2P контакт ⚡';
    saveUserData();
    closeModal('direct-modal');
    openChat('direct_peer');
    sendRawTo('direct_peer', { t: 'hello', name: currentUser.name, avatar: currentUser.avatar || '' });
  };
  dc.onmessage = e => handleIncomingPacket('direct_peer', e.data);
  dc.onclose = () => { if (activeChatId === 'direct_peer') updateChatHeader(); };
}

async function createDirectOffer() {
  directPC = new RTCPeerConnection(ICE_CFG);
  setupDirectChannel(directPC.createDataChannel('tc'));
  const offer = await directPC.createOffer();
  await directPC.setLocalDescription(offer);
  await new Promise(r => {
    if (directPC.iceGatheringState === 'complete') r();
    else directPC.onicecandidate = e => { if (!e.candidate) r(); };
    setTimeout(r, 2500);
  });
  document.getElementById('offer-out').value = btoa(JSON.stringify(directPC.localDescription));
}

async function acceptDirectAnswer() {
  try {
    const ans = JSON.parse(atob(document.getElementById('answer-in').value.trim()));
    await directPC.setRemoteDescription(ans);
  } catch (e) { alert('Неверный код-ответ'); }
}

async function createDirectAnswer() {
  try {
    const offer = JSON.parse(atob(document.getElementById('offer-in').value.trim()));
    directPC = new RTCPeerConnection(ICE_CFG);
    directPC.ondatachannel = e => setupDirectChannel(e.channel);
    await directPC.setRemoteDescription(offer);
    const ans = await directPC.createAnswer();
    await directPC.setLocalDescription(ans);
    await new Promise(r => {
      if (directPC.iceGatheringState === 'complete') r();
      else directPC.onicecandidate = e => { if (!e.candidate) r(); };
      setTimeout(r, 2500);
    });
    document.getElementById('answer-out').value = btoa(JSON.stringify(directPC.localDescription));
  } catch (e) { alert('Неверный код-приглашение'); }
}

/* WebRTC Calls */
async function startCall(video) {
  if (!activeChatId || isRoomId(activeChatId) || !peerObj || peerObj.disconnected) {
    alert('Для звонков нужен личный чат и активный сигнальный шлюз');
    return;
  }
  try {
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video });
    document.getElementById('local-vid').srcObject = localStream;
    document.getElementById('call-peer-name').textContent = contacts[activeChatId]?.name || activeChatId;
    document.getElementById('call-state').textContent = 'Вызов...';
    document.getElementById('ans-call-btn').classList.add('hidden');
    document.getElementById('call-overlay').classList.remove('hidden');

    activeCall = peerObj.call('tc_' + activeChatId, localStream);
    activeCall.on('stream', rs => {
      document.getElementById('remote-vid').srcObject = rs;
      document.getElementById('call-state').textContent = 'Идёт разговор';
    });
    activeCall.on('close', endCall);
  } catch (e) {
    alert('Нет доступа к камере/микрофону');
  }
}

function handleIncomingCall(call) {
  const cid = call.peer.replace(/^tc_/, '');
  if (blockedUsers.includes(cid)) { call.close(); return; }
  activeCall = call;
  document.getElementById('call-peer-name').textContent = contacts[cid]?.name || cid;
  document.getElementById('call-state').textContent = 'Входящий звонок...';
  document.getElementById('ans-call-btn').classList.remove('hidden');
  document.getElementById('call-overlay').classList.remove('hidden');
}

async function answerIncomingCall() {
  if (!activeCall) return;
  try {
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: true });
  } catch (e) {
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  }
  document.getElementById('local-vid').srcObject = localStream;
  document.getElementById('ans-call-btn').classList.add('hidden');
  document.getElementById('call-state').textContent = 'Идёт разговор';
  activeCall.answer(localStream);
  activeCall.on('stream', rs => { document.getElementById('remote-vid').srcObject = rs; });
  activeCall.on('close', endCall);
}

function endCall() {
  if (activeCall) { try { activeCall.close(); } catch (e) {} activeCall = null; }
  if (localStream) { localStream.getTracks().forEach(t => t.stop()); localStream = null; }
  document.getElementById('call-overlay').classList.add('hidden');
}

window.addEventListener('DOMContentLoaded', () => {
  const saved = safeStorage.get('tc_session');
  if (saved) {
    const users = JSON.parse(safeStorage.get('tc_users') || '{}');
    if (users[saved]) {
      if (getUserPin(saved)) {
        showPinLock(users[saved]);
      } else {
        startApp(users[saved]);
      }
    }
  }
});
