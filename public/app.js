/**
 * VaultStream — Frontend
 * 
 * SECURITY: No innerHTML with user data, no eval(), 
 * all user text via textContent/createElement
 */

const app = document.getElementById('app');
let authToken = null;
let authUser = null;
let movies = [];
let filtered = [];

// ═══ SVG Icons (inline, no emojis) ═══

const ICONS = {
  film: '<svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18" ry="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/></svg>',
  play: '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
  search: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>',
  back: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>',
  lock: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  folder: '<svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  filmSmall: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18" ry="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/></svg>',
  shield: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
};

// ═══ Init ═══

document.addEventListener('DOMContentLoaded', async () => {
  // Check if already authenticated
  const saved = sessionStorage.getItem('vs_token');
  if (saved) {
    authToken = saved;
    const check = await apiFetch('/api/auth-check');
    if (check && check.authenticated) {
      authUser = check.username;
      await loadAndRender();
      return;
    }
    sessionStorage.removeItem('vs_token');
    authToken = null;
  }
  renderLogin();
});

// ═══ API Helper ═══

async function apiFetch(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (authToken) headers['Authorization'] = `Bearer ${authToken}`;
  try {
    const res = await fetch(url, { ...opts, headers });
    if (res.status === 401) { renderLogin(); return null; }
    return await res.json();
  } catch { return null; }
}

// ═══ Login Page ═══

function renderLogin() {
  authToken = null;
  authUser = null;
  sessionStorage.removeItem('vs_token');

  app.innerHTML = '';
  const page = el('div', 'login-page');
  const container = el('div', 'login-container');

  // Logo
  const logo = el('div', 'login-logo');
  const logoText = el('span', 'login-logo-text');
  logoText.innerHTML = '<span class="logo-v">VAULT</span><span class="logo-s">STREAM</span>';
  logo.appendChild(logoText);
  container.appendChild(logo);

  // Subtitle
  const sub = el('div', 'login-subtitle');
  sub.textContent = 'Secure local streaming';
  container.appendChild(sub);

  // Form
  const form = el('form');
  form.setAttribute('autocomplete', 'off');

  // Username
  const ug = el('div', 'form-group');
  const ul = el('label', 'form-label');
  ul.textContent = 'Username';
  ul.setAttribute('for', 'login-user');
  const ui = el('input', 'form-input');
  ui.type = 'text'; ui.id = 'login-user'; ui.placeholder = 'Enter username';
  ui.maxLength = 50; ui.autocomplete = 'off'; ui.spellcheck = false;
  ug.appendChild(ul); ug.appendChild(ui);
  form.appendChild(ug);

  // Password
  const pg = el('div', 'form-group');
  const pl = el('label', 'form-label');
  pl.textContent = 'Password';
  pl.setAttribute('for', 'login-pass');
  const pi = el('input', 'form-input');
  pi.type = 'password'; pi.id = 'login-pass'; pi.placeholder = 'Enter password';
  pi.maxLength = 100; pi.autocomplete = 'off';
  pg.appendChild(pl); pg.appendChild(pi);
  form.appendChild(pg);

  // Submit button
  const btn = el('button', 'login-btn');
  btn.type = 'submit';
  btn.textContent = 'Sign In';
  form.appendChild(btn);

  // Error div
  const errDiv = el('div', 'login-error hidden');
  errDiv.id = 'login-error';
  form.appendChild(errDiv);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = ui.value.trim();
    const password = pi.value;
    if (!username || !password) return;
    
    btn.disabled = true;
    btn.textContent = 'Signing in...';
    errDiv.classList.add('hidden');

    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();

      if (res.ok && data.token) {
        authToken = data.token;
        authUser = data.username;
        sessionStorage.setItem('vs_token', authToken);
        await loadAndRender();
      } else {
        errDiv.textContent = data.error || 'Login failed';
        errDiv.classList.remove('hidden');
        btn.disabled = false;
        btn.textContent = 'Sign In';
      }
    } catch {
      errDiv.textContent = 'Connection error';
      errDiv.classList.remove('hidden');
      btn.disabled = false;
      btn.textContent = 'Sign In';
    }
  });

  container.appendChild(form);

  // Footer with crypto info
  const footer = el('div', 'login-footer');
  footer.innerHTML = `
    Protected by
    <span class="login-crypto-tag">PBKDF2-SHA512</span>
    <span class="login-crypto-tag">AES-256-GCM</span>
    <span class="login-crypto-tag">HMAC-SHA256</span>
  `;
  container.appendChild(footer);

  page.appendChild(container);
  app.appendChild(page);

  // Focus username
  setTimeout(() => ui.focus(), 100);
}

// ═══ Main App ═══

async function loadAndRender() {
  const data = await apiFetch('/api/movies');
  if (!data) return;
  movies = data.movies || [];
  filtered = [...movies];
  renderApp();
}

function renderApp() {
  app.innerHTML = '';
  const layout = el('div', 'app-layout');

  // Navbar
  layout.appendChild(createNavbar());

  // Content
  const main = el('main', 'main-content');
  main.id = 'main-content';
  renderMovieGrid(main);
  layout.appendChild(main);

  app.appendChild(layout);
}

function createNavbar() {
  const nav = el('nav', 'navbar');

  // Left
  const left = el('div', 'nav-left');
  const logo = el('div', 'nav-logo');
  logo.innerHTML = '<span class="logo-v">VAULT</span><span class="logo-s">STREAM</span>';
  left.appendChild(logo);
  nav.appendChild(left);

  // Right
  const right = el('div', 'nav-right');

  // Search
  const searchBox = el('div', 'search-box');
  const searchIcon = el('span', 'search-icon');
  searchIcon.innerHTML = ICONS.search;
  searchBox.appendChild(searchIcon);
  const searchInput = el('input');
  searchInput.type = 'text';
  searchInput.placeholder = 'Search movies...';
  searchInput.maxLength = 100;
  searchInput.autocomplete = 'off';
  searchInput.spellcheck = false;
  let searchTimeout;
  searchInput.addEventListener('input', () => {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
      const q = searchInput.value.toLowerCase().trim();
      filtered = q
        ? movies.filter(m => m.title.toLowerCase().includes(q) || m.filename.toLowerCase().includes(q) || m.format.toLowerCase().includes(q))
        : [...movies];
      renderMovieGrid(document.getElementById('main-content'));
    }, 200);
  });
  searchBox.appendChild(searchInput);
  right.appendChild(searchBox);

  // User
  const user = el('div', 'nav-user');
  const avatar = el('div', 'nav-avatar');
  avatar.textContent = (authUser || 'U')[0].toUpperCase();
  user.appendChild(avatar);
  const name = el('span');
  name.textContent = authUser || 'User';
  user.appendChild(name);
  right.appendChild(user);

  // Logout
  const logoutBtn = el('button', 'logout-btn');
  logoutBtn.textContent = 'Sign Out';
  logoutBtn.addEventListener('click', async () => {
    await apiFetch('/api/logout');
    sessionStorage.removeItem('vs_token');
    authToken = null;
    authUser = null;
    renderLogin();
  });
  right.appendChild(logoutBtn);

  nav.appendChild(right);
  return nav;
}

// ═══ Movie Grid ═══

function renderMovieGrid(container) {
  container.innerHTML = '';

  // Header
  const header = el('div', 'page-header');
  const title = el('h1', 'page-title');
  title.textContent = 'Your Library';
  header.appendChild(title);
  const count = el('div', 'page-count');
  count.textContent = `${filtered.length} video${filtered.length !== 1 ? 's' : ''} found`;
  header.appendChild(count);
  container.appendChild(header);

  if (filtered.length === 0) {
    container.appendChild(createEmpty());
    return;
  }

  const grid = el('div', 'movies-grid');
  filtered.forEach(movie => grid.appendChild(createMovieCard(movie)));
  container.appendChild(grid);

  // Footer
  const footer = el('footer', 'footer');
  footer.textContent = 'VaultStream — Secured with AES-256-GCM, HMAC-SHA256, PBKDF2, CSP Nonces';
  container.appendChild(footer);
}

function createEmpty() {
  const div = el('div', 'empty-state');
  const icon = el('div', 'empty-icon');
  icon.innerHTML = ICONS.folder;
  div.appendChild(icon);
  const t = el('div', 'empty-title');
  t.textContent = 'No videos found';
  div.appendChild(t);
  const desc = el('div', 'empty-text');
  desc.textContent = 'Add video files to your Videos folder, or update MOVIES_DIR in server.js';
  div.appendChild(desc);
  const p = el('code', 'empty-path');
  p.textContent = 'CONFIG.MOVIES_DIR in server.js';
  div.appendChild(p);
  return div;
}

function createMovieCard(movie) {
  const card = el('div', 'movie-card');

  // Visual — thumbnail area
  const visual = el('div', 'card-visual');
  
  // Fallback icon (shown while thumb loads, or if it fails)
  const filmIcon = el('div', 'card-icon');
  filmIcon.innerHTML = ICONS.film;
  visual.appendChild(filmIcon);
  
  const tag = el('span', 'card-format-tag');
  tag.textContent = movie.format;
  visual.appendChild(tag);
  
  // Generate thumbnail from video frame
  generateThumbnail(movie, visual, filmIcon);
  
  card.appendChild(visual);

  // Body
  const body = el('div', 'card-body');
  const title = el('div', 'card-title');
  title.textContent = movie.title;
  title.title = movie.filename;
  body.appendChild(title);

  const meta = el('div', 'card-meta');
  const sizeSpan = el('span');
  sizeSpan.textContent = movie.sizeFormatted;
  meta.appendChild(sizeSpan);
  const dot = el('span');
  dot.textContent = '\u00B7';
  meta.appendChild(dot);
  const fname = el('span');
  fname.textContent = movie.filename;
  fname.style.overflow = 'hidden';
  fname.style.textOverflow = 'ellipsis';
  fname.style.whiteSpace = 'nowrap';
  fname.style.maxWidth = '150px';
  meta.appendChild(fname);
  body.appendChild(meta);

  // Play
  const actions = el('div', 'card-actions');
  const playBtn = el('button', 'play-btn');
  playBtn.innerHTML = ICONS.play + ' Play';
  playBtn.addEventListener('click', (e) => { e.stopPropagation(); openPlayer(movie); });
  actions.appendChild(playBtn);
  body.appendChild(actions);

  card.appendChild(body);
  card.addEventListener('click', () => openPlayer(movie));
  return card;
}

// Thumbnail cache (data URLs)
const thumbCache = new Map();

function generateThumbnail(movie, container, fallbackIcon) {
  // Check cache first
  if (thumbCache.has(movie.id)) {
    applyThumb(thumbCache.get(movie.id), container, fallbackIcon);
    return;
  }

  // Only attempt for formats browsers can decode (MP4, WebM, MOV)
  const supported = ['MP4', 'WEBM', 'MOV', 'M4V'];
  if (!supported.includes(movie.format)) return;

  const encodedPath = btoa(movie.path).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const thumbUrl = `/api/thumb/${encodedPath}?sig=${movie.pathSignature}`;

  const video = document.createElement('video');
  video.preload = 'metadata';
  video.muted = true;
  video.playsInline = true;
  video.crossOrigin = 'anonymous';
  video.style.display = 'none';

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    video.src = '';
    video.load();
    video.remove();
  };

  // Timeout: give up after 8 seconds
  const timeout = setTimeout(() => cleanup(), 8000);

  video.addEventListener('loadeddata', () => {
    // Seek to 2 seconds in (or 10% of duration, whichever is smaller)
    const seekTo = Math.min(2, (video.duration || 10) * 0.1);
    video.currentTime = seekTo;
  }, { once: true });

  video.addEventListener('seeked', () => {
    clearTimeout(timeout);
    try {
      const canvas = document.createElement('canvas');
      canvas.width = 320;
      canvas.height = 180;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const dataUrl = canvas.toDataURL('image/jpeg', 0.7);
      
      // Cache it
      thumbCache.set(movie.id, dataUrl);
      applyThumb(dataUrl, container, fallbackIcon);
    } catch { /* canvas tainted or other error — keep fallback */ }
    cleanup();
  }, { once: true });

  video.addEventListener('error', () => {
    clearTimeout(timeout);
    cleanup();
  }, { once: true });

  video.src = thumbUrl;
  document.body.appendChild(video);
}

function applyThumb(dataUrl, container, fallbackIcon) {
  if (!dataUrl || dataUrl.length < 100) return;
  const img = el('img', 'card-thumb');
  img.src = dataUrl;
  img.alt = 'Thumbnail';
  container.insertBefore(img, container.firstChild);
  fallbackIcon.style.display = 'none';
}

// ═══ Player ═══

function openPlayer(movie) {
  const overlay = el('div', 'player-overlay');
  overlay.id = 'player-overlay';

  // Header
  const header = el('div', 'player-header');
  const backBtn = el('button', 'back-btn');
  backBtn.innerHTML = ICONS.back + ' Back';
  backBtn.addEventListener('click', closePlayer);
  header.appendChild(backBtn);
  const title = el('span', 'player-title');
  title.textContent = movie.title;
  header.appendChild(title);
  overlay.appendChild(header);

  // Video
  const video = document.createElement('video');
  video.className = 'video-element';
  video.controls = true;
  video.autoplay = true;
  
  const encodedPath = btoa(movie.path).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  video.src = `/api/stream/${encodedPath}?sig=${movie.pathSignature}`;
  
  // Send auth token for video requests via query param
  overlay.appendChild(video);

  document.body.appendChild(overlay);

  // ESC to close
  const onEsc = (e) => { if (e.key === 'Escape') { closePlayer(); document.removeEventListener('keydown', onEsc); } };
  document.addEventListener('keydown', onEsc);
}

function closePlayer() {
  const overlay = document.getElementById('player-overlay');
  if (overlay) {
    const video = overlay.querySelector('video');
    if (video) { video.pause(); video.src = ''; }
    overlay.remove();
  }
}

// ═══ Utils ═══

function el(tag, className) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  return e;
}
