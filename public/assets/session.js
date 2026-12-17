/*
 * One sign-in, shared by every page that needs it.
 *
 * GitHub is the only way in. Supabase sends the browser back with the session
 * in the URL fragment; this takes it, keeps it for this tab only, and strips
 * it from the address bar so it is not left in history or sent in a Referer.
 *
 * localStorage, bounded by the token's own expiry (an hour). It was
 * sessionStorage, and that made every MCP client sign-in a GitHub round trip:
 * a client opens the consent page in a fresh tab each time, and a fresh tab
 * has an empty sessionStorage. The token lives no longer either way, and
 * signing out clears it.
 *
 * The page supplies its Supabase Auth URL in <meta name="cvefeed-auth">. The
 * publishable key is not needed here - /authorize takes none.
 */
(function () {
  var KEY = 'cvefeed.sb.token';
  var meta = document.querySelector('meta[name="cvefeed-auth"]');
  var AUTH = meta ? meta.getAttribute('content') : '';

  var memory = null; // when storage is refused: signed in for this page load only

  function read() {
    try {
      var stored = localStorage.getItem(KEY);
      if (!stored) {
        // A tab signed in before the move to localStorage keeps its session.
        stored = sessionStorage.getItem(KEY);
        if (stored) { localStorage.setItem(KEY, stored); sessionStorage.removeItem(KEY); }
      }
      return stored ? JSON.parse(stored) : memory;
    } catch (e) { return memory; }
  }
  /* The auth hint in <head> drew the page for one state; keep <html> on the
     state that is true now, so [data-when] markup follows without a reload. */
  function mark(signedIn) {
    var root = document.documentElement;
    if (root) root.setAttribute('data-auth', signedIn ? 'in' : 'out');
  }
  var on = function (type, handler) { if (window.addEventListener) window.addEventListener(type, handler); };

  function write(value) {
    memory = value || null;
    mark(Boolean(value));
    try {
      if (value) localStorage.setItem(KEY, JSON.stringify(value));
      else { localStorage.removeItem(KEY); sessionStorage.removeItem(KEY); }
    } catch (e) { /* private mode: the in-memory copy above stands in */ }
  }

  (function claim() {
    if (!window.location.hash) return;
    var hash = new URLSearchParams(window.location.hash.slice(1));
    var token = hash.get('access_token');
    if (!token) return;
    var expiresIn = Number(hash.get('expires_in') || 3600);
    write({ token: token, expiresAt: Date.now() + expiresIn * 1000 });
    history.replaceState(null, '', window.location.pathname + window.location.search);
  })();

  /* Only same-site paths: a ?next= naming another origin would make this an
     open redirect, a phisher's favourite tool. */
  function safeNext(next) {
    return typeof next === 'string' && next.charAt(0) === '/' && next.charAt(1) !== '/' ? next : '/mcp';
  }

  /* Another tab signed in or out: follow it. */
  on('storage', function (event) {
    if (event.key === KEY || event.key === null) mark(Boolean(window.CvefeedSession.getToken()));
  });

  /* Leaving for GitHub takes a moment; the control that started it says so,
     and cannot be pressed twice. Coming Back restores the page from cache,
     so the busy state is undone there. */
  var busy = [];
  function markBusy(trigger) {
    if (!trigger || !trigger.classList || trigger === document.body) return;
    trigger.classList.add('is-busy');
    trigger.setAttribute('aria-busy', 'true');
    if (trigger.tagName === 'BUTTON') trigger.disabled = true;
    busy.push(trigger);
  }
  on('pageshow', function (event) {
    if (!event.persisted) return;
    busy.splice(0).forEach(function (t) {
      t.classList.remove('is-busy');
      t.removeAttribute('aria-busy');
      if (t.tagName === 'BUTTON') t.disabled = false;
    });
  });

  window.CvefeedSession = {
    getToken: function () {
      var s = read();
      if (!s || !s.token) return null;
      // A minute's grace so a request does not set off with a token that dies
      // in flight. Expired means sign in again; there is no silent refresh.
      if (s.expiresAt && Date.now() > s.expiresAt - 60000) { write(null); return null; }
      return s.token;
    },
    /** When the session runs out, so a page can say so before a request fails. */
    expiresAt: function () {
      var s = read();
      return s && s.token ? s.expiresAt || null : null;
    },
    signIn: function (next, trigger) {
      if (!AUTH) return;
      var active = document.activeElement || null;
      markBusy(trigger || (active && /^(BUTTON|A)$/.test(active.tagName) ? active : null));
      var back = window.location.origin + safeNext(next || window.location.pathname + window.location.search);
      window.location.assign(AUTH + '/authorize?provider=github&redirect_to=' + encodeURIComponent(back));
    },
    signOut: function () { write(null); },
    safeNext: safeNext,
  };
})();
