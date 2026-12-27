/* BAIT API service: the only place that talks to the FastAPI backend.
 *
 * It never fabricates a success response. If the server is unreachable the
 * returned promise rejects with an ApiError whose `kind` is "network".
 *
 * Expected endpoints (adjust paths here if your FastAPI routes differ):
 *   POST /auth/register            {name,email,password}        -> {access_token?, user?}
 *   POST /auth/login               {email,password}             -> {access_token, user?}
 *   GET  /dashboard                                              -> dashboard summary
 *   GET  /users/me     PUT /users/me {name,language,literacy_level}
 *   POST /analyze/message          {text}                        -> analysis result
 *   POST /analyze/url              {url}                         -> analysis result
 *   POST /analyze/screenshot       multipart field "file"        -> analysis result
 *   GET  /simulations                                            -> {scenarios:[...], stats?}
 *   POST /simulations/{id}/answer  {option_id}                   -> {correct, correct_option_id, explanation, points_awarded}
 *   GET  /lessons                                                -> {lessons:[{id,completed}]}
 *   POST /lessons/{id}/complete
 *   GET  /progress                                               -> progress summary
 *   GET  /history      GET /history/{id}
 *
 * Analysis result shape:
 *   {id, risk_level: "low"|"suspicious"|"high", risk_score: 0-100,
 *    signals:[{title, detail, severity}], explanation, recommended_actions:[],
 *    url_info?:{...}}
 */
(function () {
  'use strict';
  var B = (window.BAIT = window.BAIT || {});
  var C = window.BAIT_CONFIG;

  function ApiError(message, status, kind, extra) {
    this.name = 'ApiError';
    this.message = message;
    this.status = status || 0;
    this.kind = kind || 'http'; // network | timeout | auth | validation | http
    this.fieldErrors = (extra && extra.fieldErrors) || null;
  }
  ApiError.prototype = Object.create(Error.prototype);
  ApiError.prototype.constructor = ApiError;

  function getToken() {
    try { return localStorage.getItem(C.TOKEN_KEY); } catch (e) { return null; }
  }
  function setSession(token, user) {
    try {
      if (token) localStorage.setItem(C.TOKEN_KEY, token);
      if (user) localStorage.setItem(C.USER_KEY, JSON.stringify(user));
      localStorage.removeItem(C.DEMO_KEY);
    } catch (e) { /* ignore */ }
  }
  function clearSession() {
    try {
      localStorage.removeItem(C.TOKEN_KEY);
      localStorage.removeItem(C.USER_KEY);
    } catch (e) { /* ignore */ }
  }

  function parseDetail(data) {
    var out = { message: null, fieldErrors: null };
    if (!data) return out;
    var d = data.detail !== undefined ? data.detail : data.message;
    if (typeof d === 'string') { out.message = d; return out; }
    if (Array.isArray(d)) { // FastAPI validation errors
      out.fieldErrors = {};
      var msgs = [];
      d.forEach(function (it) {
        var m = (it && (it.msg || it.message)) || 'Invalid value';
        var loc = it && it.loc;
        var field = Array.isArray(loc) ? loc[loc.length - 1] : null;
        if (field && typeof field === 'string') out.fieldErrors[field] = m.replace(/^Value error, /, '');
        msgs.push(m.replace(/^Value error, /, ''));
      });
      out.message = msgs.join(' ');
    }
    return out;
  }

  async function request(path, opts) {
    opts = opts || {};
    var method = opts.method || 'GET';
    var ctrl = new AbortController();
    var timeout = opts.form ? C.UPLOAD_TIMEOUT_MS : C.REQUEST_TIMEOUT_MS;
    var timer = setTimeout(function () { ctrl.abort(); }, timeout);
    var headers = { Accept: 'application/json' };
    var token = getToken();
    if (opts.auth !== false && token) headers.Authorization = 'Bearer ' + token;

    var init = { method: method, headers: headers, signal: ctrl.signal };
    if (opts.form) {
      init.body = opts.form; // browser sets the multipart boundary
    } else if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }

    var res;
    try {
      res = await fetch(C.API_BASE_URL + path, init);
    } catch (e) {
      clearTimeout(timer);
      if (e && e.name === 'AbortError') {
        throw new ApiError('The server took too long to respond. Please try again.', 0, 'timeout');
      }
      throw new ApiError('Cannot connect to the BAIT server at ' + C.API_BASE_URL +
        '. Make sure the backend is running and CORS allows this origin.', 0, 'network');
    }
    clearTimeout(timer);

    var data = null;
    var ctype = res.headers.get('content-type') || '';
    if (res.status !== 204) {
      try { data = ctype.indexOf('json') !== -1 ? await res.json() : null; } catch (e) { data = null; }
    }

    if (!res.ok) {
      var parsed = parseDetail(data);
      if (res.status === 401 && opts.auth !== false) {
        clearSession();
        window.dispatchEvent(new CustomEvent('bait:unauthorized'));
        throw new ApiError(parsed.message || 'Your session has expired. Please sign in again.', 401, 'auth');
      }
      var kind = res.status === 422 || res.status === 400 ? 'validation' : (res.status === 401 ? 'auth' : 'http');
      var fallback = res.status >= 500
        ? 'The server ran into a problem (' + res.status + '). Please try again shortly.'
        : 'Request failed (' + res.status + ').';
      throw new ApiError(parsed.message || fallback, res.status, kind, { fieldErrors: parsed.fieldErrors });
    }
    return data;
  }

  function enc(v) { return encodeURIComponent(v); }

  var api = {
    ApiError: ApiError,
    label: 'BAIT backend',
    getToken: getToken,
    setSession: setSession,
    clearSession: clearSession,

    // Reachability check: any HTTP response (even 404) proves the server is up.
    ping: async function () {
      var ctrl = new AbortController();
      var t = setTimeout(function () { ctrl.abort(); }, 6000);
      var started = performance.now();
      try {
        var r = await fetch(C.API_BASE_URL + '/health', { signal: ctrl.signal });
        clearTimeout(t);
        return { reachable: true, status: r.status, ms: Math.round(performance.now() - started) };
      } catch (e) {
        clearTimeout(t);
        return { reachable: false, status: 0, ms: null };
      }
    },

    register: function (p) { return request('/auth/register', { method: 'POST', body: p, auth: false }); },
    login: function (p) { return request('/auth/login', { method: 'POST', body: p, auth: false }); },
    getDashboard: function () { return request('/dashboard'); },
    getProfile: function () { return request('/users/me'); },
    updateProfile: function (p) { return request('/users/me', { method: 'PUT', body: p }); },
    analyzeMessage: function (text) { return request('/analyze/message', { method: 'POST', body: { text: text } }); },
    analyzeUrl: function (url) { return request('/analyze/url', { method: 'POST', body: { url: url } }); },
    analyzeScreenshot: function (file) {
      var fd = new FormData();
      fd.append('file', file, file.name);
      return request('/analyze/screenshot', { method: 'POST', form: fd });
    },
    getSimulations: function () { return request('/simulations'); },
    submitSimulationAnswer: function (scenarioId, optionId) {
      return request('/simulations/' + enc(scenarioId) + '/answer', { method: 'POST', body: { option_id: optionId } });
    },
    getLessons: function () { return request('/lessons'); },
    completeLesson: function (id) { return request('/lessons/' + enc(id) + '/complete', { method: 'POST' }); },
    getProgress: function () { return request('/progress'); },
    getHistory: function () { return request('/history'); },
    getHistoryItem: function (id) { return request('/history/' + enc(id)); }
  };

  B.api = api;
  window.BaitAPI = api;
})();
