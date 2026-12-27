/* BAIT frontend configuration.
 * Change API_BASE_URL here, or at runtime from Settings > Developer
 * (stored in localStorage under "bait_api_base"). */
(function () {
  var override = null;
  try { override = localStorage.getItem('bait_api_base'); } catch (e) { /* storage blocked */ }

  window.BAIT_CONFIG = Object.freeze({
    API_BASE_URL: (override || 'http://127.0.0.1:8000').replace(/\/+$/, ''),
    DEFAULT_API_BASE_URL: 'http://127.0.0.1:8000',
    API_BASE_KEY: 'bait_api_base',
    REQUEST_TIMEOUT_MS: 15000,
    UPLOAD_TIMEOUT_MS: 45000,
    TOKEN_KEY: 'bait_token',
    USER_KEY: 'bait_user',
    DEMO_KEY: 'bait_demo',
    THEME_KEY: 'bait_theme',
    MAX_UPLOAD_MB: 8,
    ACCEPTED_IMAGE_TYPES: ['image/png', 'image/jpeg', 'image/webp'],
    MAX_MESSAGE_CHARS: 5000,
    APP_VERSION: '1.0.0'
  });
})();
