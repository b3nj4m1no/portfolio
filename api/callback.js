const crypto = require('node:crypto');

const COOKIE_NAME = 'oauth_state';
const COOKIE_PATH = '/api';
const DEFAULT_SITE_ORIGIN = 'https://www.rnatthew.tech';

function getSiteOrigin() {
  const configuredOrigin = process.env.SITE_ORIGIN || DEFAULT_SITE_ORIGIN;

  try {
    const url = new URL(configuredOrigin);
    if (url.protocol === 'https:' && url.origin === configuredOrigin) {
      return url.origin;
    }
  } catch {
    return '';
  }

  return '';
}

function getSingleQueryValue(value) {
  return typeof value === 'string' ? value : '';
}

function getCookieValue(header, name) {
  for (const part of (header || '').split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1) continue;

    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }

  return '';
}

function serializeForScript(value) {
  return JSON.stringify(value).replace(/[<>&\u2028\u2029]/g, (character) => {
    const escapes = {
      '<': '\\u003c',
      '>': '\\u003e',
      '&': '\\u0026',
      '\u2028': '\\u2028',
      '\u2029': '\\u2029',
    };
    return escapes[character];
  });
}

function sendError(res, status, message) {
  return res.status(status).send(message);
}

function clearStateCookie(res) {
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=${COOKIE_PATH}; Max-Age=0`,
  );
}

function sendAuthorizationMessage(res, origin, status, payload) {
  const message = `authorization:github:${status}:${JSON.stringify(payload)}`;

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  return res.status(200).send(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>GitHub authorization</title></head>
<body>
<script>
(function () {
  var origin = ${serializeForScript(origin)};
  var message = ${serializeForScript(message)};
  var opener = window.opener;

  if (!opener) {
    document.body.textContent = 'Authorization window is no longer available. Close this window and try again.';
    return;
  }

  function receive(event) {
    if (
      event.origin !== origin ||
      event.source !== opener ||
      event.data !== 'authorizing:github'
    ) {
      return;
    }

    window.removeEventListener('message', receive);
    opener.postMessage(message, origin);
    window.close();
  }

  window.addEventListener('message', receive);
  opener.postMessage('authorizing:github', origin);
})();
</script>
</body>
</html>`);
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  clearStateCookie(res);

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return sendError(res, 405, 'Method not allowed');
  }

  const code = getSingleQueryValue(req.query?.code);
  const state = getSingleQueryValue(req.query?.state);
  const oauthError = getSingleQueryValue(req.query?.error);
  const savedState = getCookieValue(req.headers.cookie, COOKIE_NAME);

  if (
    !/^[a-f0-9]{32}$/.test(state) ||
    !/^[a-f0-9]{32}$/.test(savedState) ||
    !crypto.timingSafeEqual(
      Buffer.from(state, 'hex'),
      Buffer.from(savedState, 'hex'),
    )
  ) {
    return sendError(res, 400, 'Invalid OAuth state');
  }

  const origin = getSiteOrigin();
  if (!origin) {
    return sendError(res, 500, 'OAuth origin is not configured correctly');
  }

  if (oauthError) {
    return sendAuthorizationMessage(res, origin, 'error', {
      error: 'authorization_denied',
    });
  }

  if (!code) {
    return sendError(res, 400, 'Missing authorization code');
  }

  const clientId = process.env.GITHUB_CLIENT_ID;
  const clientSecret = process.env.GITHUB_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    return sendError(res, 500, 'OAuth is not configured');
  }

  let tokenResponse;
  try {
    const response = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        code,
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (!response.ok) {
      return sendAuthorizationMessage(res, origin, 'error', {
        error: 'token_exchange_failed',
      });
    }

    tokenResponse = await response.json();
  } catch {
    return sendAuthorizationMessage(res, origin, 'error', {
      error: 'token_exchange_failed',
    });
  }

  if (
    !tokenResponse ||
    typeof tokenResponse.access_token !== 'string' ||
    !tokenResponse.access_token
  ) {
    return sendAuthorizationMessage(res, origin, 'error', {
      error: 'token_exchange_failed',
    });
  }

  return sendAuthorizationMessage(res, origin, 'success', {
    token: tokenResponse.access_token,
    provider: 'github',
  });
};
