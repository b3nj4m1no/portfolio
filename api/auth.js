const crypto = require('node:crypto');

const COOKIE_NAME = 'oauth_state';
const COOKIE_PATH = '/api';

module.exports = (req, res) => {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).send('Method not allowed');
  }

  const clientId = process.env.GITHUB_CLIENT_ID;
  if (!clientId) {
    return res.status(500).send('OAuth is not configured');
  }

  const state = crypto.randomBytes(16).toString('hex');
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${state}; HttpOnly; Secure; SameSite=Lax; Path=${COOKIE_PATH}; Max-Age=600`,
  );

  const params = new URLSearchParams({
    client_id: clientId,
    scope: 'public_repo',
    state,
  });

  return res.redirect(
    302,
    `https://github.com/login/oauth/authorize?${params.toString()}`,
  );
};
