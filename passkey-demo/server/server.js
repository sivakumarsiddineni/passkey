/**
 * Passkey (WebAuthn) demo API.
 * Flow: the server creates a random "challenge" -> the browser asks the authenticator
 * (Touch ID, security key...) to sign it -> the server verifies the signature.
 * Passkeys never send a password; only a public key is stored on the server.
 */
import express from 'express';
import session from 'express-session';
import crypto from 'node:crypto';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';

// Relying Party (RP) = this website. Name is shown in the passkey prompt.
const rpName = 'Passkey Demo';
// RP ID must match the site's domain (no port/scheme); passkeys are bound to it.
const rpID = process.env.RP_ID || 'localhost';
// Exact origin the browser sends requests from; verification fails if it differs.
const origin = process.env.ORIGIN || 'http://localhost:4300'; // Angular dev server (API is proxied through it)
const isProd = process.env.NODE_ENV === 'production';

// In-memory "DB" (lost on restart)
const users = new Map();    // userId -> { id, username }
const passkeys = new Map(); // credentialId -> { id, userId, publicKey, counter, transports, createdAt }

// Express app with JSON bodies and cookie sessions (session stores the login state and the current challenge).
const app = express();
app.set('trust proxy', 1);
app.use(express.json());
// Firebase Hosting only forwards a cookie named __session to Cloud Run
app.use(session({ name: '__session', secret: process.env.SESSION_SECRET || 'demo-secret', resave: false, saveUninitialized: true, cookie: { httpOnly: true, sameSite: 'lax', secure: isProd } }));

// Middleware: blocks routes unless a user is signed in.
const requireAuth = (req, res, next) => (req.session.userId ? next() : res.status(401).json({ error: 'Not signed in' }));
// Returns all passkeys that belong to a user.
const passkeysOf = (userId) => [...passkeys.values()].filter((p) => p.userId === userId);

// ---------- Registration ----------
// Step 1: build the options (challenge, user info) the browser needs to create a passkey.
app.post('/api/register/options', async (req, res) => {
  // signed in -> add another passkey; otherwise create a new user from username
  let user = req.session.userId && users.get(req.session.userId);
  if (!user) {
    const username = String(req.body.username || '').trim();
    if (!username) return res.status(400).json({ error: 'Username required' });
    if ([...users.values()].some((u) => u.username === username)) return res.status(409).json({ error: 'Username taken' });
    user = { id: crypto.randomUUID(), username };
    req.session.pendingUser = user;
  }
  const options = await generateRegistrationOptions({
    rpName, rpID,
    userName: user.username,
    userID: new TextEncoder().encode(user.id),
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
    excludeCredentials: passkeysOf(user.id).map((p) => ({ id: p.id, transports: p.transports })),
  });
  req.session.challenge = options.challenge;
  res.json(options);
});

// Step 2: verify the new credential returned by the browser, then save it and sign the user in.
app.post('/api/register/verify', async (req, res) => {
  const user = (req.session.userId && users.get(req.session.userId)) || req.session.pendingUser;
  if (!user) return res.status(400).json({ error: 'No registration in progress' });
  try {
    const v = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: req.session.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
    });
    if (!v.verified) return res.status(400).json({ error: 'Not verified' });
    // credential holds the new public key and signature counter to store.
    const { credential } = v.registrationInfo;
    users.set(user.id, user);
    passkeys.set(credential.id, {
      id: credential.id, userId: user.id, publicKey: credential.publicKey,
      counter: credential.counter, transports: credential.transports, createdAt: new Date().toISOString(),
    });
    req.session.userId = user.id;
    delete req.session.pendingUser;
    delete req.session.challenge;
    res.json({ ok: true, user });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// ---------- Login (discoverable credential, no username needed) ----------
// Step 1: create a challenge. No credential list is sent, so the browser lets the user pick any passkey for this site.
app.post('/api/login/options', async (req, res) => {
  const options = await generateAuthenticationOptions({ rpID, userVerification: 'preferred' });
  req.session.challenge = options.challenge;
  res.json(options);
});

// Step 2: look up the passkey, verify the signature against its stored public key, then sign in.
app.post('/api/login/verify', async (req, res) => {
  const pk = passkeys.get(req.body.id);
  if (!pk) return res.status(400).json({ error: 'Unknown passkey (server restarted? register again)' });
  try {
    const v = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: req.session.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: { id: pk.id, publicKey: pk.publicKey, counter: pk.counter, transports: pk.transports },
    });
    if (!v.verified) return res.status(401).json({ error: 'Not verified' });
    // Update the counter to help detect cloned authenticators.
    pk.counter = v.authenticationInfo.newCounter;
    req.session.userId = pk.userId;
    delete req.session.challenge;
    res.json({ ok: true, user: users.get(pk.userId) });
  } catch (e) {
    res.status(401).json({ error: e.message });
  }
});

// ---------- Session ----------
// Returns the signed-in user and their passkeys (without the public key).
app.get('/api/me', requireAuth, (req, res) => {
  const user = users.get(req.session.userId);
  res.json({ user, passkeys: passkeysOf(user.id).map(({ id, createdAt, transports }) => ({ id, createdAt, transports })) });
});

// Destroys the session.
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

// Start the server on port 3000 (the Angular proxy forwards /api here).
const port = process.env.PORT || 3100;
app.listen(port, () => console.log(`API on port ${port}`));
