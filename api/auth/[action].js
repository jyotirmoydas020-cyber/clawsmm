 // Vercel function: handles /auth/otp, /auth/register, /auth/login, /auth/forgot, /auth/me
// (vercel.json rewrites /auth/* to /api/auth/*)
const admin = require('firebase-admin');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const crypto = require('crypto');

if (!admin.apps.length) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: process.env.FB_PROJECT_ID,
      clientEmail: process.env.FB_CLIENT_EMAIL,
      privateKey: (process.env.FB_PRIVATE_KEY || '').replace(/\\n/g, '\n'),
    }),
  });
}
const db = admin.firestore();
const SECRET = process.env.JWT_SECRET;

const mailer = nodemailer.createTransport({
  service: 'gmail',
  auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD },
});

const uid = (email) => crypto.createHash('sha256').update(email).digest('hex').slice(0, 32);
const emailOk = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e || '');
const hash = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const fail = (res, code, message) => res.status(code).json({ ok: false, message });

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN || '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return fail(res, 405, 'Method not allowed');

  const action = req.query.action;
  const b = req.body || {};
  const email = (b.email || '').trim().toLowerCase();

  try {
    // ---------- OTP send / verify ----------
    if (action === 'otp') {
      if (!emailOk(email)) return fail(res, 400, 'Invalid email.');
      const ref = db.collection('otps').doc(uid(email));

      if (b.action === 'send') {
        const old = await ref.get();
        if (old.exists && Date.now() - old.data().sentAt < 30000)
          return fail(res, 429, 'Please wait 30 seconds before asking for a new code.');
        const code = String(crypto.randomInt(100000, 1000000));
        await ref.set({ codeHash: hash(code), exp: Date.now() + 5 * 60 * 1000, tries: 0, sentAt: Date.now() });
        await mailer.sendMail({
          from: `"CLAW SMM PANEL" <${process.env.GMAIL_USER}>`,
          to: email,
          subject: 'Your verification code',
          text: `Your CLAW SMM PANEL code is ${code}. It expires in 5 minutes.`,
        });
        return res.json({ ok: true });
      }

      if (b.action === 'verify') {
        const snap = await ref.get();
        if (!snap.exists) return fail(res, 400, 'Code not found. Request a new one.');
        const d = snap.data();
        if (Date.now() > d.exp) return fail(res, 400, 'Code expired. Request a new one.');
        if (d.tries >= 5) return fail(res, 429, 'Too many attempts. Request a new code.');
        if (hash(b.code) !== d.codeHash) {
          await ref.update({ tries: d.tries + 1 });
          return fail(res, 400, 'Wrong code.');
        }
        await ref.delete();
        const proof = jwt.sign({ email, purpose: 'register' }, SECRET, { expiresIn: '15m' });
        return res.json({ ok: true, proof });
      }
      return fail(res, 400, 'Bad request.');
    }

    // ---------- register ----------
    if (action === 'register') {
      if (!emailOk(email) || (b.password || '').length < 8) return fail(res, 400, 'Invalid email or password.');
      let p;
      try { p = jwt.verify(b.proof, SECRET); } catch (e) { return fail(res, 400, 'Email not verified.'); }
      if (p.email !== email || p.purpose !== 'register') return fail(res, 400, 'Email not verified.');
      const ref = db.collection('users').doc(uid(email));
      if ((await ref.get()).exists) return fail(res, 409, 'Account already exists. Please login.');
      await ref.set({ email, passHash: await bcrypt.hash(b.password, 10), createdAt: Date.now() });
      return res.json({ ok: true, token: jwt.sign({ sub: uid(email), email }, SECRET, { expiresIn: '30d' }) });
    }

    // ---------- login ----------
    if (action === 'login') {
      const snap = await db.collection('users').doc(uid(email)).get();
      if (!snap.exists || !(await bcrypt.compare(b.password || '', snap.data().passHash)))
        return fail(res, 401, 'Wrong email or password.');
      return res.json({ ok: true, token: jwt.sign({ sub: uid(email), email }, SECRET, { expiresIn: '30d' }) });
    }

    // ---------- forgot password ----------
    if (action === 'forgot') {
      const snap = await db.collection('users').doc(uid(email)).get();
      if (snap.exists) {
        const t = jwt.sign({ email, purpose: 'reset' }, SECRET, { expiresIn: '30m' });
        const link = `${process.env.APP_ORIGIN}/reset.html?t=${t}`;
        await mailer.sendMail({
          from: `"CLAW SMM PANEL" <${process.env.GMAIL_USER}>`,
          to: email,
          subject: 'Reset your password',
          text: `Open this link to reset your password (valid 30 minutes):\n${link}`,
        });
      }
      return res.json({ ok: true }); // same answer either way
    }

    // ---------- session check ----------
    if (action === 'me') {
      const t = (req.headers.authorization || '').replace('Bearer ', '');
      try { jwt.verify(t, SECRET); return res.json({ ok: true }); }
      catch (e) { return fail(res, 401, 'Session expired.'); }
    }

    return fail(res, 404, 'Not found.');
  } catch (e) {
    console.error(e);
    return fail(res, 500, 'Server error. Please try again.');
  }
};
