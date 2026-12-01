const crypto = require('crypto');
const nodemailer = require('nodemailer');

const WINDOW = 10 * 60 * 1000; /* code 10-20 minute valid */

function hmac(s) {
  return crypto.createHmac('sha256', process.env.OTP_SECRET).update(s).digest();
}
function codeFor(email, win) {
  return String(hmac(email + ':' + win).readUInt32BE(0) % 1000000).padStart(6, '0');
}

module.exports = async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  try {
    if (req.method !== 'POST') {
      return res.status(405).json({ ok: false, message: 'Use POST' });
    }
    const missing = ['GMAIL_USER', 'GMAIL_APP_PASSWORD', 'OTP_SECRET'].filter(function (k) { return !process.env[k]; });
    if (missing.length) {
      return res.status(500).json({ ok: false, message: 'Missing env variable: ' + missing.join(', ') });
    }

    const b = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const email = String(b.email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ ok: false, message: 'Invalid email' });
    }
    const win = Math.floor(Date.now() / WINDOW);

    if (b.action === 'send') {
      const transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
      });
      const code = codeFor(email, win);
      await transporter.sendMail({
        from: '"CLAW SMM PANEL" <' + process.env.GMAIL_USER + '>',
        to: email,
        subject: 'Your CLAW SMM PANEL verification code',
        text: 'Your verification code is ' + code + '. It is valid for 10 minutes.',
        html: '<div style="font-family:Arial,sans-serif"><p>Your verification code is</p>' +
              '<p style="font-size:30px;font-weight:bold;letter-spacing:6px">' + code + '</p>' +
              '<p>It is valid for 10 minutes. If you did not request it, ignore this email.</p></div>'
      });
      return res.status(200).json({ ok: true });
    }

    if (b.action === 'verify') {
      const code = String(b.code || '');
      const good = code === codeFor(email, win) || code === codeFor(email, win - 1);
      if (!good) {
        return res.status(400).json({ ok: false, message: 'Incorrect code' });
      }
      const exp = Date.now() + 15 * 60 * 1000;
      const proof = exp + '.' + hmac(email + ':verified:' + exp).toString('hex');
      return res.status(200).json({ ok: true, proof: proof });
    }

    return res.status(400).json({ ok: false, message: 'Unknown action' });
  } catch (e) {
    return res.status(500).json({ ok: false, message: 'Server: ' + (e && e.message ? e.message : 'error') });
  }
};
