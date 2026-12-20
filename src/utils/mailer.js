const nodemailer = require('nodemailer');

function getTransporter() {
  const user = process.env.GMAIL_USER;
  const pass = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
  if (!user || !pass) {
    throw new Error('Gmail OTP is not configured. Set GMAIL_USER and GMAIL_APP_PASSWORD in .env.');
  }
  return nodemailer.createTransport({
    service: 'gmail',
    auth: { user, pass }
  });
}

async function sendOtpEmail({ to, name, code }) {
  const transporter = getTransporter();
  const from = process.env.MAIL_FROM || process.env.GMAIL_USER;
  const subject = 'Your Ajo verification code';
  const text = `Hello ${name || 'there'},\n\nYour Ajo verification code is: ${code}\n\nThis code expires in 10 minutes. If you did not request this, you can ignore this email.\n`;
  const html = `
    <div style="font-family:Arial,sans-serif;background:#fbf8f2;padding:24px;color:#2f3a3a;">
      <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e6ebe7;border-radius:14px;overflow:hidden;">
        <div style="background:#0f6a4f;padding:20px 24px;color:#fff;">
          <div style="font-size:28px;font-weight:700;">Ajo</div>
          <div style="color:#d7e9e1;font-size:13px;margin-top:4px;">Contribution Manager</div>
        </div>
        <div style="padding:28px 24px;">
          <p style="margin:0 0 14px;">Hello ${escapeHtml(name || 'there')},</p>
          <p style="margin:0 0 18px;">Use the verification code below to complete your Ajo account setup:</p>
          <div style="font-size:34px;font-weight:800;letter-spacing:8px;color:#0f6a4f;background:#e7f5ef;border:1px solid #cfe7da;border-radius:12px;padding:18px;text-align:center;">${escapeHtml(code)}</div>
          <p style="margin:18px 0 0;color:#5f6b6b;font-size:14px;">This code expires in <strong>10 minutes</strong>.</p>
          <p style="margin:14px 0 0;color:#5f6b6b;font-size:13px;">If you did not create an Ajo account, you can safely ignore this email.</p>
        </div>
      </div>
    </div>`;

  await transporter.sendMail({ from, to, subject, text, html });
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}

module.exports = { sendOtpEmail };
