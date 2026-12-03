const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function stripHeaderNewlines(value) {
  return String(value ?? '').replace(/[\r\n\0]+/g, ' ').trim();
}

export function isValidEmail(email) {
  return EMAIL_REGEX.test(String(email ?? '').trim());
}

function parseEmailList(raw) {
  const unique = new Set();
  for (const part of String(raw || '').split(',')) {
    const addr = stripHeaderNewlines(part);
    if (addr && isValidEmail(addr)) {
      unique.add(addr);
    }
  }
  return [...unique];
}

export function buildEmailLayout({ eyebrow, heading, rows, noteLabel = '', noteValue = '', footerNote = '' }) {
  const textLines = [`${stripHeaderNewlines(heading)} — Northstar Homes`, ''];

  const htmlRows = rows
    .map(([label, value]) => {
      const display = String(value ?? '').trim() || '—';
      textLines.push(`${label}: ${display}`);
      return (
        `<tr>` +
        `<td style="padding:10px 14px;border-bottom:1px solid #D8E6F2;font-weight:600;color:#07294A;width:210px;vertical-align:top;">${escapeHtml(label)}</td>` +
        `<td style="padding:10px 14px;border-bottom:1px solid #D8E6F2;color:#334155;">${escapeHtml(display)}</td>` +
        `</tr>`
      );
    })
    .join('');

  let noteHtml = '';
  if (noteLabel) {
    const noteDisplay = String(noteValue ?? '').trim() || '—';
    textLines.push(`${noteLabel}: ${noteDisplay}`);
    noteHtml =
      `<div style="margin-top:20px;padding:14px;background:#EEF5FB;border-radius:8px;border:1px solid #D8E6F2;">` +
      `<p style="margin:0 0 6px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#0B6FB5;">${escapeHtml(noteLabel)}</p>` +
      `<p style="margin:0;font-size:14px;line-height:1.6;color:#334155;white-space:pre-wrap;">${escapeHtml(noteDisplay)}</p>` +
      `</div>`;
  }

  let footerHtml = '';
  if (footerNote) {
    textLines.push(footerNote);
    footerHtml = `<p style="margin:18px 0 0;font-size:12px;color:#4F6378;">${escapeHtml(footerNote)}</p>`;
  }

  const html =
    `<div style="font-family:Arial,Helvetica,sans-serif;background:#F8F6F2;padding:24px;color:#07294A;">` +
    `<div style="max-width:680px;margin:0 auto;background:#FFFFFF;border:1px solid #D8E6F2;border-radius:10px;overflow:hidden;">` +
    `<div style="background:#07294A;color:#FFFFFF;padding:20px 24px;">` +
    `<p style="margin:0;font-size:11px;letter-spacing:2px;text-transform:uppercase;color:#4FA3E3;">${escapeHtml(eyebrow)}</p>` +
    `<h2 style="margin:6px 0 0;font-size:20px;font-weight:600;color:#FFFFFF;">${escapeHtml(heading)}</h2>` +
    `</div>` +
    `<div style="padding:20px 24px;">` +
    `<table style="width:100%;border-collapse:collapse;font-size:14px;">${htmlRows}</table>` +
    noteHtml +
    footerHtml +
    `</div></div></div>`;

  return { text: textLines.join('\n'), html };
}

export async function sendAppEmail(config, mail) {
  if (!config.brevoApiKey) {
    const err = new Error('BREVO_API_KEY is not configured on the backend.');
    err.statusCode = 500;
    throw err;
  }
  if (!isValidEmail(config.mailFromEmail)) {
    const err = new Error('MAIL_FROM_EMAIL must be configured with your verified Brevo sender address.');
    err.statusCode = 500;
    throw err;
  }

  let toRaw = mail.to || '';
  let ccRaw = mail.cc || '';
  let subject = stripHeaderNewlines(mail.subject);
  let text = String(mail.text || '');
  let html = String(mail.html || '');

  // Safe testing override redirects all form emails to TEST_OVERRIDE_TO
  if (config.testOverrideTo && isValidEmail(config.testOverrideTo)) {
    const banner =
      `[TEST MODE] Intended To: ${toRaw}` + (ccRaw ? ` | CC: ${ccRaw}` : '');
    toRaw = config.testOverrideTo;
    ccRaw = '';
    subject = `[TEST] ${subject}`;
    text = `${banner}\n\n${text}`;
    html =
      `<div style="background:#FEF3C7;color:#92400E;padding:10px 14px;font-family:Arial,sans-serif;font-size:13px;border:1px solid #F59E0B;margin-bottom:12px;">` +
      `${escapeHtml(banner)}</div>${html}`;
  }

  const toList = parseEmailList(toRaw).map((email) => ({ email }));
  if (toList.length === 0) {
    const err = new Error('Invalid recipient email configuration.');
    err.statusCode = 500;
    throw err;
  }

  const payload = {
    sender: {
      name: mail.fromName || config.mailFromName,
      email: config.mailFromEmail,
    },
    to: toList,
    subject,
    textContent: text,
    htmlContent: html,
  };

  const ccList = parseEmailList(ccRaw).map((email) => ({ email }));
  if (ccList.length > 0) {
    payload.cc = ccList;
  }

  const replyToEmail = String(mail.replyToEmail || '').trim();
  if (replyToEmail && isValidEmail(replyToEmail)) {
    payload.replyTo = { email: replyToEmail };
    const replyToName = stripHeaderNewlines(mail.replyToName || '');
    if (replyToName) {
      payload.replyTo.name = replyToName;
    }
  }

  if (Array.isArray(mail.attachments) && mail.attachments.length > 0) {
    payload.attachment = mail.attachments.map((att) => ({
      name: att.filename,
      content: Buffer.from(att.content).toString('base64'),
    }));
  }

  const response = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: {
      accept: 'application/json',
      'content-type': 'application/json',
      'api-key': config.brevoApiKey,
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(20000),
  });

  if (!response.ok) {
    const errBody = await response.text().catch(() => '');
    console.error(`Northstar Brevo API failed (${response.status}): ${errBody}`);
    const err = new Error('Failed to deliver email via Brevo API. Please check backend configuration or try again shortly.');
    err.statusCode = 502;
    throw err;
  }
}
