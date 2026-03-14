import express from 'express';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import twilio from 'twilio';
import Stripe from 'stripe';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { readDb, updateDb, writeDb } from './store.js';

const app = express();
const PORT = process.env.PORT || 3000;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.join(__dirname, '..', 'public');

const TWILIO_ACCOUNT_SID = process.env.TWILIO_ACCOUNT_SID || '';
const TWILIO_AUTH_TOKEN = process.env.TWILIO_AUTH_TOKEN || '';
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';

const twilioClient = TWILIO_ACCOUNT_SID && TWILIO_AUTH_TOKEN ? twilio(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN) : null;
const stripe = STRIPE_SECRET_KEY ? new Stripe(STRIPE_SECRET_KEY) : null;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 500,
  standardHeaders: true,
  legacyHeaders: false
}));

app.post('/api/billing/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  if (!stripe || !STRIPE_WEBHOOK_SECRET) return res.status(400).send('Stripe not configured');
  const signature = req.headers['stripe-signature'];
  if (!signature) return res.status(400).send('Missing stripe-signature');

  try {
    const event = stripe.webhooks.constructEvent(req.body, signature, STRIPE_WEBHOOK_SECRET);
    if (event.type === 'checkout.session.completed') {
      const session = event.data.object;
      const accountId = session.metadata?.accountId;
      if (accountId) {
        updateDb((db) => {
          const account = db.accounts.find((a) => a.id === accountId);
          if (account) {
            account.billingStatus = 'active';
            account.stripeCustomerId = session.customer || account.stripeCustomerId || null;
            account.updatedAt = new Date().toISOString();
          }
        });
      }
    }

    if (event.type === 'invoice.payment_failed') {
      const invoice = event.data.object;
      updateDb((db) => {
        const account = db.accounts.find((a) => a.stripeCustomerId && a.stripeCustomerId === invoice.customer);
        if (account) {
          account.billingStatus = 'past_due';
          account.updatedAt = new Date().toISOString();
        }
      });
    }

    if (event.type === 'customer.subscription.deleted') {
      const subscription = event.data.object;
      updateDb((db) => {
        const account = db.accounts.find((a) => a.stripeCustomerId && a.stripeCustomerId === subscription.customer);
        if (account) {
          account.billingStatus = 'canceled';
          account.updatedAt = new Date().toISOString();
        }
      });
    }

    res.json({ received: true });
  } catch (err) {
    res.status(400).send(`Webhook Error: ${err.message}`);
  }
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(publicDir));

function nowIso() {
  return new Date().toISOString();
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(candidate, 'hex'));
}

function nextSequenceMessage(step, businessName) {
  const templates = {
    0: `Hi! This is ${businessName}. We got your request. Want to book a quick consult this week? Reply STOP to opt out.`,
    1: `Quick follow-up from ${businessName}: still want help with your treatment plan? Reply STOP to opt out.`,
    2: `Last check-in from ${businessName}: I can hold a consult slot for you this week if you want. Reply STOP to opt out.`
  };
  return templates[step] || templates[2];
}

function auth(req, res, next) {
  if (req.path.startsWith('/api/auth/')) return next();
  if (req.path === '/api/inbound-sms' || req.path === '/api/billing/webhook') return next();

  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  const db = readDb();
  const session = db.sessions.find((s) => s.token === token && s.expiresAt > nowIso());
  if (!session) return res.status(401).json({ error: 'Invalid session' });

  const account = db.accounts.find((a) => a.id === session.accountId);
  if (!account) return res.status(401).json({ error: 'Account not found' });

  req.account = account;
  req.session = session;
  next();
}

app.use('/api', auth);

async function sendMessage({ to, body, leadId, step, direction = 'outbound', accountId }) {
  const db = readDb();
  const account = db.accounts.find((a) => a.id === accountId);
  const settings = account?.settings || db.settings;
  const { sendSms, twilioFromNumber } = settings;

  const messageRecord = {
    id: crypto.randomUUID(),
    accountId,
    leadId,
    to,
    body,
    step,
    direction,
    createdAt: nowIso(),
    status: 'logged'
  };

  if (sendSms && twilioClient && twilioFromNumber) {
    try {
      const result = await twilioClient.messages.create({ from: twilioFromNumber, to, body });
      messageRecord.status = 'sent';
      messageRecord.providerId = result.sid;
    } catch (err) {
      messageRecord.status = 'failed';
      messageRecord.error = err.message;
    }
  } else {
    messageRecord.status = 'simulated';
  }

  updateDb((state) => {
    state.messages.push(messageRecord);
  });

  return messageRecord;
}

app.get('/app', (_req, res) => res.sendFile(path.join(publicDir, 'app.html')));
app.get('/onboarding', (_req, res) => res.sendFile(path.join(publicDir, 'onboarding.html')));

app.post('/api/auth/register', (req, res) => {
  const { businessName, email, password } = req.body || {};
  if (!businessName || !email || !password) return res.status(400).json({ error: 'businessName, email, password required' });

  const normalizedEmail = String(email).toLowerCase();
  const db = readDb();
  if (db.accounts.some((a) => a.email === normalizedEmail)) return res.status(409).json({ error: 'Email already exists' });

  const account = {
    id: crypto.randomUUID(),
    email: normalizedEmail,
    passwordHash: hashPassword(password),
    billingStatus: 'trial',
    settings: {
      businessName,
      twilioFromNumber: '',
      sendSms: false,
      stripePriceId: '',
      appBaseUrl: 'http://localhost:3000'
    },
    createdAt: nowIso(),
    updatedAt: nowIso()
  };

  const session = {
    id: crypto.randomUUID(),
    accountId: account.id,
    token: crypto.randomUUID(),
    createdAt: nowIso(),
    expiresAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString()
  };

  updateDb((state) => {
    state.accounts.push(account);
    state.sessions.push(session);
  });

  res.json({ token: session.token, account: { id: account.id, email: account.email, billingStatus: account.billingStatus, settings: account.settings } });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const normalizedEmail = String(email || '').toLowerCase();
  const db = readDb();
  const account = db.accounts.find((a) => a.email === normalizedEmail);

  if (!account || !verifyPassword(password, account.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const session = {
    id: crypto.randomUUID(),
    accountId: account.id,
    token: crypto.randomUUID(),
    createdAt: nowIso(),
    expiresAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString()
  };

  updateDb((state) => state.sessions.push(session));
  res.json({ token: session.token, account: { id: account.id, email: account.email, billingStatus: account.billingStatus, settings: account.settings } });
});

app.get('/api/account', (req, res) => {
  const account = req.account;
  res.json({ id: account.id, email: account.email, billingStatus: account.billingStatus, settings: account.settings });
});

app.get('/api/leads', (req, res) => {
  const db = readDb();
  res.json(db.leads.filter((l) => l.accountId === req.account.id).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)));
});

app.get('/api/messages', (req, res) => {
  const db = readDb();
  res.json(db.messages.filter((m) => m.accountId === req.account.id).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)));
});

app.get('/api/settings', (req, res) => res.json(req.account.settings));

app.get('/api/consents', (req, res) => {
  const db = readDb();
  res.json(db.consents.filter((c) => c.accountId === req.account.id).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)));
});

app.get('/api/suppressions', (req, res) => {
  const db = readDb();
  res.json(db.suppressions.filter((s) => s.accountId === req.account.id).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)));
});

app.post('/api/settings', (req, res) => {
  const incoming = req.body || {};
  let settings;
  updateDb((db) => {
    const account = db.accounts.find((a) => a.id === req.account.id);
    if (!account) return;
    account.settings = { ...account.settings, ...incoming };
    account.updatedAt = nowIso();
    settings = account.settings;
  });
  res.json(settings);
});

app.post('/api/leads', async (req, res) => {
  const { name, phone, service, consentGiven, consentText, consentSource = 'web_form', consentVersion = 'v1' } = req.body || {};
  if (!name || !phone) return res.status(400).json({ error: 'name and phone are required' });
  if (!consentGiven || !consentText) return res.status(400).json({ error: 'Consent is required for automated SMS.' });

  const db = readDb();
  const suppressed = db.suppressions.find((s) => s.accountId === req.account.id && s.phone === phone);
  if (suppressed) return res.status(400).json({ error: 'Phone is suppressed (opted out).' });

  const lead = {
    id: crypto.randomUUID(),
    accountId: req.account.id,
    name,
    phone,
    service: service || 'General consult',
    stage: 'new',
    consentStatus: 'opted_in',
    createdAt: nowIso(),
    lastOutboundAt: null,
    lastInboundAt: null,
    sequenceStep: -1,
    nextFollowupAt: nowIso()
  };

  const consentRecord = {
    id: crypto.randomUUID(),
    accountId: req.account.id,
    leadId: lead.id,
    phone,
    consentGivenAt: nowIso(),
    source: consentSource,
    version: consentVersion,
    text: consentText,
    ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown',
    userAgent: req.headers['user-agent'] || 'unknown',
    createdAt: nowIso()
  };

  updateDb((db2) => {
    db2.leads.push(lead);
    db2.consents.push(consentRecord);
  });

  res.status(201).json(lead);
});

app.patch('/api/leads/:id', (req, res) => {
  const { id } = req.params;
  const updates = req.body || {};
  let updated = null;
  updateDb((db) => {
    const lead = db.leads.find((l) => l.id === id && l.accountId === req.account.id);
    if (!lead) return;
    Object.assign(lead, updates);
    updated = lead;
  });
  if (!updated) return res.status(404).json({ error: 'Lead not found' });
  res.json(updated);
});

app.post('/api/inbound-sms', async (req, res) => {
  const signature = req.headers['x-twilio-signature'];
  if (TWILIO_AUTH_TOKEN && signature && process.env.APP_PUBLIC_URL) {
    const isValid = twilio.validateRequest(
      TWILIO_AUTH_TOKEN,
      signature,
      `${process.env.APP_PUBLIC_URL}/api/inbound-sms`,
      req.body
    );
    if (!isValid) return res.status(403).json({ error: 'Invalid Twilio signature' });
  }

  const from = req.body.From || req.body.from;
  const body = req.body.Body || req.body.body;
  const messageSid = req.body.MessageSid || req.body.messageSid || null;
  if (!from) return res.status(400).json({ error: 'from is required' });
  const normalized = String(body || '').trim().toUpperCase();

  const dbBefore = readDb();
  if (messageSid && dbBefore.inboundEvents?.some((e) => e.messageSid === messageSid)) {
    return res.json({ ok: true, deduped: true });
  }

  let leadFound = null;
  updateDb((db) => {
    if (messageSid) {
      db.inboundEvents = db.inboundEvents || [];
      db.inboundEvents.push({ id: crypto.randomUUID(), messageSid, createdAt: nowIso() });
    }

    const lead = db.leads.find((l) => l.phone === from);
    if (!lead) return;
    leadFound = lead;
    lead.lastInboundAt = nowIso();
    lead.nextFollowupAt = null;

    if (normalized === 'STOP') {
      lead.consentStatus = 'opted_out';
      lead.stage = 'lost';

      const exists = db.suppressions.find((s) => s.accountId === lead.accountId && s.phone === from);
      if (!exists) {
        db.suppressions.push({
          id: crypto.randomUUID(),
          accountId: lead.accountId,
          phone: from,
          reason: 'STOP reply',
          createdAt: nowIso()
        });
      }
    } else {
      lead.stage = 'replied';
    }
  });

  if (leadFound) {
    await sendMessage({
      accountId: leadFound.accountId,
      to: from,
      body: body || '(inbound)',
      leadId: leadFound.id,
      step: -1,
      direction: 'inbound'
    });
  }

  res.json({ ok: true });
});

app.post('/api/billing/checkout', async (req, res) => {
  const { email } = req.body || {};
  const { stripePriceId, appBaseUrl } = req.account.settings;

  if (!stripe || !stripePriceId) {
    return res.status(400).json({ error: 'Stripe not configured yet', hint: 'Set STRIPE_SECRET_KEY and stripePriceId.' });
  }

  try {
    const session = await stripe.checkout.sessions.create({
      mode: 'subscription',
      customer_email: email || req.account.email,
      line_items: [{ price: stripePriceId, quantity: 1 }],
      metadata: { accountId: req.account.id },
      success_url: `${appBaseUrl}/onboarding?billing=success`,
      cancel_url: `${appBaseUrl}/onboarding?billing=cancel`
    });

    res.json({ url: session.url });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/billing/portal', async (req, res) => {
  const { appBaseUrl } = req.account.settings;
  if (!stripe) return res.status(400).json({ error: 'Stripe not configured' });
  if (!req.account.stripeCustomerId) return res.status(400).json({ error: 'No Stripe customer on account yet' });

  try {
    const session = await stripe.billingPortal.sessions.create({
      customer: req.account.stripeCustomerId,
      return_url: `${appBaseUrl}/app`
    });
    res.json({ url: session.url });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

setInterval(async () => {
  const db = readDb();
  const dueLeads = db.leads.filter((lead) => {
    if (lead.consentStatus !== 'opted_in') return false;
    if (lead.stage !== 'new') return false;
    if (!lead.nextFollowupAt) return false;
    const suppressed = db.suppressions.find((s) => s.accountId === lead.accountId && s.phone === lead.phone);
    if (suppressed) return false;
    return new Date(lead.nextFollowupAt).getTime() <= Date.now();
  });

  for (const lead of dueLeads) {
    if (lead.sequenceStep >= 2) continue;

    const account = db.accounts.find((a) => a.id === lead.accountId);
    const businessName = account?.settings?.businessName || 'Your Med Spa';
    const nextStep = lead.sequenceStep + 1;
    const body = nextSequenceMessage(nextStep, businessName);

    await sendMessage({ accountId: lead.accountId, to: lead.phone, body, leadId: lead.id, step: nextStep });

    updateDb((state) => {
      const target = state.leads.find((l) => l.id === lead.id);
      if (!target || target.stage !== 'new') return;

      target.sequenceStep = nextStep;
      target.lastOutboundAt = nowIso();
      if (nextStep === 0) target.nextFollowupAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      else if (nextStep === 1) target.nextFollowupAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
      else target.nextFollowupAt = null;
    });
  }
}, 30_000);

app.listen(PORT, () => {
  console.log(`Medspa Follow-Up MVP running on http://localhost:${PORT}`);
});
