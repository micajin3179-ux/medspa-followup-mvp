# Medspa Follow-Up Assistant (Phase 4)

This build now includes production-hardening foundations:

- ✅ Multi-tenant auth (register/login + bearer sessions)
- ✅ Account-isolated data (leads/messages/consents/suppressions)
- ✅ Consent logging with exact opt-in text + metadata
- ✅ STOP suppression list + send prevention
- ✅ Twilio inbound webhook + optional signature verification
- ✅ Stripe checkout + webhook status updates (`active`, `past_due`, `canceled`)
- ✅ Stripe customer portal endpoint
- ✅ Basic security middleware (Helmet + rate limiting)
- ✅ Deployment scaffolds (Dockerfile + Render config)

## Local run

```bash
cd medspa-followup-mvp
npm install
npm run dev
```

Routes:
- Landing: `http://localhost:3000/`
- Onboarding: `http://localhost:3000/onboarding`
- Dashboard: `http://localhost:3000/app`

## Environment

Copy `.env.example` to `.env` and set as needed:

- `TWILIO_ACCOUNT_SID`
- `TWILIO_AUTH_TOKEN`
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `APP_PUBLIC_URL` (required to verify Twilio signatures in production)
- `PORT`

## Billing endpoints

- `POST /api/billing/checkout`
- `POST /api/billing/portal`
- `POST /api/billing/webhook` (Stripe raw-body verified)

## Twilio inbound endpoint

- `POST /api/inbound-sms`
- Handles `STOP` and dedupes repeated inbound events by `MessageSid`

## Deploy

### Docker
```bash
docker build -t medspa-followup-mvp .
docker run -p 3000:3000 --env-file .env medspa-followup-mvp
```

### Render
- `render.yaml` included
- set env vars in Render dashboard
- point webhook URLs to your deployed domain

## Remaining production tasks

1. Replace JSON storage with Postgres
2. Add CSRF protection + stricter auth/session invalidation
3. Add password reset + email verification
4. Add Stripe customer portal controls in UI by role
5. Add structured logging + monitoring
