import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DB_PATH = path.join(__dirname, 'db.json');

const defaultDb = {
  accounts: [],
  sessions: [],
  leads: [],
  messages: [],
  consents: [],
  suppressions: [],
  inboundEvents: [],
  customers: [],
  settings: {
    businessName: 'Your Med Spa',
    twilioFromNumber: '',
    sendSms: false,
    stripePriceId: '',
    appBaseUrl: 'http://localhost:3000'
  }
};

function ensureDb() {
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify(defaultDb, null, 2));
  }
}

export function readDb() {
  ensureDb();
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}

export function writeDb(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

export function updateDb(mutator) {
  const db = readDb();
  mutator(db);
  writeDb(db);
  return db;
}
