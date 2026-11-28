const fs = require('fs');
const path = require('path');

const DATA_FILE = path.join(process.env.DATA_DIR || __dirname, 'codes.json');
const useNeon = Boolean(process.env.DATABASE_URL);
let sql;
let schemaReady;

if (useNeon) {
  const { neon } = require('@neondatabase/serverless');
  sql = neon(process.env.DATABASE_URL);
} else if (process.env.VERCEL) {
  throw new Error('DATABASE_URL must be set on Vercel for persistent authorization-code storage.');
}

function readLocal() {
  if (!fs.existsSync(DATA_FILE)) return [];
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}

function writeLocal(records) {
  fs.writeFileSync(`${DATA_FILE}.tmp`, JSON.stringify(records, null, 2));
  fs.renameSync(`${DATA_FILE}.tmp`, DATA_FILE);
}

async function ensureSchema() {
  if (!sql) return;
  if (!schemaReady) {
    schemaReady = sql`
      CREATE TABLE IF NOT EXISTS authorization_codes (
        code TEXT PRIMARY KEY,
        record JSONB NOT NULL
      )
    `;
  }
  await schemaReady;
}

async function list() {
  if (!sql) return readLocal();
  await ensureSchema();
  const rows = await sql`SELECT record FROM authorization_codes`;
  return rows.map(row => row.record);
}

async function find(code) {
  if (!sql) return readLocal().find(record => record.code === code) || null;
  await ensureSchema();
  const rows = await sql`SELECT record FROM authorization_codes WHERE code = ${code}`;
  return rows.length ? rows[0].record : null;
}

async function create(record) {
  if (!sql) {
    const records = readLocal();
    if (records.some(item => item.code === record.code)) return false;
    records.push(record);
    writeLocal(records);
    return true;
  }

  await ensureSchema();
  const rows = await sql`
    INSERT INTO authorization_codes (code, record)
    VALUES (${record.code}, ${JSON.stringify(record)}::jsonb)
    ON CONFLICT (code) DO NOTHING
    RETURNING code
  `;
  return rows.length > 0;
}

async function save(record, previousCode = record.code) {
  if (!sql) {
    const records = readLocal();
    const index = records.findIndex(item => item.code === previousCode);
    if (index < 0) return false;
    if (record.code !== previousCode && records.some(item => item.code === record.code)) return false;
    records[index] = record;
    writeLocal(records);
    return true;
  }

  await ensureSchema();
  if (record.code === previousCode) {
    const rows = await sql`
      UPDATE authorization_codes
      SET record = ${JSON.stringify(record)}::jsonb
      WHERE code = ${previousCode}
      RETURNING code
    `;
    return rows.length > 0;
  }

  const rows = await sql`
    UPDATE authorization_codes
    SET code = ${record.code}, record = ${JSON.stringify(record)}::jsonb
    WHERE code = ${previousCode}
    RETURNING code
  `;
  return rows.length > 0;
}

async function remove(code) {
  if (!sql) {
    const records = readLocal();
    const filtered = records.filter(record => record.code !== code);
    if (filtered.length === records.length) return false;
    writeLocal(filtered);
    return true;
  }

  await ensureSchema();
  const rows = await sql`DELETE FROM authorization_codes WHERE code = ${code} RETURNING code`;
  return rows.length > 0;
}

module.exports = { create, find, list, remove, save };
