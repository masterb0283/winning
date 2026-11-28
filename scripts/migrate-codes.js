const fs = require('fs');
const path = require('path');
const codes = require('../storage');

async function main() {
  if (!process.env.DATABASE_URL) {
    throw new Error('Set DATABASE_URL before migrating authorization codes.');
  }

  const file = path.join(__dirname, '..', 'codes.json');
  if (!fs.existsSync(file)) {
    throw new Error('codes.json was not found; there are no local codes to migrate.');
  }

  const records = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!Array.isArray(records)) throw new Error('codes.json must contain an array of code records.');

  let imported = 0;
  let existing = 0;
  for (const record of records) {
    if (await codes.create(record)) imported++;
    else existing++;
  }

  console.log(`Migrated ${imported} code(s); skipped ${existing} code(s) already in the database.`);
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
