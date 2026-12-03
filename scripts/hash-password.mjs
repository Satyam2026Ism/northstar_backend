#!/usr/bin/env node
/**
 * Generates a PBKDF2-SHA256 password hash compatible with the Northstar backend
 * plus a random 64-character JWT secret.
 *
 * Usage:
 *   node scripts/hash-password.mjs "YourStrongAdminPassword"
 */

import crypto from 'node:crypto';
import readline from 'node:readline';

const ITERATIONS = 120000;

function createPbkdf2Hash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto
    .pbkdf2Sync(password, salt, ITERATIONS, 32, 'sha256')
    .toString('hex');
  return `$pbkdf2-sha256$${ITERATIONS}$${salt}$${digest}`;
}

function printOutput(password) {
  if (!password || password.length < 8) {
    console.error('Error: Please choose a password of at least 8 characters.');
    process.exit(1);
  }
  const hash = createPbkdf2Hash(password);
  const jwtSecret = crypto.randomBytes(32).toString('hex');

  console.log('\nPaste these privately into Render Environment Variables (or local .env — NEVER commit them):');
  console.log(`ADMIN_PASSWORD_HASH=${hash}`);
  console.log(`JWT_SECRET=${jwtSecret}\n`);
}

const argPassword = process.argv[2];
if (argPassword) {
  printOutput(argPassword);
} else {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  rl.question('Enter admin password (min 8 chars): ', (answer) => {
    rl.close();
    printOutput(answer.trim());
  });
}
