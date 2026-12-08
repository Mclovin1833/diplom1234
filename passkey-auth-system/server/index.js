import 'dotenv/config';
import { createApp } from './app.js';
import { createDevelopmentMailer } from './auth/development-mailer.js';
import { prisma } from './db/client.js';
import { loadSecurityConfig } from './security/config.js';

let config;
let mailer;

try {
  config = loadSecurityConfig();
  mailer = createDevelopmentMailer(config);
} catch {
  console.error('Security configuration error.');
  process.exit(1);
}

const app = createApp(config, { prisma, mailer });
const host = '127.0.0.1';
const port = 3000;

app.listen(port, host, () => {
  console.log(`Auth Research API listening on http://${host}:${port}`);
});
