import nodemailer from 'nodemailer';
import { ConfigurationError } from '../security/config.js';

export function createDevelopmentMailer(config) {
  if (!config.isDevelopment) {
    throw new ConfigurationError('Mailpit email delivery is available only in development.');
  }

  const transport = nodemailer.createTransport({
    host: config.mail.host,
    port: config.mail.port,
    secure: false,
    requireTLS: false,
    connectionTimeout: 5_000,
    greetingTimeout: 5_000,
    socketTimeout: 5_000,
  });

  return Object.freeze({
    async sendEnrollmentLink({ email, enrollmentUrl }) {
      await transport.sendMail({
        from: config.mail.from,
        to: email,
        subject: 'Create your passkey',
        text: [
          'A passkey enrollment was requested for this account.',
          '',
          'Open this link to register a passkey:',
          enrollmentUrl,
          '',
          'The link can be used once and expires shortly. If you did not request it, ignore this email.',
        ].join('\n'),
      });
    },
    close() {
      transport.close();
    },
  });
}
