import nodemailer from "nodemailer";

const transport = nodemailer.createTransport({
  host: "127.0.0.1",
  port: 1025,
  secure: false,
  connectionTimeout: 5000,
});

try {
  const result = await transport.sendMail({
    from: "passkey-research@localhost.test",
    to: "passkey-test@localhost.test",
    subject: "Mailpit SMTP diagnostic test",
    text: "This is a diagnostic test from the Node.js application.",
  });

  console.log("SMTP TEST SUCCESS");
  console.log("Message ID:", result.messageId);
} catch (error) {
  console.error("SMTP TEST FAILED");
  console.error(error);
} finally {
  transport.close();
}
