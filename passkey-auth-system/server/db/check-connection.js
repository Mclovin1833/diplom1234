const expectedTables = [
  "users",
  "passkey_credentials",
  "passkey_enrollment_grants",
  "passkey_registration_challenges",
  "passkey_authentication_challenges",
  "totp_credentials",
  "totp_login_challenges",
  "totp_recovery_codes",
  "sessions",
  "security_events",
  "research_experiments",
  "research_attempts",
];

class DatabaseCheckError extends Error {}

function getSafeErrorCode(error) {
  if (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
  ) {
    return error.code.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 32) || "UNKNOWN_ERROR";
  }

  return "UNKNOWN_ERROR";
}

let prisma;

try {
  if (!process.env.DATABASE_URL) {
    throw new DatabaseCheckError("DATABASE_URL is not set.");
  }

  ({ prisma } = await import("./client.js"));

  const connectionTest = await prisma.$queryRaw`SELECT 1 AS result`;
  if (connectionTest[0]?.result !== 1) {
    throw new DatabaseCheckError("SELECT 1 did not return the expected result.");
  }

  const tableRows = await prisma.$queryRaw`
    SELECT table_name AS "tableName"
    FROM information_schema.tables
    WHERE table_schema = current_schema()
      AND table_name IN (
        'users',
        'passkey_credentials',
        'passkey_enrollment_grants',
        'passkey_registration_challenges',
        'passkey_authentication_challenges',
        'totp_credentials',
        'totp_login_challenges',
        'totp_recovery_codes',
        'sessions',
        'security_events',
        'research_experiments',
        'research_attempts'
      )
  `;

  const foundTables = new Set(tableRows.map((row) => row.tableName));
  const missingTables = expectedTables.filter((table) => !foundTables.has(table));

  if (missingTables.length > 0) {
    throw new DatabaseCheckError(`Missing tables: ${missingTables.join(", ")}.`);
  }

  console.log("Database connection OK (SELECT 1).");
  console.log(`Expected tables present (${expectedTables.length}/${expectedTables.length}).`);
  process.exitCode = 0;
} catch (error) {
  if (error instanceof DatabaseCheckError) {
    console.error(`Database check failed: ${error.message}`);
  } else {
    console.error(`Database check failed: ${getSafeErrorCode(error)}`);
  }

  process.exitCode = 1;
} finally {
  if (prisma) {
    try {
      await prisma.$disconnect();
    } catch (error) {
      console.error(`Database disconnect failed: ${getSafeErrorCode(error)}`);
      process.exitCode = 1;
    }
  }
}
