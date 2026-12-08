export async function recordSecurityEvent(
  prisma,
  logger,
  { requestId = null, ...data },
) {
  try {
    await prisma.securityEvent.create({ data });
    return true;
  } catch {
    try {
      logger.error(
        JSON.stringify({
          event: 'security_event_write_failed',
          eventType: data.eventType,
          requestId,
        }),
      );
    } catch {
      // Never include audit details in fallback logs.
    }

    return false;
  }
}
