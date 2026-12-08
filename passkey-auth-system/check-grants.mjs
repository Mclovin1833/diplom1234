import { prisma } from "./server/db/client.js";

try {
  const grants = await prisma.passkeyEnrollmentGrant.findMany({
    orderBy: { createdAt: "desc" },
    take: 5,
    select: {
      createdAt: true,
      expiresAt: true,
      consumedAt: true,
      user: {
        select: { email: true },
      },
    },
  });

  console.log(grants);
} finally {
  await prisma.$disconnect();
}
