import type { PrismaClient } from "@prisma/client";

export const MAX_AMOUNT_PAISE = 1_00_000_00;

export class WalletError extends Error {}

export function assertAmount(paise: number) {
  if (!Number.isInteger(paise) || paise <= 0 || paise > MAX_AMOUNT_PAISE) {
    throw new WalletError("Enter an amount between ₹0.01 and ₹1,00,000.");
  }
}

export async function transfer(
  db: PrismaClient,
  fromUserId: number,
  toNumber: string,
  amount: number,
) {
  assertAmount(amount);
  const recipient = await db.user.findUnique({
    where: { number: toNumber },
    select: { id: true },
  });
  if (!recipient) throw new WalletError("No user has this phone number.");
  if (recipient.id === fromUserId) {
    throw new WalletError("You cannot send money to yourself.");
  }

  await db.$transaction(async (tx) => {
    await tx.balance.createMany({
      data: [{ userId: fromUserId }, { userId: recipient.id }],
      skipDuplicates: true,
    });
    // Lock both rows in one order, so that opposite transfers cannot deadlock.
    await tx.$queryRaw`SELECT 1 FROM "Balance" WHERE "userId" IN (${fromUserId}, ${recipient.id}) ORDER BY "userId" FOR UPDATE`;

    const debit = await tx.balance.updateMany({
      where: { userId: fromUserId, amount: { gte: amount } },
      data: { amount: { decrement: amount } },
    });
    if (debit.count !== 1) throw new WalletError("Insufficient balance.");

    await tx.balance.update({
      where: { userId: recipient.id },
      data: { amount: { increment: amount } },
    });
    await tx.p2pTransfer.create({
      data: { fromUserId, toUserId: recipient.id, amount },
    });
  });
}

/**
 * Applies a bank result one time only. A repeated call changes nothing.
 */
export async function settleOnRamp(
  db: PrismaClient,
  token: string,
  amount: number,
  status: "Success" | "Failure",
): Promise<"settled" | "duplicate" | "mismatch" | "unknown"> {
  return db.$transaction(async (tx) => {
    const found = await tx.onRampTransaction.findUnique({ where: { token } });
    if (!found) return "unknown";
    if (found.amount !== amount) return "mismatch";

    const claim = await tx.onRampTransaction.updateMany({
      where: { token, status: "Processing" },
      data: { status },
    });
    if (claim.count !== 1) return "duplicate";

    if (status === "Success") {
      await tx.balance.upsert({
        where: { userId: found.userId },
        create: { userId: found.userId, amount },
        update: { amount: { increment: amount } },
      });
    }
    return "settled";
  });
}
