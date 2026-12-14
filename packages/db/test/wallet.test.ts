import assert from "node:assert/strict";
import { after, beforeEach, test } from "node:test";
import { PrismaClient } from "@prisma/client";
import { settleOnRamp, transfer, WalletError } from "../src/wallet.ts";

// These tests delete all rows. Use a disposable database only.
const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("Set TEST_DATABASE_URL to a disposable database.");
const db = new PrismaClient({ datasourceUrl: url });

let alice: number;
let bob: number;

async function makeUser(number: string, amount: number) {
  const user = await db.user.create({
    data: { number, password: "x", balance: { create: { amount } } },
  });
  return user.id;
}

const balanceOf = async (userId: number) =>
  (await db.balance.findUniqueOrThrow({ where: { userId } })).amount;

beforeEach(async () => {
  await db.p2pTransfer.deleteMany();
  await db.onRampTransaction.deleteMany();
  await db.balance.deleteMany();
  await db.user.deleteMany();
  alice = await makeUser("9000000001", 1000);
  bob = await makeUser("9000000002", 1000);
});

after(() => db.$disconnect());

test("moves money and records the transfer", async () => {
  await transfer(db, alice, "9000000002", 400);
  assert.equal(await balanceOf(alice), 600);
  assert.equal(await balanceOf(bob), 1400);
  assert.equal(await db.p2pTransfer.count(), 1);
});

test("rejects bad transfers without a change", async () => {
  for (const [to, amount] of [
    ["9000000002", 1001],
    ["9000000002", 0],
    ["9000000002", -5],
    ["9000000002", 1.5],
    ["9000000001", 10],
    ["9999999999", 10],
  ] as const) {
    await assert.rejects(transfer(db, alice, to, amount), WalletError);
  }
  assert.equal(await balanceOf(alice), 1000);
  assert.equal(await balanceOf(bob), 1000);
});

test("concurrent transfers cannot overspend", async () => {
  const results = await Promise.allSettled(
    Array.from({ length: 5 }, () => transfer(db, alice, "9000000002", 400)),
  );
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 2);
  assert.equal(await balanceOf(alice), 200);
  assert.equal(await balanceOf(bob), 1800);
});

test("opposite transfers do not deadlock", async () => {
  await Promise.all(
    Array.from({ length: 10 }, (_, i) =>
      i % 2
        ? transfer(db, alice, "9000000002", 10)
        : transfer(db, bob, "9000000001", 10),
    ),
  );
  assert.equal(await balanceOf(alice), 1000);
  assert.equal(await balanceOf(bob), 1000);
});

test("credits an on-ramp one time only", async () => {
  await db.onRampTransaction.create({
    data: { token: "t1", userId: alice, amount: 500, provider: "HDFC" },
  });
  assert.equal(await settleOnRamp(db, "t1", 999, "Success"), "mismatch");
  const results = await Promise.all(
    [1, 2, 3].map(() => settleOnRamp(db, "t1", 500, "Success")),
  );
  assert.equal(results.filter((r) => r === "settled").length, 1);
  assert.equal(await balanceOf(alice), 1500);
  assert.equal(await settleOnRamp(db, "none", 500, "Success"), "unknown");
});
