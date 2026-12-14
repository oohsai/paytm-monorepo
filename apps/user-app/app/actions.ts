"use server";

import { randomUUID } from "node:crypto";
import db from "@repo/db/client";
import { assertAmount, settleOnRamp, transfer, WalletError } from "@repo/db/wallet";
import bcrypt from "bcrypt";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { parseRupees } from "../lib/money";
import { isPassword, isPhoneNumber } from "../lib/phone";
import { requireUserId } from "../lib/session";

export type FormState = { error?: string; ok?: string };

const field = (form: FormData, name: string) => String(form.get(name) ?? "").trim();

export async function signUp(_: FormState, form: FormData): Promise<FormState> {
  const number = field(form, "phone");
  const name = field(form, "name").slice(0, 80);
  const password = String(form.get("password") ?? "");
  if (!isPhoneNumber(number)) return { error: "Enter a 10-digit phone number." };
  if (!isPassword(password)) return { error: "Use a password of 8 to 72 characters." };

  const existing = await db.user.findUnique({ where: { number } });
  if (existing) return { error: "An account with this number exists." };
  await db.user.create({
    data: {
      number,
      name: name || null,
      password: await bcrypt.hash(password, 10),
      balance: { create: {} },
    },
  });
  redirect("/signin");
}

export async function sendMoney(_: FormState, form: FormData): Promise<FormState> {
  const userId = await requireUserId();
  const amount = parseRupees(field(form, "amount"));
  if (amount === null) return { error: "Enter a valid amount." };
  try {
    await transfer(db, userId, field(form, "phone"), amount);
  } catch (error) {
    if (error instanceof WalletError) return { error: error.message };
    throw error;
  }
  revalidatePath("/");
  return { ok: "Money sent." };
}

export async function addMoney(_: FormState, form: FormData): Promise<FormState> {
  const userId = await requireUserId();
  const amount = parseRupees(field(form, "amount"));
  if (amount === null) return { error: "Enter a valid amount." };
  try {
    assertAmount(amount);
  } catch (error) {
    if (error instanceof WalletError) return { error: error.message };
    throw error;
  }
  const token = randomUUID();
  await db.onRampTransaction.create({
    data: { token, userId, amount, provider: "Mock Bank" },
  });
  if (process.env.MOCK_BANK === "true") redirect(`/bank/${token}`);
  revalidatePath("/");
  return { ok: "Payment created. Waiting for the bank." };
}

export async function answerAsBank(token: string, status: "Success" | "Failure") {
  if (process.env.MOCK_BANK !== "true") throw new Error("Mock bank is off.");
  const userId = await requireUserId();
  const payment = await db.onRampTransaction.findFirst({ where: { token, userId } });
  // Server action arguments come from the client, so check them again.
  if (payment && (status === "Success" || status === "Failure")) {
    await settleOnRamp(db, token, payment.amount, status);
  }
  redirect("/");
}
