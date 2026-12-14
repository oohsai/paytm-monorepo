import db from "@repo/db/client";
import { settleOnRamp } from "@repo/db/wallet";
import { verify } from "../../../../lib/signature";

const STATUS_CODES = { settled: 200, duplicate: 200, mismatch: 409, unknown: 404 };

export async function POST(request: Request) {
  const secret = process.env.BANK_WEBHOOK_SECRET;
  if (!secret) return Response.json({ error: "Webhook is not configured." }, { status: 503 });

  const body = await request.text();
  if (!verify(body, request.headers.get("x-bank-signature") ?? "", secret)) {
    return Response.json({ error: "Invalid signature." }, { status: 401 });
  }

  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return Response.json({ error: "Invalid JSON." }, { status: 400 });
  }
  const { token, amount, status } = payload ?? {};
  if (
    typeof token !== "string" ||
    !Number.isInteger(amount) ||
    (status !== "Success" && status !== "Failure")
  ) {
    return Response.json({ error: "Invalid payload." }, { status: 400 });
  }

  const result = await settleOnRamp(db, token, amount, status);
  return Response.json({ result }, { status: STATUS_CODES[result] });
}
