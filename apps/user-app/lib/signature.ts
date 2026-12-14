import { createHmac, timingSafeEqual } from "node:crypto";

export const sign = (body: string, secret: string) =>
  createHmac("sha256", secret).update(body).digest("hex");

export function verify(body: string, signature: string, secret: string) {
  const expected = Buffer.from(sign(body, secret));
  const actual = Buffer.from(signature);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
