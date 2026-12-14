import assert from "node:assert/strict";
import { test } from "node:test";
import { parseRupees } from "../lib/money.ts";
import { isPassword, isPhoneNumber } from "../lib/phone.ts";
import { allow, reset } from "../lib/rate-limit.ts";
import { sign, verify } from "../lib/signature.ts";

test("converts rupees to paise exactly", () => {
  assert.equal(parseRupees("19.99"), 1999);
  assert.equal(parseRupees("5.5"), 550);
  for (const bad of ["", "-1", "1.234", "1e3", "abc"]) assert.equal(parseRupees(bad), null);
});

test("validates credentials", () => {
  assert.ok(isPhoneNumber("9000000001"));
  assert.ok(!isPhoneNumber("90000"));
  assert.ok(!isPassword("short"));
  assert.ok(!isPassword("x".repeat(73)));
});

test("limits repeated attempts", () => {
  for (let i = 0; i < 5; i++) assert.ok(allow("k"));
  assert.ok(!allow("k"));
  reset("k");
  assert.ok(allow("k"));
});

test("accepts only a correct signature", () => {
  const signature = sign("body", "secret");
  assert.ok(verify("body", signature, "secret"));
  assert.ok(!verify("body2", signature, "secret"));
  assert.ok(!verify("body", "", "secret"));
});
