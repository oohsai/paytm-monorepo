import db from "@repo/db/client";
import bcrypt from "bcrypt";
import type { NextAuthOptions } from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";
import { isPassword, isPhoneNumber } from "./phone";
import { allow, reset } from "./rate-limit";

// Keeps the response time equal for unknown numbers.
const DUMMY_HASH = bcrypt.hashSync("unused-password", 10);

export const authOptions: NextAuthOptions = {
  providers: [
    CredentialsProvider({
      name: "Credentials",
      credentials: {
        phone: { label: "Phone number", type: "tel" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        const phone = credentials?.phone ?? "";
        const password = credentials?.password ?? "";
        if (!isPhoneNumber(phone) || !isPassword(password)) return null;
        if (!allow(phone)) return null;

        const user = await db.user.findUnique({ where: { number: phone } });
        const valid = await bcrypt.compare(password, user?.password ?? DUMMY_HASH);
        if (!user || !valid) return null;

        reset(phone);
        return { id: String(user.id), name: user.name };
      },
    }),
  ],
  pages: { signIn: "/signin" },
  session: { strategy: "jwt", maxAge: 60 * 60 * 12 },
  callbacks: {
    async session({ token, session }) {
      session.user.id = token.sub ?? "";
      return session;
    },
  },
};
