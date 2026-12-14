import db from "@repo/db/client";
import type { NextAuthOptions } from "next-auth";
import GoogleProvider from "next-auth/providers/google";

export const authOptions: NextAuthOptions = {
  providers: [
    GoogleProvider({
      clientId: process.env.GOOGLE_CLIENT_ID ?? "",
      clientSecret: process.env.GOOGLE_CLIENT_SECRET ?? "",
    }),
  ],
  session: { strategy: "jwt", maxAge: 60 * 60 * 12 },
  // Both apps run on localhost in development. A separate name stops a cookie clash.
  cookies: {
    sessionToken: {
      name: "merchant.session-token",
      options: {
        httpOnly: true,
        sameSite: "lax",
        path: "/",
        secure: process.env.NEXTAUTH_URL?.startsWith("https://") ?? false,
      },
    },
  },
  callbacks: {
    async signIn({ user, profile }) {
      const verified = (profile as { email_verified?: boolean } | undefined)?.email_verified;
      if (!user.email || !verified) return false;

      await db.merchant.upsert({
        where: { email: user.email },
        create: { email: user.email, name: user.name, auth_type: "Google" },
        update: { name: user.name, auth_type: "Google" },
      });
      return true;
    },
  },
};
