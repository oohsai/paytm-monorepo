"use client";

import { Appbar } from "@repo/ui/appbar";
import { signIn, signOut } from "next-auth/react";

export const Nav = ({ signedIn }: { signedIn: boolean }) => (
  <Appbar
    signedIn={signedIn}
    onSignin={() => signIn("google")}
    onSignout={() => signOut({ callbackUrl: "/" })}
  />
);
