"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { signIn } from "next-auth/react";
import { useState } from "react";

export default function SignIn() {
  const router = useRouter();
  const [error, setError] = useState("");

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const result = await signIn("credentials", {
      phone: form.get("phone"),
      password: form.get("password"),
      redirect: false,
    });
    if (!result?.ok) {
      setError("Sign-in failed. Check the number and password, or wait 15 minutes.");
      return;
    }
    router.push("/");
    router.refresh();
  }

  return (
    <main className="mx-auto max-w-sm space-y-4 p-4">
      <form method="post" onSubmit={submit} className="space-y-3 rounded-lg border p-4">
        <h1 className="font-semibold">Sign in</h1>
        <label className="block text-sm">
          Phone number
          <input name="phone" type="tel" required className="mt-1 block w-full rounded border px-3 py-2" />
        </label>
        <label className="block text-sm">
          Password
          <input name="password" type="password" required className="mt-1 block w-full rounded border px-3 py-2" />
        </label>
        <button className="rounded-lg bg-gray-800 px-5 py-2 text-sm text-white">Sign in</button>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      </form>
      <Link href="/signup" className="text-sm underline">Create an account</Link>
    </main>
  );
}
