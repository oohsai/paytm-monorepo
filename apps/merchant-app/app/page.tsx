import db from "@repo/db/client";
import { getServerSession } from "next-auth";
import { Nav } from "../components/nav";
import { authOptions } from "../lib/auth";

export default async function Home() {
  const session = await getServerSession(authOptions);
  const email = session?.user?.email;
  const merchant = email ? await db.merchant.findUnique({ where: { email } }) : null;

  return (
    <>
      <Nav signedIn={Boolean(merchant)} />
      <main className="mx-auto max-w-3xl space-y-2 p-4">
        {merchant ? (
          <>
            <h1 className="text-2xl font-semibold">{merchant.name ?? merchant.email}</h1>
            <p>{merchant.email}</p>
            <p className="text-sm text-gray-500">Merchant ID: {merchant.id}</p>
          </>
        ) : (
          <p>Sign in with Google to open your merchant account.</p>
        )}
      </main>
    </>
  );
}
