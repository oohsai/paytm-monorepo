import db from "@repo/db/client";
import { ActionForm } from "../components/action-form";
import { Nav } from "../components/nav";
import { formatPaise } from "../lib/money";
import { requireUserId } from "../lib/session";
import { addMoney, sendMoney } from "./actions";

export default async function Dashboard() {
  const userId = await requireUserId();
  const latest = { orderBy: { createdAt: "desc" }, take: 10 } as const;
  const [balance, onRamps, transfers] = await Promise.all([
    db.balance.findUnique({ where: { userId } }),
    db.onRampTransaction.findMany({ where: { userId }, ...latest }),
    db.p2pTransfer.findMany({
      where: { OR: [{ fromUserId: userId }, { toUserId: userId }] },
      include: { from: { select: { number: true } }, to: { select: { number: true } } },
      ...latest,
    }),
  ]);

  return (
    <>
      <Nav signedIn />
      <main className="mx-auto max-w-3xl space-y-6 p-4">
        <p className="text-3xl font-semibold">{formatPaise(balance?.amount ?? 0)}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <ActionForm
            title="Add money"
            action={addMoney}
            submit="Add"
            fields={[{ name: "amount", label: "Amount (₹)" }]}
          />
          <ActionForm
            title="Send money"
            action={sendMoney}
            submit="Send"
            fields={[
              { name: "phone", label: "Recipient phone number", type: "tel" },
              { name: "amount", label: "Amount (₹)" },
            ]}
          />
        </div>
        <section>
          <h2 className="font-semibold">Transfers</h2>
          {transfers.length === 0 && <p className="text-sm text-gray-500">No transfers yet.</p>}
          <ul className="divide-y text-sm">
            {transfers.map((t) => (
              <li key={t.id} className="flex justify-between py-2">
                <span>{t.fromUserId === userId ? `To ${t.to.number}` : `From ${t.from.number}`}</span>
                <span>{t.fromUserId === userId ? "−" : "+"}{formatPaise(t.amount)}</span>
              </li>
            ))}
          </ul>
        </section>
        <section>
          <h2 className="font-semibold">Money added</h2>
          {onRamps.length === 0 && <p className="text-sm text-gray-500">No payments yet.</p>}
          <ul className="divide-y text-sm">
            {onRamps.map((t) => (
              <li key={t.id} className="flex justify-between py-2">
                <span>{t.provider}: {t.status}</span>
                <span>{formatPaise(t.amount)}</span>
              </li>
            ))}
          </ul>
        </section>
      </main>
    </>
  );
}
