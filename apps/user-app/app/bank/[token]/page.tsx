import db from "@repo/db/client";
import { notFound } from "next/navigation";
import { formatPaise } from "../../../lib/money";
import { requireUserId } from "../../../lib/session";
import { answerAsBank } from "../../actions";

export default async function MockBank({ params }: { params: Promise<{ token: string }> }) {
  if (process.env.MOCK_BANK !== "true") notFound();
  const userId = await requireUserId();
  const { token } = await params;
  const payment = await db.onRampTransaction.findFirst({
    where: { token, userId, status: "Processing" },
  });
  if (!payment) notFound();

  return (
    <main className="mx-auto max-w-sm space-y-4 p-4">
      <h1 className="text-xl font-semibold">Mock bank</h1>
      <p>Pay {formatPaise(payment.amount)}?</p>
      <form className="flex gap-2">
        <button formAction={answerAsBank.bind(null, token, "Success")} className="rounded bg-gray-800 px-4 py-2 text-white">
          Approve
        </button>
        <button formAction={answerAsBank.bind(null, token, "Failure")} className="rounded border px-4 py-2">
          Decline
        </button>
      </form>
    </main>
  );
}
