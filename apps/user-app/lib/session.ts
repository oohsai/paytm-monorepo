import { getServerSession } from "next-auth";
import { redirect } from "next/navigation";
import { authOptions } from "./auth";

export async function requireUserId() {
  const session = await getServerSession(authOptions);
  if (!session?.user.id) redirect("/signin");
  return Number(session.user.id);
}
