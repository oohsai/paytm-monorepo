import Link from "next/link";
import { ActionForm } from "../../components/action-form";
import { signUp } from "../actions";

export default function SignUp() {
  return (
    <main className="mx-auto max-w-sm space-y-4 p-4">
      <ActionForm
        title="Create account"
        action={signUp}
        submit="Sign up"
        fields={[
          { name: "name", label: "Name (optional)", required: false },
          { name: "phone", label: "Phone number", type: "tel" },
          { name: "password", label: "Password", type: "password" },
        ]}
      />
      <Link href="/signin" className="text-sm underline">I have an account</Link>
    </main>
  );
}
