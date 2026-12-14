"use client";

import { useActionState } from "react";
import type { FormState } from "../app/actions";

type Field = { name: string; label: string; type?: string; required?: boolean };

export function ActionForm({
  title,
  action,
  fields,
  submit,
}: {
  title: string;
  action: (state: FormState, form: FormData) => Promise<FormState>;
  fields: Field[];
  submit: string;
}) {
  const [state, formAction, pending] = useActionState(action, {});
  return (
    <form action={formAction} className="space-y-3 rounded-lg border p-4">
      <h2 className="font-semibold">{title}</h2>
      {fields.map((field) => (
        <label key={field.name} className="block text-sm">
          {field.label}
          <input
            name={field.name}
            type={field.type ?? "text"}
            required={field.required ?? true}
            className="mt-1 block w-full rounded border px-3 py-2"
          />
        </label>
      ))}
      <button
        disabled={pending}
        className="rounded-lg bg-gray-800 px-5 py-2 text-sm text-white disabled:opacity-50"
      >
        {submit}
      </button>
      {state.error && <p role="alert" className="text-sm text-red-700">{state.error}</p>}
      {state.ok && <p role="status" className="text-sm text-green-700">{state.ok}</p>}
    </form>
  );
}
