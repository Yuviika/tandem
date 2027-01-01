"use client";

import { useState, type FormEvent } from "react";

const apiUrl =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);

    try {
      const response = await fetch(`${apiUrl}/api/v1/auth/login`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password })
      });

      const result = await response.json();

      if (!response.ok) {
        setError(result.error ?? "Login failed");
        return;
      }

      window.location.href = "/documents";
    } catch {
      setError("Could not reach TANDEM. Is the API running?");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="min-h-screen bg-[#f4f0e8] px-6 py-16 text-[#17221d]">
      <section className="mx-auto max-w-md border border-[#17221d]/15 bg-white p-8 shadow-sm">
        <p className="text-sm font-semibold uppercase tracking-[0.2em] text-[#e15c3d]">
          TANDEM
        </p>
        <h1 className="mt-5 text-3xl font-bold">Welcome back.</h1>
        <p className="mt-2 text-sm text-[#17221d]/65">
          Sign in to open your workspace.
        </p>

        <form className="mt-8 space-y-4" onSubmit={submit}>
          <label className="block text-sm font-medium">
            Email
            <input
              className="mt-1 w-full border border-[#17221d]/20 px-3 py-2 outline-none focus:border-[#e15c3d]"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>

          <label className="block text-sm font-medium">
            Password
            <input
              className="mt-1 w-full border border-[#17221d]/20 px-3 py-2 outline-none focus:border-[#e15c3d]"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>

          {error && (
            <p className="text-sm text-red-700" role="alert">
              {error}
            </p>
          )}

          <button
            className="w-full bg-[#17221d] px-4 py-3 font-semibold text-white disabled:opacity-50"
            disabled={busy}
            type="submit"
          >
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}