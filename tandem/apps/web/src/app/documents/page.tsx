"use client";

import { useEffect, useState } from "react";

const apiUrl =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000";

type Workspace = {
  id: string;
  name: string;
};

type DocumentSummary = {
  id: string;
  title: string;
  updatedAt: string;
};

export default function DocumentsPage() {
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [documents, setDocuments] = useState<DocumentSummary[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(true);

  async function loadDocuments() {
    setBusy(true);
    setError("");

    try {
      const workspaceResponse = await fetch(`${apiUrl}/api/v1/workspaces`, {
        credentials: "include"
      });

      if (workspaceResponse.status === 401) {
        window.location.href = "/login";
        return;
      }

      const workspaceResult = await workspaceResponse.json();
      const firstWorkspace = workspaceResult.workspaces?.[0];

      if (!firstWorkspace) {
        setError("You don’t have a workspace yet. Create one from the API first.");
        return;
      }

      setWorkspace(firstWorkspace);

      const documentsResponse = await fetch(
        `${apiUrl}/api/v1/workspaces/${firstWorkspace.id}/documents`,
        { credentials: "include" }
      );
      const documentsResult = await documentsResponse.json();

      if (!documentsResponse.ok) {
        setError(documentsResult.error ?? "Could not load documents.");
        return;
      }

      setDocuments(documentsResult.documents);
    } catch {
      setError("Could not reach TANDEM. Check that the API is running.");
    } finally {
      setBusy(false);
    }
  }

  async function createDocument() {
    if (!workspace) return;

    const response = await fetch(
      `${apiUrl}/api/v1/workspaces/${workspace.id}/documents`,
      {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: "Untitled document" })
      }
    );

    const result = await response.json();

    if (!response.ok) {
      setError(result.error ?? "Could not create document.");
      return;
    }

    window.location.href = `/documents/${result.document.id}`;
  }

  useEffect(() => {
    void loadDocuments();
  }, []);

  return (
    <main className="min-h-screen bg-[#f4f0e8] px-6 py-10 text-[#17221d]">
      <section className="mx-auto max-w-3xl">
        <header className="flex items-end justify-between border-b border-[#17221d]/20 pb-5">
          <div>
            <p className="text-sm font-semibold uppercase tracking-[0.2em] text-[#e15c3d]">
              TANDEM
            </p>
            <h1 className="mt-2 text-3xl font-bold">Documents</h1>
            {workspace && (
              <p className="mt-1 text-sm text-[#17221d]/60">
                Workspace: {workspace.name}
              </p>
            )}
          </div>

          <button
            className="bg-[#17221d] px-4 py-2 font-medium text-white disabled:opacity-50"
            disabled={!workspace}
            onClick={() => void createDocument()}
          >
            New document
          </button>
        </header>

        {error && <p className="mt-6 text-sm text-red-700">{error}</p>}
        {busy && <p className="mt-6 text-sm">Loading documents…</p>}

        {!busy && documents.length === 0 && !error && (
          <p className="mt-8 text-[#17221d]/65">
            No documents yet. Create one to start writing.
          </p>
        )}

        <ul className="mt-6 divide-y divide-[#17221d]/15">
          {documents.map((document) => (
            <li key={document.id}>
              <a
                className="block py-4 hover:text-[#e15c3d]"
                href={`/documents/${document.id}`}
              >
                <span className="font-semibold">{document.title}</span>
                <span className="ml-3 text-xs text-[#17221d]/50">
                  Updated {new Date(document.updatedAt).toLocaleString()}
                </span>
              </a>
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}