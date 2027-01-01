"use client";

import { useEffect, useRef, useState } from "react";
import { EditorContent, useEditor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";

const apiUrl =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000";

type DocumentData = {
  id: string;
  title: string;
  content: string;
};

function parseContent(content: string) {
  try {
    return JSON.parse(content);
  } catch {
    return { type: "doc", content: [{ type: "paragraph" }] };
  }
}

export default function DocumentEditor({
  documentId
}: {
  documentId: string;
}) {
  const [document, setDocument] = useState<DocumentData | null>(null);
  const [title, setTitle] = useState("");
  const [status, setStatus] = useState("Loading…");
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const editor = useEditor({
    extensions: [StarterKit],
    content: { type: "doc", content: [{ type: "paragraph" }] },
    immediatelyRender: false,
    onUpdate({ editor: updatedEditor }) {
      if (saveTimer.current) clearTimeout(saveTimer.current);
      setStatus("Saving…");

      saveTimer.current = setTimeout(() => {
        void saveDocument({
          content: JSON.stringify(updatedEditor.getJSON())
        });
      }, 800);
    }
  });

  async function saveDocument(changes: { title?: string; content?: string }) {
    const response = await fetch(`${apiUrl}/api/v1/documents/${documentId}`, {
      method: "PATCH",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(changes)
    });

    if (response.status === 401) {
      window.location.href = "/login";
      return;
    }

    if (!response.ok) {
      setStatus("Save failed");
      return;
    }

    setStatus("Saved");
  }

  useEffect(() => {
    async function load() {
      const response = await fetch(
        `${apiUrl}/api/v1/documents/${documentId}`,
        { credentials: "include" }
      );

      if (response.status === 401) {
        window.location.href = "/login";
        return;
      }

      const result = await response.json();

      if (!response.ok) {
        setStatus(result.error ?? "Could not load document");
        return;
      }

      setDocument(result.document);
      setTitle(result.document.title);
      editor?.commands.setContent(parseContent(result.document.content));
      setStatus("Saved");
    }

    void load();
  }, [documentId, editor]);

  async function createCheckpoint() {
    const response = await fetch(
      `${apiUrl}/api/v1/documents/${documentId}/versions`,
      {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: "Manual checkpoint" })
      }
    );

    setStatus(response.ok ? "Checkpoint created" : "Could not create checkpoint");
  }

  function saveTitle() {
    const nextTitle = title.trim() || "Untitled document";
    setTitle(nextTitle);
    void saveDocument({ title: nextTitle });
  }

  if (!document || !editor) {
    return (
      <main className="min-h-screen bg-[#f4f0e8] p-8 text-[#17221d]">
        {status}
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-[#f4f0e8] px-5 py-6 text-[#17221d]">
      <header className="mx-auto flex max-w-4xl items-center justify-between border-b border-[#17221d]/20 pb-4">
        <a className="font-semibold text-[#e15c3d]" href="/documents">
          ← Documents
        </a>
        <div className="flex items-center gap-4">
          <span className="text-xs text-[#17221d]/60">{status}</span>
          <button
            className="border border-[#17221d]/25 px-3 py-2 text-sm hover:bg-white"
            onClick={() => void createCheckpoint()}
          >
            Save checkpoint
          </button>
        </div>
      </header>

      <article className="mx-auto mt-10 max-w-3xl bg-white px-8 py-10 shadow-sm sm:px-14">
        <input
          className="w-full border-0 border-b border-transparent bg-transparent pb-3 text-3xl font-bold outline-none focus:border-[#e15c3d]"
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          onBlur={saveTitle}
          aria-label="Document title"
        />

        <div className="mt-8 flex gap-2 border-b border-[#17221d]/10 pb-3">
          <button
            className="border px-3 py-1 text-sm font-semibold"
            onClick={() => editor.chain().focus().toggleBold().run()}
          >
            Bold
          </button>
          <button
            className="border px-3 py-1 text-sm italic"
            onClick={() => editor.chain().focus().toggleItalic().run()}
          >
            Italic
          </button>
          <button
            className="border px-3 py-1 text-sm"
            onClick={() => editor.chain().focus().toggleBulletList().run()}
          >
            Bullet list
          </button>
        </div>

        <EditorContent
          editor={editor}
          className="tandem-editor mt-6 min-h-[55vh] outline-none"
        />
      </article>
    </main>
  );
}