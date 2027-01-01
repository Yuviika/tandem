import { Suspense } from "react";
import DocumentEditor from "./document-editor";

type PageProps = {
  params: Promise<{ documentId: string }>;
};

export default function DocumentPage({ params }: PageProps) {
  return (
    <Suspense
      fallback={
        <main className="min-h-screen bg-[#f4f0e8] p-8 text-[#17221d]">
          Opening your document…
        </main>
      }
    >
      <DocumentContent params={params} />
    </Suspense>
  );
}

async function DocumentContent({ params }: PageProps) {
  const { documentId } = await params;
  return <DocumentEditor documentId={documentId} />;
}