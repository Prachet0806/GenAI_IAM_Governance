import { BlueprintWorkspace } from "@/components/workspace-pages";
export default async function BlueprintDetailPage({ params }: { params: Promise<{ blueprintId: string }> }) {
  const { blueprintId } = await params;
  return <BlueprintWorkspace blueprintId={blueprintId} />;
}
