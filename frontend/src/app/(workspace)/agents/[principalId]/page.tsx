import { RuntimeSummary } from "@/components/governance-pages";
import { AgentWorkspace } from "@/components/workspace-pages";
export default async function AgentDetailPage({ params }: { params: Promise<{ principalId: string }> }) {
  const { principalId } = await params;
  return <><AgentWorkspace principalId={principalId} /><RuntimeSummary principalId={principalId} /></>;
}
