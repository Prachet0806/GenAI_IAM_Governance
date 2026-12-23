import { CertificationItem } from "@/components/governance-pages";
export default async function CertificationItemPage({ params }: { params: Promise<{ itemId: string }> }) {
  const { itemId } = await params;
  return <CertificationItem itemId={itemId} />;
}
