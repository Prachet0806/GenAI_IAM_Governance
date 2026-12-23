import { AccessPathExplorer } from "@/components/governance-pages";
export default async function AccessPathsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { template, subject } = await searchParams;
  return <AccessPathExplorer template={String(template ?? "E1")} subject={String(subject ?? "")} key={`${template}:${subject}`}/>;
}
