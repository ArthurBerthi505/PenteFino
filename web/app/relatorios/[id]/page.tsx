import { notFound } from "next/navigation";

import { Report } from "@/components/report";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^\d{1,12}$/.test(id)) notFound();
  return <Report id={id} />;
}
