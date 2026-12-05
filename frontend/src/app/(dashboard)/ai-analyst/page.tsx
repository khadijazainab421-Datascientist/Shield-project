import type { Metadata } from "next";
import { ComingSoon } from "@/components/ui/states";
import { PageHeader } from "@/components/ui/page-header";

export const metadata: Metadata = { title: "AI Security Analyst" };

export default function AiAnalystPage() {
  return (
    <>
      <PageHeader
        title="AI Security Analyst"
        description="Plain-language explanations and remediation guidance for findings."
      />
      <ComingSoon
        title="The AI analyst is not available yet"
        description="It needs findings to explain. There are none, and no assistant is connected, so this page has no answers, summaries or scores."
        planned={[
          "Explain a finding in plain language",
          "Remediation guidance",
          "Questions about your asset register",
          "Weekly summary",
        ]}
      />
    </>
  );
}
