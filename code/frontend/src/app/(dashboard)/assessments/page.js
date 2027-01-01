import { Suspense } from "react";
import AssessmentsView from "@/components/assessments/AssessmentsView";

export const metadata = {
  title: "Assessments",
};

export default function AssessmentsPage() {
  return (
    <Suspense fallback={null}>
      <AssessmentsView />
    </Suspense>
  );
}
