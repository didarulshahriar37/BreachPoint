import AssessmentDetailView from "@/components/assessments/AssessmentDetailView";

export const metadata = {
  title: "Assessment Details",
};

export default async function AssessmentDetailPage({ params }) {
  const { id } = await params;
  return <AssessmentDetailView scanId={id} />;
}
