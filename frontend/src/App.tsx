import { Link, Route, Routes, useLocation } from "react-router-dom";
import Layout from "./components/Layout";
import AssessmentsPage from "./pages/AssessmentsPage";
import AssessmentDetailPage from "./pages/AssessmentDetailPage";
import AuditPage from "./pages/AuditPage";
import DashboardPage from "./pages/DashboardPage";
import FindingsPage from "./pages/FindingsPage";
import SystemPage from "./pages/SystemPage";
import TargetsPage from "./pages/TargetsPage";

function NotFound() {
  const location = useLocation();
  return (
    <div className="card card-pad mx-auto max-w-lg text-center">
      <div className="label">404</div>
      <h1 className="mt-1 text-xl font-semibold text-white">Page not found</h1>
      <p className="mt-2 text-sm text-slate-400">
        No route matches <code className="chip">{location.pathname}</code>.
      </p>
      <Link to="/" className="btn-primary mt-5">
        Back to overview
      </Link>
    </div>
  );
}

export default function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/targets" element={<TargetsPage />} />
        <Route path="/assessments" element={<AssessmentsPage />} />
        <Route path="/assessments/:id" element={<AssessmentDetailPage />} />
        <Route path="/findings" element={<FindingsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/system" element={<SystemPage />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Layout>
  );
}
