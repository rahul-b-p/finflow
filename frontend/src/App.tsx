import { Link, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { LoginPage } from './pages/auth/LoginPage';
import { GoogleCallbackPage } from './pages/auth/GoogleCallbackPage';
import { ProtectedRoute } from './components/guards/ProtectedRoute';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AccountHomePage } from './pages/auth/AccountHomePage';
import { RegisterPage } from './pages/auth/RegisterPage';
import { MfaChallengePage } from './pages/auth/MfaChallengePage';
import { MfaSetupPage } from './pages/auth/MfaSetupPage';
import { PasswordResetPage } from './pages/auth/PasswordResetPage';
import { EffectiveAccessProvider, RBAC } from './context/EffectiveAccessContext';
import { PrivilegeRoute } from './components/guards/PrivilegeRoute';
import { MemberAccessLayout, memberAccessPath } from './MemberHome';
import { MemberAccessPage } from './pages/rbac/MemberAccessPage';
import { PrivilegeRequestPage } from './pages/rbac/PrivilegeRequestPage';
import { AccessControlPage } from './pages/rbac/AccessControlPage';
import { AccessReviewPage } from './pages/rbac/AccessReviewPage';
import { AssignRolePage } from './pages/rbac/AssignRolePage';
import { DefaultPrivilegesPage } from './pages/rbac/DefaultPrivilegesPage';
import { OperationsOverviewPage } from './pages/admin/OperationsOverviewPage';
import { PeoplePage } from './pages/admin/PeoplePage';
import { AccountDetailsPage } from './pages/admin/AccountDetailsPage';
import { DeleteAccountPage } from './pages/admin/DeleteAccountPage';
import { RegistrationReviewPage } from './pages/admin/RegistrationReviewPage';
import { AuditTrailPage } from './pages/admin/AuditTrailPage';
import { ConfigurationPage } from './pages/admin/ConfigurationPage';
import { RevisionHistoryPage } from './pages/admin/RevisionHistoryPage';
import { RequiredEnrollmentPage } from './pages/auth/RequiredEnrollmentPage';
import { AdminWorkspaceLayout, accessControlNavItem, accountRead, auditRead, auditTrailNavItem, configRead, configurationNavItem, operationsOverviewNavItem, peopleNavItem, registrationRead } from './WorkspaceLayout';
import './workspace.css';

export function App() {
  return <AuthProvider><AppRoutes /></AuthProvider>;
}

function AppRoutes() {
  const { state } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> :
        state.kind === 'enrollment' ? <Navigate to="/mfa/enroll" replace /> :
        state.kind === 'challenge' || state.kind === 'challenge-ended' ? <Navigate to="/mfa" replace /> : <LoginPage />} />
      <Route path="/oauth2/google/callback" element={<GoogleCallbackPage />} />
      <Route path="/mfa" element={<MfaChallengePage />} />
      <Route path="/mfa/enroll" element={<RequiredEnrollmentPage />} />
      <Route path="/register" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> : <RegisterPage />} />
      <Route path="/password-reset" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> : <PasswordResetPage />} />
      <Route element={<ProtectedRoute />}>
        <Route path="/account/mfa" element={<MfaSetupPage />} />
        <Route element={<EffectiveAccessProvider><Outlet /></EffectiveAccessProvider>}>
          <Route path="/" element={<AccountHomePage />} />
          <Route element={<AdminWorkspaceLayout />}>
            <Route element={<PrivilegeRoute required={registrationRead} />}>
              <Route path={operationsOverviewNavItem.to} element={<OperationsOverviewPage />} />
              <Route path={`${peopleNavItem.to}/registrations/:registrationRef`} element={<RegistrationReviewPage />} />
            </Route>
            <Route element={<PrivilegeRoute required={[registrationRead, accountRead]} />}>
              <Route path={peopleNavItem.to} element={<PeoplePage />} />
            </Route>
            <Route element={<PrivilegeRoute required={accountRead} />}>
              <Route path={`${peopleNavItem.to}/:accountRef`} element={<AccountDetailsPage />} />
              <Route element={<PrivilegeRoute required="ADMIN:ACCOUNT_DELETE" />}>
                <Route path={`${peopleNavItem.to}/:accountRef/delete`} element={<DeleteAccountPage />} />
              </Route>
            </Route>
            <Route element={<PrivilegeRoute required={[RBAC.requestReview, RBAC.roleRead, RBAC.defaultsWrite, RBAC.roleWrite]} />}>
              <Route path={accessControlNavItem.to} element={<AccessControlPage />} />
            </Route>
            <Route element={<PrivilegeRoute required={RBAC.requestReview} />}>
              <Route path={`${accessControlNavItem.to}/requests/:requestRef`} element={<AccessReviewPage />} />
            </Route>
            <Route element={<PrivilegeRoute required={RBAC.defaultsWrite} />}>
              <Route path={`${accessControlNavItem.to}/defaults`} element={<DefaultPrivilegesPage />} />
            </Route>
            <Route element={<PrivilegeRoute required={RBAC.roleWrite} />}>
              <Route path={`${accessControlNavItem.to}/assign-role`} element={<AssignRolePage />} />
            </Route>
            <Route element={<PrivilegeRoute required={auditRead} />}>
              <Route path={auditTrailNavItem.to} element={<AuditTrailPage />} />
              <Route path={`${auditTrailNavItem.to}/:revisionRef`} element={<RevisionHistoryPage />} />
            </Route>
            <Route element={<PrivilegeRoute required={configRead} />}>
              <Route path={configurationNavItem.to} element={<ConfigurationPage />} />
            </Route>
          </Route>
          <Route element={<MemberAccessLayout />}>
            <Route element={<PrivilegeRoute required={RBAC.featureRead} />}>
              <Route path={memberAccessPath} element={<MemberAccessPage />} />
              <Route element={<PrivilegeRoute required={RBAC.requestCreate} />}>
                <Route path={`${memberAccessPath}/request/:privilege`} element={<PrivilegeRequestPage />} />
              </Route>
            </Route>
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<main className="workspace-content"><h1>Page not found</h1><Link to="/">Back to FinFlow</Link></main>} />
    </Routes>
  );
}
