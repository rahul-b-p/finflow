import { Link, Navigate, Route, Routes } from 'react-router-dom';
import { LoginPage } from './pages/auth/LoginPage';
import { GoogleCallbackPage } from './pages/auth/GoogleCallbackPage';
import { ProtectedRoute } from './components/guards/ProtectedRoute';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AccountHomePage } from './pages/auth/AccountHomePage';
import { RegisterPage } from './pages/auth/RegisterPage';
import { MfaChallengePage } from './pages/auth/MfaChallengePage';
import { MfaSetupPage } from './pages/auth/MfaSetupPage';
import { PasswordResetPage } from './pages/auth/PasswordResetPage';
import './workspace.css';

export function App() {
  return <AuthProvider><AppRoutes /></AuthProvider>;
}

function AppRoutes() {
  const { state } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> :
        state.kind === 'challenge' || state.kind === 'challenge-ended' ? <Navigate to="/mfa" replace /> : <LoginPage />} />
      <Route path="/oauth2/google/callback" element={<GoogleCallbackPage />} />
      <Route path="/mfa" element={<MfaChallengePage />} />
      <Route path="/register" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> : <RegisterPage />} />
      <Route path="/password-reset" element={state.kind === 'signed-in' ? <Navigate to="/" replace /> : <PasswordResetPage />} />
      <Route element={<ProtectedRoute />}>
        <Route path="/" element={<AccountHomePage />} />
        <Route path="/account/mfa" element={<MfaSetupPage />} />
      </Route>
      <Route path="*" element={<main className="workspace-content"><h1>Page not found</h1><Link to="/">Back to FinFlow</Link></main>} />
    </Routes>
  );
}
