import { useEffect, useState } from 'react';
import { Link, Navigate, Route, Routes } from 'react-router-dom';
import { LoginPage, type WorkspaceSession } from './LoginPage';
import { MemberHome } from './MemberHome';
import './workspace.css';

export function App() {
  const [session, setSession] = useState<WorkspaceSession | null>(null);

  useEffect(() => {
    if (!session) return;
    const timer = window.setTimeout(() => setSession(null), Math.max(0, session.expiresAt - Date.now()));
    return () => window.clearTimeout(timer);
  }, [session]);

  return (
    <Routes>
      <Route path="/login" element={session ? <Navigate to="/" replace /> : <LoginPage onSignIn={setSession} />} />
      <Route path="/" element={session ? <MemberHome user={session.user} onLeave={() => setSession(null)} /> : <Navigate to="/login" replace />} />
      <Route path="*" element={<main className="workspace-content"><h1>Page not found</h1><Link to="/">Back to FinFlow</Link></main>} />
    </Routes>
  );
}
