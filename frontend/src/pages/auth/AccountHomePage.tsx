import { useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { MemberHome } from '../../MemberHome';

export function AccountHomePage() {
  const { state, logout } = useAuth();
  const [loggingOut, setLoggingOut] = useState(false);

  if (state.kind !== 'signed-in') return null;

  async function handleLogoutAllDevices() {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await logout();
    } finally {
      setLoggingOut(false);
    }
  }

  return <MemberHome user={state.session.user} onLeave={handleLogoutAllDevices} leaving={loggingOut} />;
}
