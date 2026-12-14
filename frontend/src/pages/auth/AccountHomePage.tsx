import { useAuth } from '../../context/AuthContext';
import { MemberHome } from '../../MemberHome';

export function AccountHomePage() {
  const { state, clear } = useAuth();
  if (state.kind !== 'signed-in') return null;
  return <MemberHome user={state.session.user} onLeave={clear} />;
}
