import { useId, type FormEvent } from 'react';

export function MfaCodeForm({ onCode, pending, error, action, focusCode }: {
  onCode: (code: string) => void;
  pending: boolean;
  error: string;
  action: string;
  focusCode?: boolean;
}) {
  const errorId = useId();

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const code = new FormData(form).get('code');
    if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code)) return;
    form.reset();
    onCode(code);
  }

  return (
    <form className="workspace-form" onSubmit={submit}>
      <label>
        Authenticator code
        <input name="code" type="text" inputMode="numeric" autoComplete="one-time-code" required
          pattern="[0-9]{6}" maxLength={6} title="Enter exactly six digits" autoFocus={focusCode}
          aria-describedby={error ? errorId : undefined} />
      </label>
      {error && <p id={errorId} className="workspace-error" role="alert">{error}</p>}
      <button className="workspace-primary" type="submit" disabled={pending}>{pending ? 'Checking code…' : action}</button>
    </form>
  );
}
