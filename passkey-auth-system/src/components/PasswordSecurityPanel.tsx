import { useState, type FormEvent } from 'react';

import { ApiError } from '../api/client';
import { changePassword } from '../api/password';

import { Button } from './Button';
import { Card } from './Card';
import { Notice } from './Notice';
import { PasswordField } from './PasswordField';

export function PasswordSecurityPanel({
  hasPassword,
  onPasswordChanged,
}: {
  hasPassword: boolean;
  onPasswordChanged: () => void;
}) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [phase, setPhase] = useState<'idle' | 'submitting' | 'success' | 'error'>('idle');
  const [message, setMessage] = useState('');

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (phase === 'submitting') {
      return;
    }

    setMessage('');

    if (newPassword !== confirmPassword) {
      setPhase('error');
      setMessage('New passwords do not match.');
      return;
    }

    setPhase('submitting');

    try {
      const revokedSessions = await changePassword(currentPassword, newPassword);
      setPhase('success');
      setMessage(
        revokedSessions === 0
          ? 'Password changed. No other sessions were active.'
          : `Password changed. ${revokedSessions} other session${revokedSessions === 1 ? ' was' : 's were'} signed out.`,
      );
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onPasswordChanged();
    } catch (error) {
      setPhase('error');
      setMessage(
        error instanceof ApiError
          ? error.message
          : 'The password could not be changed. Try again.',
      );
    }
  }

  return (
    <Card className="overview-panel overview-panel--security" ariaLabel="Password security">
      <div className="card-heading">
        <div>
          <h2>Password</h2>
          <p className="card-description">
            Changing your password signs out your other active sessions.
          </p>
        </div>
      </div>
      <div className="overview-panel-body">
        {!hasPassword ? (
          <p className="card-description">
            This account signs in with a passkey. Password sign-in is not enabled for this
            account.
          </p>
        ) : (
          <>
            {message !== '' && (
              <Notice
                title={phase === 'success' ? 'Password changed' : 'Password change failed'}
                tone={phase === 'error' ? 'warning' : 'success'}
              >
                {message}
              </Notice>
            )}
            <form className="password-security-form" onSubmit={handleSubmit}>
              <PasswordField
                id="current-password"
                label="Current password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
                disabled={phase === 'submitting'}
                required
              />
              <PasswordField
                id="new-password"
                label="New password"
                autoComplete="new-password"
                hint="Use 12 to 128 characters."
                minLength={12}
                maxLength={128}
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                disabled={phase === 'submitting'}
                required
              />
              <PasswordField
                id="confirm-new-password"
                label="Confirm new password"
                autoComplete="new-password"
                minLength={12}
                maxLength={128}
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                disabled={phase === 'submitting'}
                required
              />
              <div className="form-actions">
                <Button type="submit" disabled={phase === 'submitting'}>
                  {phase === 'submitting' ? 'Changing password…' : 'Change password'}
                </Button>
              </div>
            </form>
          </>
        )}
      </div>
    </Card>
  );
}
