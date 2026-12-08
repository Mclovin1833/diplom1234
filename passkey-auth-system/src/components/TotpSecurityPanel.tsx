import { useCallback, useEffect, useState, type FormEvent } from 'react';

import { ApiError } from '../api/client';
import {
  confirmTotpEnrollment,
  disableTotp,
  getTotpStatus,
  regenerateRecoveryCodes,
  startTotpEnrollment,
  type TotpEnrollment,
  type TotpStatus,
} from '../api/totp';

import { Badge } from './Badge';
import { Button } from './Button';
import { Card } from './Card';
import { Notice } from './Notice';
import { PasswordField } from './PasswordField';
import { TextField } from './TextField';

const dateTimeFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

type SetupMode = 'idle' | 'password' | 'pending' | 'regenerate' | 'disable';

function formatDateTime(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? value : dateTimeFormatter.format(date);
}

function isSixDigitCode(value: string): boolean {
  return /^\d{6}$/.test(value.trim());
}

export function TotpSecurityPanel({
  hasPassword,
}: {
  hasPassword: boolean;
}) {
  const [status, setStatus] = useState<TotpStatus | null>(null);
  const [loadState, setLoadState] = useState<
    'loading' | 'ready' | 'error'
  >('loading');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [mode, setMode] = useState<SetupMode>('idle');
  const [currentPassword, setCurrentPassword] = useState('');
  const [code, setCode] = useState('');
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [setupKeyCopied, setSetupKeyCopied] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadStatus = useCallback(async () => {
    setLoadState('loading');
    setError('');

    try {
      const nextStatus = await getTotpStatus();
      setStatus(nextStatus);
      setLoadState('ready');
    } catch (loadError) {
      setLoadState('error');
      setError(
        loadError instanceof ApiError
          ? loadError.message
          : 'Two-factor authentication status could not be read.',
      );
    }
  }, []);

  useEffect(() => {
    if (hasPassword) {
      void loadStatus();
    }
  }, [hasPassword, loadStatus]);

  function resetForms() {
    setMode('idle');
    setCurrentPassword('');
    setCode('');
    setError('');
  }

  function startSetup() {
    resetForms();
    setMessage('');
    setSetupKeyCopied(false);
    setMode('password');
  }

  async function copySetupKey() {
    if (enrollment === null) {
      return;
    }

    try {
      await navigator.clipboard.writeText(enrollment.secret);
      setSetupKeyCopied(true);
      setError('');
    } catch {
      setError('The setup key could not be copied. Select it and copy it manually.');
    }
  }

  async function handleEnroll(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (busy) {
      return;
    }

    if (currentPassword.length === 0) {
      setError('Enter your current password to start setup.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      const nextEnrollment = await startTotpEnrollment(currentPassword);
      setEnrollment(nextEnrollment);
      setSetupKeyCopied(false);
      setCurrentPassword('');
      setCode('');
      setMode('pending');
    } catch (enrollError) {
      setError(
        enrollError instanceof ApiError
          ? enrollError.message
          : 'Two-factor enrollment could not be started. Try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (busy) {
      return;
    }

    if (!isSixDigitCode(code)) {
      setError('Enter the six-digit code from your authenticator app.');
      return;
    }

    setBusy(true);
    setError('');

    try {
      const result = await confirmTotpEnrollment(code.trim());
      setStatus({
        enabled: true,
        pending: false,
        confirmedAt: result.enabledAt,
        pendingExpiresAt: null,
        recoveryCodesRemaining: result.recoveryCodes.length,
      });
      setRecoveryCodes(result.recoveryCodes);
      setEnrollment(null);
      setCode('');
      setMode('idle');
      setMessage(
        'Two-factor authentication is enabled. Password sign-in now requires a code.',
      );
    } catch (confirmError) {
      setError(
        confirmError instanceof ApiError
          ? confirmError.message
          : 'Your verification code could not be confirmed. Try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleRegenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (busy) {
      return;
    }

    if (!isSixDigitCode(code)) {
      setError('Enter the current six-digit code from your authenticator app.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      const nextCodes = await regenerateRecoveryCodes(
        currentPassword,
        code.trim(),
      );

      setRecoveryCodes(nextCodes);
      setStatus((current) =>
        current === null
          ? current
          : {
              ...current,
              recoveryCodesRemaining: nextCodes.length,
            },
      );
      setCurrentPassword('');
      setCode('');
      setMode('idle');
      setMessage('Recovery codes regenerated. The previous codes no longer work.');
    } catch (regenerateError) {
      setError(
        regenerateError instanceof ApiError
          ? regenerateError.message
          : 'Recovery codes could not be regenerated. Try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleDisable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (busy) {
      return;
    }

    if (!isSixDigitCode(code)) {
      setError('Enter the current six-digit code from your authenticator app.');
      return;
    }

    if (
      !window.confirm(
        'Disable two-factor authentication? Password sign-in will no longer require an authenticator code.',
      )
    ) {
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      await disableTotp(currentPassword, code.trim());
      setStatus({
        enabled: false,
        pending: false,
        confirmedAt: null,
        pendingExpiresAt: null,
        recoveryCodesRemaining: 0,
      });
      setRecoveryCodes(null);
      setCurrentPassword('');
      setCode('');
      setMode('idle');
      setMessage('Two-factor authentication is disabled.');
    } catch (disableError) {
      setError(
        disableError instanceof ApiError
          ? disableError.message
          : 'Two-factor authentication could not be disabled. Try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  function managementForm(
    submitLabel: string,
    onSubmit: (event: FormEvent<HTMLFormElement>) => void,
    busyLabel: string,
  ) {
    return (
      <form className="password-security-form" onSubmit={onSubmit}>
        <PasswordField
          id="totp-current-password"
          label="Current password"
          autoComplete="current-password"
          value={currentPassword}
          onChange={(event) => setCurrentPassword(event.target.value)}
          disabled={busy}
          required
        />
        <TextField
          id="totp-management-code"
          label="Authenticator code"
          type="text"
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder="000000"
          hint="Enter the current six-digit code."
          value={code}
          onChange={(event) => setCode(event.target.value)}
          disabled={busy}
          minLength={6}
          maxLength={6}
          pattern="[0-9]{6}"
          required
        />
        <div className="form-actions">
          <Button type="submit" disabled={busy}>
            {busy ? busyLabel : submitLabel}
          </Button>
          <Button
            type="button"
            variant="ghost"
            disabled={busy}
            onClick={resetForms}
          >
            Cancel
          </Button>
        </div>
      </form>
    );
  }

  function renderRecoveryCodes() {
    if (recoveryCodes === null) {
      return null;
    }

    return (
      <div className="recovery-code-panel">
        <Notice title="Save these recovery codes now" tone="warning">
          Each code works once if your authenticator is unavailable. This is the
          only time the full list will be shown.
        </Notice>
        <ul className="recovery-code-list" aria-label="Recovery codes">
          {recoveryCodes.map((recoveryCode) => (
            <li key={recoveryCode}>
              <code>{recoveryCode}</code>
            </li>
          ))}
        </ul>
        <Button
          variant="secondary"
          onClick={() => setRecoveryCodes(null)}
        >
          I saved these codes
        </Button>
      </div>
    );
  }

  const enabled = status?.enabled === true;
  const pending = status?.pending === true;
  const statusBadge =
    !hasPassword
      ? { label: 'Unavailable', tone: 'neutral' as const }
      : loadState === 'loading'
        ? { label: 'Checking', tone: 'neutral' as const }
        : loadState === 'error'
          ? { label: 'Status unavailable', tone: 'warning' as const }
          : enabled
            ? { label: 'Enabled', tone: 'info' as const }
            : { label: 'Disabled', tone: 'warning' as const };

  return (
    <Card
      className="overview-panel overview-panel--security totp-panel"
      ariaLabel="Two-factor authentication"
    >
      <div className="card-heading">
        <div>
          <h2>Two-factor authentication</h2>
          <p className="card-description">
            Enroll an authenticator app as a second step for password sign-in.
          </p>
        </div>
        <Badge tone={statusBadge.tone}>{statusBadge.label}</Badge>
      </div>

      <div className="overview-panel-body" aria-busy={busy}>
        {!hasPassword ? (
          <div className="totp-restricted">
            <p className="card-description">
              This account signs in with a passkey and has no password. The server
              requires a password account to authorize and protect a TOTP secret, so
              authenticator enrollment is not available for this account type.
            </p>
            <div className="totp-guidance">
              <strong>Supported workflow</strong>
              <ol>
                <li>Sign in with a Password or Password + TOTP account.</li>
                <li>Return here and choose Enable two-factor authentication.</li>
                <li>
                  Scan the server-generated QR code, then confirm the six-digit code.
                </li>
              </ol>
            </div>
            <p className="field-hint">
              No TOTP secret or QR code is created for a passkey-only account. Passkey
              sign-in remains available and is not replaced by this setting.
            </p>
            <div className="form-actions totp-action-row">
              <a className="button button--secondary" href="#/login">
                <span>Sign in with a password account</span>
              </a>
              <a className="button button--ghost" href="#/register">
                <span>Create a password account</span>
              </a>
            </div>
          </div>
        ) : loadState === 'loading' ? (
          <p className="card-description">
            Loading two-factor authentication status…
          </p>
        ) : loadState === 'error' ? (
          <>
            <Notice title="Status unavailable" tone="warning">
              {error}
            </Notice>
            <Button variant="secondary" onClick={() => void loadStatus()}>
              Try again
            </Button>
          </>
        ) : (
          <>
            {message !== '' && (
              <Notice title="Two-factor authentication">{message}</Notice>
            )}
            {error !== '' && (
              <Notice title="Two-factor authentication" tone="warning">
                {error}
              </Notice>
            )}

            {renderRecoveryCodes()}

            {mode === 'pending' && enrollment !== null ? (
              <>
                <p className="card-description">
                  Scan this QR code with your authenticator app, or enter the
                  setup key manually. Then enter the current six-digit code to
                  confirm.
                </p>
                <img
                  className="totp-qr-code"
                  src={enrollment.qrCodeDataUrl}
                  alt="QR code for authenticator setup"
                  width={280}
                  height={280}
                />
                <div className="totp-manual-key">
                  <span>Manual setup key</span>
                  <code>{enrollment.secret}</code>
                  <button
                    type="button"
                    className="button button--ghost totp-copy-key"
                    onClick={() => void copySetupKey()}
                  >
                    <span>{setupKeyCopied ? 'Setup key copied' : 'Copy setup key'}</span>
                  </button>
                  <p className="field-hint">
                    This key is shown only during this setup.
                  </p>
                </div>
                <form className="password-security-form" onSubmit={handleConfirm}>
                  <TextField
                    id="totp-confirm-code"
                    label="Verification code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="000000"
                    value={code}
                    onChange={(event) => setCode(event.target.value)}
                    disabled={busy}
                    minLength={6}
                    maxLength={6}
                    pattern="[0-9]{6}"
                    required
                  />
                  <div className="form-actions">
                    <Button type="submit" disabled={busy}>
                      {busy ? 'Confirming…' : 'Enable two-factor'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => {
                        setEnrollment(null);
                        setSetupKeyCopied(false);
                        setCode('');
                        resetForms();
                      }}
                    >
                      Cancel setup
                    </Button>
                  </div>
                </form>
              </>
            ) : mode === 'password' ? (
              <>
                <p className="card-description">
                  Confirm your password to generate a new authenticator secret.
                </p>
                <form className="password-security-form" onSubmit={handleEnroll}>
                  <PasswordField
                    id="totp-enroll-password"
                    label="Current password"
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(event) => setCurrentPassword(event.target.value)}
                    disabled={busy}
                    required
                  />
                  <div className="form-actions">
                    <Button type="submit" disabled={busy}>
                      {busy ? 'Preparing setup…' : 'Continue'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      disabled={busy}
                      onClick={resetForms}
                    >
                      Cancel
                    </Button>
                  </div>
                </form>
              </>
            ) : mode === 'regenerate' ? (
              <>
                <p className="card-description">
                  Verify your password and authenticator code to replace all
                  recovery codes.
                </p>
                {managementForm(
                  'Regenerate codes',
                  handleRegenerate,
                  'Regenerating…',
                )}
              </>
            ) : mode === 'disable' ? (
              <>
                <Notice title="Disabling weakens password security" tone="warning">
                  Password sign-in will return to a single factor. Verify your
                  password and current authenticator code to continue.
                </Notice>
                {managementForm(
                  'Disable two-factor',
                  handleDisable,
                  'Disabling…',
                )}
              </>
            ) : enabled ? (
              <>
                <dl className="session-details totp-status-details">
                  <div>
                    <dt>Status</dt>
                    <dd>Enabled</dd>
                  </div>
                  {status?.confirmedAt !== null &&
                    status?.confirmedAt !== undefined && (
                      <div>
                        <dt>Enabled</dt>
                        <dd>
                          <time dateTime={status.confirmedAt}>
                            {formatDateTime(status.confirmedAt)}
                          </time>
                        </dd>
                      </div>
                    )}
                  <div>
                    <dt>Recovery codes left</dt>
                    <dd>{status?.recoveryCodesRemaining ?? 0}</dd>
                  </div>
                </dl>
                <p className="card-description">
                  Password sign-in requires both your password and a current
                  authenticator code.
                </p>
                <div className="form-actions totp-action-row">
                  <Button
                    variant="secondary"
                    onClick={() => {
                      setMode('regenerate');
                      setCurrentPassword('');
                      setCode('');
                      setError('');
                      setMessage('');
                    }}
                  >
                    Regenerate recovery codes
                  </Button>
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setMode('disable');
                      setCurrentPassword('');
                      setCode('');
                      setError('');
                      setMessage('');
                    }}
                  >
                    Disable two-factor
                  </Button>
                </div>
              </>
            ) : pending ? (
              <>
                <Notice title="Enrollment awaiting confirmation" tone="warning">
                  A previous setup was started but not confirmed. Start a new
                  setup to receive a fresh QR code and setup key.
                </Notice>
                <Button onClick={startSetup}>Start new setup</Button>
              </>
            ) : (
              <>
                <p className="card-description">
                  Require a time-based one-time code from an authenticator app in
                  addition to your password when signing in.
                </p>
                <Button onClick={startSetup}>Enable two-factor authentication</Button>
              </>
            )}
          </>
        )}
      </div>
    </Card>
  );
}
