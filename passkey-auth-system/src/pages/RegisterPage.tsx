import { useEffect, useRef, useState, type FormEvent } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import { ApiError } from '../api/client';
import { registerWithPassword } from '../api/password';
import {
  PasskeyApiError,
  requestEnrollmentLink,
  requestRegistrationOptions,
  verifyRegistration,
} from '../api/passkeys';
import { Button } from '../components/Button';
import { Badge } from '../components/Badge';
import { Card } from '../components/Card';
import { Icon } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { PasswordField } from '../components/PasswordField';
import { TextField } from '../components/TextField';

type EnrollmentPhase =
  | 'idle'
  | 'submitting'
  | 'sent'
  | 'preparing'
  | 'registering'
  | 'success'
  | 'error';

type RegistrationMethod = 'password' | 'password_totp' | 'passkey';
type PasswordPhase = 'idle' | 'submitting' | 'success' | 'error';

function consumeEnrollmentLink(): { presented: boolean; token: string | null } {
  if (window.location.pathname.replace(/\/$/, '') !== '/register-passkey') {
    return { presented: false, token: null };
  }

  const parameters = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const token = parameters.get('token');
  window.history.replaceState(window.history.state, '', '/#/register');

  return {
    presented: true,
    token: token !== null && /^[A-Za-z0-9_-]{43}$/.test(token) ? token : null,
  };
}

const enrollmentLink = consumeEnrollmentLink();

function safeErrorMessage(error: unknown): string {
  if (error instanceof PasskeyApiError) {
    return error.message;
  }

  if (error instanceof Error) {
    return `${error.name}: ${error.message}`;
  }

  return 'Unknown passkey registration error';
}

function enrollmentStepState(
  phase: EnrollmentPhase,
  step: 'request' | 'create' | 'confirm',
): 'done' | 'active' | 'pending' {
  if (step === 'request') {
    if (phase === 'sent' || phase === 'preparing' || phase === 'registering' || phase === 'success') {
      return 'done';
    }

    return phase === 'submitting' ? 'active' : 'pending';
  }

  if (step === 'create') {
    if (phase === 'success') {
      return 'done';
    }

    return phase === 'preparing' || phase === 'registering' ? 'active' : 'pending';
  }

  return phase === 'success' ? 'done' : 'pending';
}

export function RegisterPage() {
  const [method, setMethod] = useState<RegistrationMethod>(
    enrollmentLink.presented ? 'passkey' : 'password',
  );
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [phase, setPhase] = useState<EnrollmentPhase>(
    enrollmentLink.presented && enrollmentLink.token === null ? 'error' : 'idle',
  );
  const [message, setMessage] = useState(
    enrollmentLink.presented && enrollmentLink.token === null
      ? 'This enrollment link is invalid. Request a new link and try again.'
      : '',
  );
  const [passwordPhase, setPasswordPhase] = useState<PasswordPhase>('idle');
  const [passwordMessage, setPasswordMessage] = useState('');
  const flowStarted = useRef(false);
  const isBusy =
    phase === 'submitting' ||
    phase === 'preparing' ||
    phase === 'registering' ||
    passwordPhase === 'submitting';

  useEffect(() => {
    if (enrollmentLink.token === null || flowStarted.current) {
      return;
    }

    flowStarted.current = true;

    void (async () => {
      setPhase('preparing');
      setMessage('Preparing a secure registration ceremony…');

      try {
        const { ceremonyId, optionsJSON } = await requestRegistrationOptions(enrollmentLink.token!);
        setPhase('registering');
        setMessage('Follow your browser prompt to create a passkey.');

        const response = await startRegistration({ optionsJSON });
        await verifyRegistration(ceremonyId, response);

        setPhase('success');
        setMessage('Your passkey was registered. You can now sign in with this passkey.');
      } catch (error) {
        setPhase('error');
        setMessage(safeErrorMessage(error));
      }
    })();
  }, []);

  async function handlePasswordRegistration(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (isBusy) {
      return;
    }

    setPasswordMessage('');

    if (password !== confirmPassword) {
      setPasswordPhase('error');
      setPasswordMessage('Passwords do not match.');
      return;
    }

    setPasswordPhase('submitting');

    try {
      const result = await registerWithPassword(email, password);
      setPasswordPhase('success');
      setPasswordMessage(result.message);
      setPassword('');
      setConfirmPassword('');
    } catch (error) {
      setPasswordPhase('error');
      setPasswordMessage(
        error instanceof ApiError
          ? error.message
          : 'The account could not be created. Try again.',
      );
    }
  }

  async function handleEnrollmentRequest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (isBusy) {
      return;
    }

    setPhase('submitting');
    setMessage('');

    try {
      const genericMessage = await requestEnrollmentLink(email);
      setPhase('sent');
      setMessage(genericMessage);
    } catch (error) {
      setPhase('error');
      setMessage(safeErrorMessage(error));
    }
  }

  return (
    <div className="auth-layout auth-layout--split auth-layout--register">
      <Card className="auth-card" ariaLabel="Account registration">
        <PageHeader
          title="Create your account"
          description={
            enrollmentLink.presented
              ? 'Complete your one-time passkey enrollment.'
              : method === 'passkey'
                ? 'Request an enrollment link, then create a passkey with your device or password manager.'
                : method === 'password_totp'
                  ? 'Create a password account, then enable an authenticator code as a second factor.'
                  : 'Create a password account, or choose a passkey instead.'
          }
        />

        {!enrollmentLink.presented && (
          <div
            className="method-selector method-selector--stacked"
            role="group"
            aria-label="Registration method"
          >
            <button
              type="button"
              className="method-card"
              aria-pressed={method === 'password'}
              disabled={isBusy}
              onClick={() => setMethod('password')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="password" size={19} />
              </span>
              <span className="method-card-copy">
                <strong>Password</strong>
                <small>Use an email address and a password.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>

            <button
              type="button"
              className="method-card"
              aria-pressed={method === 'password_totp'}
              disabled={isBusy}
              onClick={() => setMethod('password_totp')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="totp" size={19} />
              </span>
              <span className="method-card-copy">
                <span className="method-card-title">
                  <strong>Password + TOTP</strong>
                  <span className="method-tag">Two-step</span>
                </span>
                <small>Create the account, then add an authenticator code.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>

            <button
              type="button"
              className="method-card"
              aria-pressed={method === 'passkey'}
              disabled={isBusy}
              onClick={() => setMethod('passkey')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="passkey" size={19} />
              </span>
              <span className="method-card-copy">
                <strong>Passkey</strong>
                <small>Use your device or password manager.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>
          </div>
        )}

        {(method === 'password' || method === 'password_totp') && (
          <>
            {passwordPhase === 'success' ? (
              <div className="completion-panel">
                <span className="completion-icon" aria-hidden="true">
                  <Icon name="checkCircle" size={26} strokeWidth={1.5} />
                </span>
                <h2>Account created</h2>
                <p>{passwordMessage}</p>
                {method === 'password_totp' && (
                  <p>
                    Sign in, then open Settings to enable an authenticator app and complete
                    the second factor.
                  </p>
                )}
                <a className="button button--primary" href="#/login">
                  <span>Sign in</span>
                  <Icon name="arrowRight" size={15} />
                </a>
              </div>
            ) : (
              <>
                {passwordPhase === 'error' && passwordMessage !== '' && (
                  <Notice title="Registration could not be completed" tone="warning">
                    {passwordMessage}
                  </Notice>
                )}

                {method === 'password_totp' && (
                  <p className="auth-note">
                    Password and TOTP are provisioned in two steps. This form creates the
                    password account; enable time-based one-time codes in Settings before the
                    two-step sign-in path is active.
                  </p>
                )}

                <form className="form-stack" onSubmit={handlePasswordRegistration}>
                  <TextField
                    id="register-email"
                    label="Email address"
                    type="email"
                    autoComplete="email"
                    placeholder="participant@example.edu"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    disabled={isBusy}
                    required
                  />
                  <PasswordField
                    id="register-password"
                    label="Password"
                    autoComplete="new-password"
                    hint="Use 12 to 128 characters."
                    minLength={12}
                    maxLength={128}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    disabled={isBusy}
                    required
                  />
                  <PasswordField
                    id="register-password-confirm"
                    label="Confirm password"
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={128}
                    value={confirmPassword}
                    onChange={(event) => setConfirmPassword(event.target.value)}
                    disabled={isBusy}
                    required
                  />
                  <Button type="submit" fullWidth disabled={isBusy}>
                    {passwordPhase === 'submitting'
                      ? 'Creating account…'
                      : method === 'password_totp'
                        ? 'Create password account'
                        : 'Create account'}
                  </Button>
                </form>
              </>
            )}

            <p className="auth-switch">
              Already registered? <a href="#/login">Sign in</a>
            </p>
          </>
        )}

        {method === 'passkey' && (
          <>
            <div className="enrollment-track" aria-label="Passkey enrollment progress">
              <span
                className="enrollment-step"
                data-state={enrollmentStepState(phase, 'request')}
              >
                <Icon name="mail" size={14} />
                Request link
              </span>
              <span className="step-line" aria-hidden="true" />
              <span
                className="enrollment-step"
                data-state={enrollmentStepState(phase, 'create')}
              >
                <Icon name="passkey" size={14} />
                Create passkey
              </span>
              <span className="step-line" aria-hidden="true" />
              <span
                className="enrollment-step"
                data-state={enrollmentStepState(phase, 'confirm')}
              >
                <Icon name="checkCircle" size={14} />
                Confirmed
              </span>
            </div>

            {message !== '' && (
              <Notice
                title={
                  phase === 'success'
                    ? 'Passkey registered'
                    : phase === 'error'
                      ? 'Enrollment could not be completed'
                      : phase === 'sent'
                        ? 'Enrollment link requested'
                        : 'Registration in progress'
                }
                tone={
                  phase === 'error' ? 'warning' : phase === 'success' ? 'success' : 'info'
                }
              >
                {message}
              </Notice>
            )}

            {enrollmentLink.presented ? (
              <div className="form-actions">
                {phase === 'success' && (
                  <a className="button button--primary" href="#/login">
                    <span>Sign in</span>
                    <Icon name="arrowRight" size={15} />
                  </a>
                )}
                {phase === 'error' && (
                  <a className="button button--secondary" href="#/register">
                    <span>Request a new link</span>
                  </a>
                )}
              </div>
            ) : phase === 'sent' ? (
              <div className="mailpit-callout">
                <span className="mailpit-icon" aria-hidden="true">
                  <Icon name="mail" size={20} />
                </span>
                <div>
                  <strong>Check the development inbox</strong>
                  <p>
                    Open Mailpit at <code>127.0.0.1:8025</code> and follow the one-time
                    enrollment link.
                  </p>
                  <a
                    className="text-link"
                    href="http://127.0.0.1:8025"
                    target="_blank"
                    rel="noreferrer"
                  >
                    Open Mailpit
                    <Icon name="external" size={13} />
                  </a>
                </div>
                <Button
                  variant="ghost"
                  onClick={() => {
                    setPhase('idle');
                    setMessage('');
                  }}
                >
                  Use a different email
                </Button>
              </div>
            ) : (
              <>
                <p className="auth-note">
                  We will send a one-time link through the local Mailpit inbox. The link
                  can be used once and expires shortly.
                </p>
                <form className="form-stack" onSubmit={handleEnrollmentRequest}>
                  <TextField
                    id="register-email"
                    label="Email address"
                    type="email"
                    autoComplete="email"
                    placeholder="participant@example.edu"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    disabled={isBusy}
                    required
                  />
                  <Button type="submit" fullWidth disabled={isBusy}>
                    {phase === 'submitting' ? 'Requesting link…' : 'Send enrollment link'}
                  </Button>
                </form>
              </>
            )}

            <p className="auth-switch">
              Already registered? <a href="#/login">Sign in</a>
            </p>
          </>
        )}
      </Card>

      {method === 'passkey' ? (
        <Card className="passkey-enrollment-card" ariaLabel="Local enrollment instructions">
          <Badge tone="info">Local Mailpit</Badge>
          <h2>Where is my email?</h2>
          <p>
            This prototype does not send real email. Open the local Mailpit inbox to find the
            one-time enrollment message.
          </p>
          <div className="placeholder-detail">
            <span className="detail-label">Development inbox</span>
            <strong>127.0.0.1:8025</strong>
            <p>
              <a href="http://127.0.0.1:8025" target="_blank" rel="noreferrer">
                Open Mailpit in a new tab
              </a>
            </p>
          </div>
          <p>
            The enrollment link can be used once and expires shortly. Your private passkey key
            never leaves your authenticator.
          </p>
        </Card>
      ) : method === 'password_totp' ? (
        <Card className="passkey-enrollment-card" ariaLabel="Password and TOTP details">
          <Badge tone="info">Password + TOTP</Badge>
          <h2>Two-step sign-in</h2>
          <p>
            The password account is created first. A time-based one-time code is then enabled
            as a second factor from the security settings.
          </p>
          <div className="placeholder-detail">
            <span className="detail-label">Second factor</span>
            <strong>Authenticator app (TOTP)</strong>
            <p>A six-digit code rotates every 30 seconds during sign-in.</p>
          </div>
          <p>
            Accounts without an enabled authenticator complete password sign-in directly. TOTP
            can be added or removed later without changing the research data already recorded.
          </p>
        </Card>
      ) : (
        <Card className="passkey-enrollment-card" ariaLabel="Password account details">
          <Badge tone="info">Password baseline</Badge>
          <h2>How password sign-in works</h2>
          <p>
            Your password is stored only as a salted Argon2id hash. The prototype never keeps
            or logs the plaintext password.
          </p>
          <div className="placeholder-detail">
            <span className="detail-label">Password policy</span>
            <strong>12–128 characters</strong>
            <p>Changing your password signs out your other active sessions.</p>
          </div>
          <p>
            This account is separate from passkey enrollment. You can add passkeys to the same
            email later through the passkey registration option.
          </p>
        </Card>
      )}
    </div>
  );
}
