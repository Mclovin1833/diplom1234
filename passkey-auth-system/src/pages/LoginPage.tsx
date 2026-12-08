import { useRef, useState, type FormEvent } from 'react';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import { ApiError } from '../api/client';
import { loginWithPassword } from '../api/password';
import { verifyPasswordTotp } from '../api/totp';
import {
  PasskeyApiError,
  requestAuthenticationOptions,
  verifyAuthentication,
} from '../api/passkeys';
import type {
  ResearchErrorCategory,
  ResearchOutcome,
} from '../api/research';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { Icon } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { PasswordField } from '../components/PasswordField';
import { TextField } from '../components/TextField';
import {
  finishResearchAttempt,
  flushPendingAttempts,
  startPasskeyTimer,
  startPasswordTimer,
  startTotpTimer,
  timerMatchesMethod,
  type ResearchAttemptTimer,
} from '../research/tracker';

type AuthMethod = 'password' | 'password_totp' | 'passkey';

function getPasskeyErrorName(error: unknown): string | undefined {
  const cause = error instanceof Error && 'cause' in error ? error.cause : undefined;

  return cause instanceof Error || cause instanceof DOMException
    ? cause.name
    : error instanceof Error || error instanceof DOMException
      ? error.name
      : undefined;
}

function getPasskeyPromptError(error: unknown): string {
  switch (getPasskeyErrorName(error)) {
    case 'AbortError':
      return 'Passkey sign-in was canceled. You can try again.';
    case 'NotFoundError':
      return 'No passkey is available for this site. Try the device or security key where you saved it.';
    case 'NotAllowedError':
      return 'The passkey prompt was canceled, timed out, or could not find an available passkey. Try again with your saved passkey.';
    case 'NotSupportedError':
      return 'Passkey sign-in is unavailable in this browser or on this device.';
    default:
      return 'The browser could not complete passkey sign-in. Try again.';
  }
}

function classifyPasswordError(error: unknown): {
  outcome: ResearchOutcome;
  errorCategory: ResearchErrorCategory;
} {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return { outcome: 'FAILURE', errorCategory: 'INVALID_CREDENTIALS' };
    }

    if (error.status === 429) {
      return { outcome: 'ERROR', errorCategory: 'RATE_LIMITED' };
    }

    if (error.status === 0) {
      return { outcome: 'ERROR', errorCategory: 'NETWORK_ERROR' };
    }

    if (error.status >= 500) {
      return { outcome: 'ERROR', errorCategory: 'SERVER_ERROR' };
    }

    return { outcome: 'FAILURE', errorCategory: 'OTHER' };
  }

  if (error instanceof TypeError) {
    return { outcome: 'ERROR', errorCategory: 'NETWORK_ERROR' };
  }

  return { outcome: 'ERROR', errorCategory: 'OTHER' };
}

function classifyTotpError(error: unknown): {
  outcome: ResearchOutcome;
  errorCategory: ResearchErrorCategory;
} {
  if (error instanceof ApiError) {
    if (error.status === 400) {
      return { outcome: 'FAILURE', errorCategory: 'INVALID_TOTP' };
    }

    if (error.status === 401) {
      return { outcome: 'EXPIRED', errorCategory: 'EXPIRED_CHALLENGE' };
    }

    if (error.status === 429) {
      return { outcome: 'ERROR', errorCategory: 'RATE_LIMITED' };
    }

    if (error.status === 0) {
      return { outcome: 'ERROR', errorCategory: 'NETWORK_ERROR' };
    }

    if (error.status >= 500) {
      return { outcome: 'ERROR', errorCategory: 'SERVER_ERROR' };
    }

    return { outcome: 'FAILURE', errorCategory: 'OTHER' };
  }

  if (error instanceof TypeError) {
    return { outcome: 'ERROR', errorCategory: 'NETWORK_ERROR' };
  }

  return { outcome: 'ERROR', errorCategory: 'OTHER' };
}

function classifyPasskeyPromptError(error: unknown): {
  outcome: ResearchOutcome;
  errorCategory: ResearchErrorCategory;
} {
  switch (getPasskeyErrorName(error)) {
    case 'AbortError':
    case 'NotAllowedError':
      return { outcome: 'CANCELLED', errorCategory: 'USER_CANCELLED' };
    case 'NotFoundError':
    case 'NotSupportedError':
      return { outcome: 'ERROR', errorCategory: 'INVALID_PASSKEY' };
    default:
      return { outcome: 'ERROR', errorCategory: 'OTHER' };
  }
}

function finishTimer(
  timer: ResearchAttemptTimer | null,
  outcome: ResearchOutcome,
  errorCategory: ResearchErrorCategory | null,
) {
  if (timer !== null) {
    finishResearchAttempt(timer, outcome, errorCategory);
  }
}

async function flushResearchAttempts() {
  try {
    await flushPendingAttempts();
  } catch {
    // Pending research metadata stays local and is retried after sign-in.
  }
}

export function LoginPage() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [selectedMethod, setSelectedMethod] = useState<AuthMethod>('passkey');
  const [pendingTotp, setPendingTotp] = useState<{
    csrfToken: string;
    expiresAt: string;
  } | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const attemptTimerRef = useRef<ResearchAttemptTimer | null>(null);
  const isBusy = isAuthenticating || isSigningIn;
  const activeError = passwordError || errorMessage;
  const passkeySupported = window.isSecureContext && browserSupportsWebAuthn();
  const biometricState = isAuthenticating
    ? 'scanning'
    : selectedMethod === 'passkey' && activeError
      ? 'error'
      : 'idle';

  function selectMethod(method: AuthMethod) {
    if (isBusy) {
      return;
    }

    setSelectedMethod(method);
    setErrorMessage('');
    setPasswordError('');
  }

  async function handlePasswordLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (isBusy) {
      return;
    }

    setPasswordError('');
    setErrorMessage('');
    setIsSigningIn(true);
    const timer = startPasswordTimer();
    attemptTimerRef.current = timer;

    try {
      const result = await loginWithPassword(email, password);

      if (result.status === 'totp-required') {
        if (!timerMatchesMethod(timer, 'PASSWORD_TOTP')) {
          attemptTimerRef.current = null;
        }

        setPassword('');
        setTotpCode('');
        setUseRecoveryCode(false);
        setPendingTotp({
          csrfToken: result.csrfToken,
          expiresAt: result.expiresAt,
        });
        return;
      }

      if (timerMatchesMethod(timer, 'PASSWORD')) {
        finishTimer(timer, 'SUCCESS', null);
        attemptTimerRef.current = null;
        await flushResearchAttempts();
      } else {
        attemptTimerRef.current = null;
      }

      window.location.hash = '#/dashboard';
    } catch (error) {
      const classification = classifyPasswordError(error);

      finishTimer(timer, classification.outcome, classification.errorCategory);
      attemptTimerRef.current = null;
      setPasswordError(
        error instanceof ApiError
          ? error.message
          : 'Your sign-in session could not be confirmed. Try again.',
      );
    } finally {
      setIsSigningIn(false);
    }
  }

  async function handleTotpSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (isBusy || pendingTotp === null) {
      return;
    }

    const code = totpCode.trim();

    if (!useRecoveryCode && !/^\d{6}$/.test(code)) {
      setPasswordError('Enter the six-digit code from your authenticator app.');
      return;
    }

    if (useRecoveryCode && code.length < 16) {
      setPasswordError('Enter one of your saved recovery codes.');
      return;
    }

    setPasswordError('');
    setIsSigningIn(true);
    const timer = attemptTimerRef.current ?? startTotpTimer();
    attemptTimerRef.current = timer;

    try {
      await verifyPasswordTotp(pendingTotp.csrfToken, code);

      if (timerMatchesMethod(timer, 'PASSWORD_TOTP')) {
        finishTimer(timer, 'SUCCESS', null);
        attemptTimerRef.current = null;
        await flushResearchAttempts();
      } else {
        attemptTimerRef.current = null;
      }

      window.location.hash = '#/dashboard';
    } catch (error) {
      const classification = classifyTotpError(error);

      finishTimer(timer, classification.outcome, classification.errorCategory);
      attemptTimerRef.current = null;
      const message =
        error instanceof ApiError
          ? error.message
          : 'Your verification code could not be confirmed. Try again.';

      if (
        error instanceof ApiError &&
        (error.status === 401 || error.status === 429)
      ) {
        setPendingTotp(null);
        setTotpCode('');
      }

      setPasswordError(message);
    } finally {
      setIsSigningIn(false);
    }
  }

  function cancelTotpChallenge() {
    finishTimer(attemptTimerRef.current, 'CANCELLED', 'USER_CANCELLED');
    attemptTimerRef.current = null;
    setPendingTotp(null);
    setTotpCode('');
    setUseRecoveryCode(false);
    setPasswordError('');
  }

  async function handlePasskeyLogin() {
    if (isBusy) {
      return;
    }

    setErrorMessage('');
    setPasswordError('');

    if (!window.isSecureContext || !browserSupportsWebAuthn()) {
      setErrorMessage('Passkey sign-in requires a supported browser and a secure connection.');
      return;
    }

    setIsAuthenticating(true);
    const timer = startPasskeyTimer();
    attemptTimerRef.current = timer;
    let failureMessage = 'Could not request a passkey challenge. Try again.';

    try {
      const { ceremonyId, optionsJSON } = await requestAuthenticationOptions();

      let authenticationResponse;
      try {
        authenticationResponse = await startAuthentication({ optionsJSON });
      } catch (error) {
        const classification = classifyPasskeyPromptError(error);

        finishTimer(timer, classification.outcome, classification.errorCategory);
        attemptTimerRef.current = null;
        setErrorMessage(getPasskeyPromptError(error));
        return;
      }

      failureMessage = 'Your passkey could not be verified. Start a new sign-in attempt.';
      await verifyAuthentication(ceremonyId, authenticationResponse);

      failureMessage = 'Your sign-in session could not be confirmed. Try signing in again.';
      const sessionResponse = await fetch('/api/auth/me', {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: {
          Accept: 'application/json',
        },
      });

      if (!sessionResponse.ok) {
        setErrorMessage(failureMessage);

        if (timer !== null) {
          finishTimer(timer, 'ERROR', 'SERVER_ERROR');
          attemptTimerRef.current = null;
        }

        return;
      }

      const session: unknown = await sessionResponse.json();

      if (
        typeof session !== 'object' ||
        session === null ||
        !('user' in session) ||
        typeof session.user !== 'object' ||
        session.user === null ||
        !('id' in session.user) ||
        typeof session.user.id !== 'string' ||
        !('email' in session.user) ||
        typeof session.user.email !== 'string' ||
        !('status' in session.user) ||
        session.user.status !== 'ACTIVE' ||
        !('authMethod' in session) ||
        session.authMethod !== 'PASSKEY'
      ) {
        setErrorMessage(failureMessage);

        if (timer !== null) {
          finishTimer(timer, 'ERROR', 'SERVER_ERROR');
          attemptTimerRef.current = null;
        }

        return;
      }

      if (timerMatchesMethod(timer, 'PASSKEY')) {
        finishTimer(timer, 'SUCCESS', null);
        attemptTimerRef.current = null;
        await flushResearchAttempts();
      } else {
        attemptTimerRef.current = null;
      }

      window.location.hash = '#/dashboard';
    } catch (error) {
      const classification =
        error instanceof TypeError
          ? { outcome: 'ERROR' as const, errorCategory: 'NETWORK_ERROR' as const }
          : error instanceof PasskeyApiError
            ? { outcome: 'FAILURE' as const, errorCategory: 'INVALID_PASSKEY' as const }
            : error instanceof ApiError
              ? classifyPasswordError(error)
              : { outcome: 'ERROR' as const, errorCategory: 'OTHER' as const };

      finishTimer(timer, classification.outcome, classification.errorCategory);
      attemptTimerRef.current = null;
      setErrorMessage(
        error instanceof TypeError
          ? 'Could not reach the sign-in server. Check your connection and try again.'
          : failureMessage,
      );
    } finally {
      setIsAuthenticating(false);
    }
  }

  const isTotpStep = pendingTotp !== null;
  const isPasskeyStep = !isTotpStep && selectedMethod === 'passkey';
  const isPasswordStep = !isTotpStep && selectedMethod !== 'passkey';

  return (
    <div className="auth-layout auth-layout--split">
      <Card className="auth-card auth-card--login" ariaLabel="Login">
        <PageHeader
          eyebrow={isTotpStep ? 'Two-factor authentication' : undefined}
          title={isTotpStep ? 'Verify your sign-in' : 'Welcome back'}
          description={
            isTotpStep
              ? 'Enter the current code from your authenticator app.'
              : 'Choose password, password + TOTP, or a passkey.'
          }
        />

        {!isTotpStep && (
          <div
            className="method-selector method-selector--stacked"
            role="group"
            aria-label="Authentication method"
          >
            <button
              type="button"
              className="method-card"
              aria-pressed={selectedMethod === 'passkey'}
              disabled={isBusy}
              onClick={() => selectMethod('passkey')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="passkey" size={19} />
              </span>
              <span className="method-card-copy">
                <span className="method-card-title">
                  <strong>Passkey</strong>
                  <span className="method-tag">Recommended</span>
                </span>
                <small>Sign in with your device, browser, or security key.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>

            <button
              type="button"
              className="method-card"
              aria-pressed={selectedMethod === 'password'}
              disabled={isBusy}
              onClick={() => selectMethod('password')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="password" size={19} />
              </span>
              <span className="method-card-copy">
                <strong>Password</strong>
                <small>Use your email and password in one step.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>

            <button
              type="button"
              className="method-card"
              aria-pressed={selectedMethod === 'password_totp'}
              disabled={isBusy}
              onClick={() => selectMethod('password_totp')}
            >
              <span className="method-card-icon" aria-hidden="true">
                <Icon name="totp" size={19} />
              </span>
              <span className="method-card-copy">
                <span className="method-card-title">
                  <strong>Password + TOTP</strong>
                  <span className="method-tag">Two-step</span>
                </span>
                <small>Use your password, then a six-digit authenticator code.</small>
              </span>
              <span className="method-indicator" aria-hidden="true" />
            </button>
          </div>
        )}

        {activeError !== '' && (
          <Notice
            title={
              isTotpStep
                ? 'Verification problem'
                : isPasskeyStep
                  ? 'Passkey sign-in problem'
                  : 'Sign-in problem'
            }
            tone="warning"
          >
            <span role="status">{activeError}</span>
          </Notice>
        )}

        {isTotpStep ? (
          <form className="form-stack" onSubmit={handleTotpSubmit}>
            <TextField
              id="login-totp-code"
              label={useRecoveryCode ? 'Recovery code' : 'Six-digit code'}
              type="text"
              inputMode={useRecoveryCode ? 'text' : 'numeric'}
              autoComplete={useRecoveryCode ? 'off' : 'one-time-code'}
              placeholder={useRecoveryCode ? 'XXXX-XXXX-XXXX-XXXX' : '000000'}
              hint={
                useRecoveryCode
                  ? 'Recovery codes are single use.'
                  : 'Codes refresh every 30 seconds.'
              }
              value={totpCode}
              onChange={(event) => setTotpCode(event.target.value)}
              disabled={isBusy}
              maxLength={useRecoveryCode ? 19 : 6}
              pattern={useRecoveryCode ? undefined : '[0-9]{6}'}
              className="input--code"
              required
            />

            <div className="form-actions">
              <Button type="submit" fullWidth disabled={isBusy}>
                {isSigningIn ? 'Verifying…' : 'Verify and sign in'}
              </Button>
              <Button
                type="button"
                variant="secondary"
                fullWidth
                disabled={isBusy}
                onClick={() => {
                  setUseRecoveryCode((current) => !current);
                  setTotpCode('');
                  setPasswordError('');
                }}
              >
                {useRecoveryCode
                  ? 'Use authenticator code'
                  : 'Use a recovery code'}
              </Button>
              <Button
                type="button"
                variant="ghost"
                fullWidth
                disabled={isBusy}
                onClick={cancelTotpChallenge}
              >
                Back to password
              </Button>
            </div>
          </form>
        ) : isPasswordStep ? (
          <form className="form-stack" onSubmit={handlePasswordLogin}>
            <TextField
              id="login-email"
              label="Email address"
              type="email"
              autoComplete="username"
              placeholder="participant@example.edu"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              disabled={isBusy}
              required
            />
            <PasswordField
              id="login-password"
              label="Password"
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={isBusy}
              required
            />

            {selectedMethod === 'password_totp' && (
              <p className="auth-note">
                If TOTP is enabled for this account, the six-digit verification step
                follows the password. Accounts without TOTP complete password sign-in
                directly.
              </p>
            )}

            <div className="form-actions">
              <Button type="submit" fullWidth disabled={isBusy}>
                {isSigningIn
                  ? 'Signing in…'
                  : selectedMethod === 'password_totp'
                    ? 'Continue with password'
                    : 'Sign in'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="passkey-panel" data-state={biometricState}>
            <div className="passkey-panel-visual" aria-hidden="true">
              <span className="passkey-panel-ring" />
              <Icon name="passkey" size={38} strokeWidth={1.3} />
            </div>
            <div className="passkey-panel-copy">
              <h2>Continue with your passkey</h2>
              <p>
                Your browser will ask for this device’s unlock or a security key. Your
                private key never leaves your authenticator.
              </p>
              {!passkeySupported && (
                <p className="field-hint">
                  Passkeys require a supported browser and a secure connection.
                </p>
              )}
            </div>
            <div className="form-actions">
              <Button
                type="button"
                fullWidth
                disabled={isBusy}
                onClick={handlePasskeyLogin}
              >
                {isAuthenticating ? 'Waiting for your device…' : 'Continue with passkey'}
              </Button>
            </div>
          </div>
        )}

        <p className="auth-switch">
          New participant? <a href="#/register">Create an account</a>
        </p>
      </Card>

      <aside className="auth-aside" aria-label="Authentication methods">
        <Badge tone="info">Research prototype</Badge>
        <h2>Three authentication paths</h2>
        <p>
          This study compares a conventional password, a password followed by a
          time-based one-time code, and phishing-resistant passkeys.
        </p>
        <ul className="method-list">
          <li>
            <span className="method-number">01</span>
            <div>
              <strong>Password</strong>
              <p>The single-step knowledge baseline.</p>
            </div>
          </li>
          <li>
            <span className="method-number">02</span>
            <div>
              <strong>Password + TOTP</strong>
              <p>Password plus a rotating authenticator code.</p>
            </div>
          </li>
          <li>
            <span className="method-number">03</span>
            <div>
              <strong>Passkey / WebAuthn</strong>
              <p>Device-bound authentication without a shared secret.</p>
            </div>
          </li>
        </ul>
      </aside>
    </div>
  );
}
