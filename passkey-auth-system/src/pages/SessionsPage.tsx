import {
  useCallback,
  useEffect,
  useState,
  type CSSProperties,
} from 'react';

import {
  listSessions,
  logout,
  revokeOtherSessions,
  revokeSession,
  SessionApiError,
  type SessionAuthMethod,
  type SessionSummary,
} from '../api/session';

import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { Icon, type IconName } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';

const dateTimeFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

const methodLabels: Record<SessionAuthMethod, string> = {
  PASSKEY: 'Passkey',
  PASSWORD: 'Password',
  PASSWORD_TOTP: 'Password + TOTP',
};

const methodIcons: Record<SessionAuthMethod, IconName> = {
  PASSKEY: 'passkey',
  PASSWORD: 'password',
  PASSWORD_TOTP: 'totp',
};

function formatDateTime(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? value
    : dateTimeFormatter.format(date);
}

function redirectToLogin() {
  window.location.hash = '#/login';
}

export function SessionsPage() {
  const [sessions, setSessions] = useState<SessionSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    try {
      const nextSessions = await listSessions();
      setSessions(nextSessions);
      setError(null);
    } catch (loadError) {
      if (
        loadError instanceof SessionApiError &&
        loadError.status === 401
      ) {
        setError('Your session has expired. Sign in again.');
        redirectToLogin();
        return;
      }

      setSessions([]);
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Sessions could not be loaded.',
      );
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleActionError = (actionError: unknown, fallback: string) => {
    if (
      actionError instanceof SessionApiError &&
      actionError.status === 401
    ) {
      setError('Your session has expired. Sign in again.');
      redirectToLogin();
      return;
    }

    setError(
      actionError instanceof Error
        ? actionError.message
        : fallback,
    );
  };

  const handleRevoke = async (session: SessionSummary) => {
    setPending(session.id);
    setError(null);
    setMessage(null);

    try {
      await revokeSession(session.id);
      await loadSessions();
      setMessage('The selected session was revoked.');
    } catch (actionError) {
      handleActionError(
        actionError,
        'The selected session could not be revoked.',
      );
    } finally {
      setPending(null);
    }
  };

  const handleRevokeOthers = async () => {
    setPending('others');
    setError(null);
    setMessage(null);

    try {
      const count = await revokeOtherSessions();
      await loadSessions();
      setMessage(
        count === 0
          ? 'No other active sessions were found.'
          : `${count} other ${count === 1 ? 'session was' : 'sessions were'} revoked.`,
      );
    } catch (actionError) {
      handleActionError(
        actionError,
        'Other sessions could not be revoked.',
      );
    } finally {
      setPending(null);
    }
  };

  const handleLogout = async () => {
    setPending('logout');
    setError(null);
    setMessage(null);

    try {
      await logout();
      redirectToLogin();
    } catch (actionError) {
      handleActionError(actionError, 'Sign out could not be completed.');
    } finally {
      setPending(null);
    }
  };

  const retry = () => {
    setSessions(null);
    setError(null);
    setMessage(null);
    void loadSessions();
  };

  const busy = pending !== null;
  const otherSessionCount = sessions?.filter((session) => !session.current).length ?? 0;

  return (
    <div className="dashboard-stack">
      <PageHeader
        eyebrow="Account"
        title="Sessions"
        description="Review and revoke the sessions signed in to this account."
      />

      {error && (
        <Notice title="Session management" tone="warning">
          <p>{error}</p>
          {sessions !== null && sessions.length === 0 && (
            <div className="session-notice-actions">
              <Button variant="secondary" onClick={retry}>
                Try again
              </Button>
            </div>
          )}
        </Notice>
      )}

      {message && (
        <Notice title="Sessions updated" tone="success">
          <p>{message}</p>
        </Notice>
      )}

      <Card className="overview-panel session-panel" ariaLabel="Active sessions">
        <div className="card-heading">
          <div>
            <h2>Active sessions</h2>
            <p className="card-description">
              Expired and revoked sessions are hidden.
            </p>
          </div>
          {sessions !== null && (
            <Badge tone="info">
              {sessions.length} {sessions.length === 1 ? 'session' : 'sessions'}
            </Badge>
          )}
        </div>

        <div
          className="overview-panel-body session-panel-body"
          aria-busy={busy}
        >
          {sessions === null ? (
            <ul className="session-list session-list--skeleton" aria-label="Loading sessions">
              {[0, 1].map((row) => (
                <li className="session-row" key={row}>
                  <div className="session-top">
                    <span
                      className="skeleton"
                      style={{ width: 36, height: 36, borderRadius: 10 }}
                    />
                    <span className="skeleton" style={{ width: 128, height: 12 }} />
                  </div>
                  <span className="skeleton" style={{ width: '56%', height: 9 }} />
                </li>
              ))}
            </ul>
          ) : sessions.length === 0 ? (
            error !== null ? (
              <p className="card-description">Session data is unavailable right now.</p>
            ) : (
              <div className="empty-state">
                <span className="empty-state-icon" aria-hidden="true">
                  <Icon name="sessions" size={20} />
                </span>
                <strong>No active sessions</strong>
                <p>Sign in again to create a new session for this account.</p>
              </div>
            )
          ) : (
            <>
              <ul className="session-list" aria-label="Active sessions">
                {sessions.map((session, index) => (
                  <li
                    className="session-row"
                    data-current={session.current ? 'true' : 'false'}
                    key={session.id}
                    style={{ '--row-index': index } as CSSProperties}
                  >
                    <div className="session-top">
                      <span
                        className="row-icon"
                        data-tone={session.current ? 'teal' : 'blue'}
                        aria-hidden="true"
                      >
                        <Icon
                          name={session.current ? 'device' : methodIcons[session.authMethod]}
                          size={17}
                        />
                      </span>
                      <span className="session-method">
                        {methodLabels[session.authMethod]}
                      </span>
                      {session.current ? (
                        <Badge tone="info">This device</Badge>
                      ) : (
                        <Badge>Other session</Badge>
                      )}
                    </div>

                    <dl className="session-details">
                      <div>
                        <dt>Signed in</dt>
                        <dd>
                          <time dateTime={session.createdAt}>
                            {formatDateTime(session.createdAt)}
                          </time>
                        </dd>
                      </div>
                      <div>
                        <dt>Last active</dt>
                        <dd>
                          <time dateTime={session.lastSeenAt}>
                            {formatDateTime(session.lastSeenAt)}
                          </time>
                        </dd>
                      </div>
                      <div>
                        <dt>Expires</dt>
                        <dd>
                          <time dateTime={session.expiresAt}>
                            {formatDateTime(session.expiresAt)}
                          </time>
                        </dd>
                      </div>
                    </dl>

                    <p className="session-id">
                      Session ID {session.id.slice(0, 8)}
                    </p>

                    {!session.current && (
                      <div className="session-actions">
                        <Button
                          variant="ghost"
                          disabled={busy}
                          onClick={() => void handleRevoke(session)}
                        >
                          {pending === session.id ? 'Revoking…' : 'Revoke'}
                        </Button>
                      </div>
                    )}
                  </li>
                ))}
              </ul>

              <div className="session-toolbar">
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void handleLogout()}
                >
                  {pending === 'logout' ? 'Signing out…' : 'Sign out'}
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy || otherSessionCount === 0}
                  onClick={() => void handleRevokeOthers()}
                >
                  {pending === 'others'
                    ? 'Revoking…'
                    : `Revoke other sessions${otherSessionCount > 0 ? ` (${otherSessionCount})` : ''}`}
                </Button>
              </div>
            </>
          )}
        </div>
      </Card>
    </div>
  );
}
