import { useCallback, useEffect, useState } from 'react';

import {
  getCurrentAccount,
  type AccountAuthMethod,
  type CurrentAccount,
} from '../api/account';
import { ApiError } from '../api/client';
import {
  listSecurityEvents,
  type SecurityEventSummary,
  type SecurityEventType,
} from '../api/security-events';
import { listSessions, type SessionSummary } from '../api/session';
import { getTotpStatus, type TotpStatus } from '../api/totp';

import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { Icon, type IconName } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { PasswordSecurityPanel } from '../components/PasswordSecurityPanel';
import { Reveal } from '../components/Reveal';
import { TotpSecurityPanel } from '../components/TotpSecurityPanel';

const dateTimeFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

const methodLabels: Record<AccountAuthMethod, string> = {
  PASSKEY: 'Passkey',
  PASSWORD: 'Password',
  PASSWORD_TOTP: 'Password + TOTP',
};

const methodIcons: Record<AccountAuthMethod, IconName> = {
  PASSKEY: 'passkey',
  PASSWORD: 'password',
  PASSWORD_TOTP: 'totp',
};

const methodDetails: Record<AccountAuthMethod, string> = {
  PASSKEY: 'Verified with a passkey for this session.',
  PASSWORD: 'Verified with a password for this session.',
  PASSWORD_TOTP: 'Verified with a password and a one-time code.',
};

function formatDateTime(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? value : dateTimeFormatter.format(date);
}

function eventIcon(eventType: SecurityEventType): IconName {
  if (eventType.startsWith('PASSKEY')) return 'passkey';
  if (eventType.startsWith('TOTP')) return 'totp';
  if (eventType.startsWith('RECOVERY')) return 'key';
  if (eventType.startsWith('SESSION')) return 'sessions';
  if (eventType.startsWith('LOGIN')) return 'login';
  if (eventType === 'LOGOUT_SUCCEEDED') return 'logout';
  if (eventType === 'PASSWORD_CHANGED') return 'password';
  if (eventType === 'AUTH_RATE_LIMITED' || eventType === 'CSRF_REJECTED') {
    return 'warning';
  }

  return 'shield';
}

function outcomeBadge(event: SecurityEventSummary) {
  if (event.outcome === 'SUCCESS') {
    return <Badge tone="success">Success</Badge>;
  }

  return (
    <Badge tone={event.outcome === 'DENIED' ? 'warning' : 'danger'}>
      {event.outcome === 'DENIED' ? 'Denied' : 'Failed'}
    </Badge>
  );
}

const previewHeader = {
  title: 'Security overview',
  description: 'Manage your authentication and review your account security.',
};

const previewMetrics: {
  label: string;
  detail: string;
  tone: 'blue' | 'violet' | 'green';
  icon: IconName;
}[] = [
  {
    label: 'Authentication method',
    detail: 'Sign in to see the method used for your session.',
    tone: 'blue',
    icon: 'shield',
  },
  {
    label: 'Active passkeys',
    detail: 'Sign in to see the passkeys registered to your account.',
    tone: 'violet',
    icon: 'passkeys',
  },
  {
    label: 'Last sign-in',
    detail: 'Sign in to see your most recent successful sign-in.',
    tone: 'green',
    icon: 'clock',
  },
];

function PublicOverview() {
  return (
    <div className="dashboard-stack">
      <PageHeader {...previewHeader} />

      <Reveal>
        <Notice title="Public preview">
          Account details, sessions, and security activity appear after you sign in.
        </Notice>
      </Reveal>

      <Reveal delay={60}>
        <dl className="metric-grid" aria-label="Preview account metrics">
          {previewMetrics.map((metric) => (
            <div className="metric-card" key={metric.label}>
              <dt className="metric-label">
                <span className="metric-icon" data-tone={metric.tone} aria-hidden="true">
                  <Icon name={metric.icon} size={17} />
                </span>
                {metric.label}
              </dt>
              <dd className="metric-value">Not available</dd>
              <dd className="metric-detail">{metric.detail}</dd>
            </div>
          ))}
        </dl>
      </Reveal>

      <div className="dashboard-grid">
        <Reveal>
          <Card
            className="overview-panel overview-panel--enrollment"
            ariaLabel="Passkey registration"
          >
            <div className="card-heading">
              <div>
                <h2>Passkey registration</h2>
                <p className="card-description">
                  Request a one-time email link to create a passkey with your device or
                  password manager.
                </p>
              </div>
            </div>
            <div className="overview-panel-body">
              <a className="button button--primary" href="#/register">
                <span>Open registration</span>
                <Icon name="arrowRight" size={15} />
              </a>
            </div>
          </Card>
        </Reveal>

        <Reveal delay={60}>
          <Card className="overview-panel overview-panel--activity" ariaLabel="Security activity">
            <div className="card-heading">
              <div>
                <h2>Security activity</h2>
                <p className="card-description">
                  Sign in to review sign-in attempts, passkey changes, and session events.
                </p>
              </div>
            </div>
            <div className="overview-panel-body">
              <a className="button button--secondary" href="#/login">
                <span>Sign in</span>
                <Icon name="arrowRight" size={15} />
              </a>
            </div>
          </Card>
        </Reveal>
      </div>
    </div>
  );
}

function ActivityItem({ event }: { event: SecurityEventSummary }) {
  const success = event.outcome === 'SUCCESS';

  return (
    <li className="activity-item">
      <span className="activity-icon" data-tone={success ? 'success' : 'danger'} aria-hidden="true">
        <Icon name={eventIcon(event.eventType)} size={16} />
      </span>
      <div className="activity-body">
        <p className="activity-title">{event.description}</p>
        <p className="activity-meta">
          {event.authMethod === null ? 'Account' : methodLabels[event.authMethod]}
          <span aria-hidden="true"> · </span>
          <time dateTime={event.createdAt}>{formatDateTime(event.createdAt)}</time>
        </p>
      </div>
      {outcomeBadge(event)}
    </li>
  );
}

function AccountDetailsCard({ account }: { account: CurrentAccount }) {
  const { user } = account;

  return (
    <Card className="overview-panel account-details-card" ariaLabel="Account details">
      <div className="card-heading">
        <div>
          <h2>Account details</h2>
          <p className="card-description">
            Profile information and the current authentication posture for this account.
          </p>
        </div>
        <Badge tone="success">Active</Badge>
      </div>
      <div className="overview-panel-body">
        <dl className="session-details account-details-list">
          <div>
            <dt>Email</dt>
            <dd>{user.email}</dd>
          </div>
          <div>
            <dt>Display name</dt>
            <dd>{user.displayName ?? 'Not set'}</dd>
          </div>
          <div>
            <dt>Account status</dt>
            <dd>Active</dd>
          </div>
          <div>
            <dt>Last sign-in</dt>
            <dd>
              {account.lastSignInAt === null ? (
                'Not recorded'
              ) : (
                <time dateTime={account.lastSignInAt}>
                  {formatDateTime(account.lastSignInAt)}
                </time>
              )}
            </dd>
          </div>
        </dl>
        <p className="card-description">
          {account.activePasskeyCount === 0
            ? 'No passkeys are registered. Add one to sign in without a shared secret.'
            : `${account.activePasskeyCount} active ${
                account.activePasskeyCount === 1 ? 'passkey can' : 'passkeys can'
              } sign in to this account.`}
        </p>
        <div className="account-details-actions">
          <a className="button button--secondary" href="#/credentials">
            <span>Manage passkeys</span>
            <Icon name="arrowRight" size={15} />
          </a>
          <a className="button button--ghost" href="#/sessions">
            <span>Review sessions</span>
          </a>
        </div>
      </div>
    </Card>
  );
}

type Recommendation = {
  tone: 'info' | 'warning' | 'success';
  icon: IconName;
  title: string;
  description: string;
  action: string;
  href: string;
};

function getRecommendation(
  account: CurrentAccount,
  totp: TotpStatus | null,
  totpError: string | null,
): Recommendation {
  if (account.hasPassword && totp?.pending) {
    return {
      tone: 'warning',
      icon: 'totp',
      title: 'Finish two-factor setup',
      description: 'A two-factor enrollment was started but has not been confirmed.',
      action: 'Finish setup',
      href: '#/settings',
    };
  }

  if (account.activePasskeyCount === 0) {
    return {
      tone: 'info',
      icon: 'passkey',
      title: 'Register a passkey',
      description: 'Passkeys are phishing-resistant and do not send a shared secret.',
      action: 'Register a passkey',
      href: '#/register',
    };
  }

  if (account.hasPassword && totp?.enabled === false) {
    return {
      tone: 'info',
      icon: 'totp',
      title: 'Add two-factor authentication',
      description: 'Require a one-time code from your authenticator app as a second step.',
      action: 'Set up two-factor',
      href: '#/settings',
    };
  }

  if (account.hasPassword && totpError !== null) {
    return {
      tone: 'warning',
      icon: 'warning',
      title: 'Two-factor status unavailable',
      description: 'Review your security settings to confirm how this account signs in.',
      action: 'Review settings',
      href: '#/settings',
    };
  }

  if (!account.hasPassword) {
    return {
      tone: 'info',
      icon: 'totp',
      title: 'Passkey sign-in is active',
      description:
        'TOTP enrollment requires a password account. A passkey account remains protected by the passkey.',
      action: 'Review options',
      href: '#/settings',
    };
  }

  return {
    tone: 'success',
    icon: 'checkCircle',
    title: 'Your authentication settings are up to date',
    description: 'Passkeys and two-factor options are configured for this account.',
    action: 'Review settings',
    href: '#/settings',
  };
}

function RecommendationCard({ recommendation }: { recommendation: Recommendation }) {
  return (
    <Card className="recommendation-card" ariaLabel="Recommended action">
      <span className="recommendation-icon" data-tone={recommendation.tone} aria-hidden="true">
        <Icon name={recommendation.icon} size={22} strokeWidth={1.6} />
      </span>
      <div className="recommendation-copy">
        <p className="eyebrow">Recommended action</p>
        <h2>{recommendation.title}</h2>
        <p>{recommendation.description}</p>
      </div>
      <a className="button button--secondary recommendation-action" href={recommendation.href}>
        <span>{recommendation.action}</span>
        <Icon name="arrowRight" size={15} />
      </a>
    </Card>
  );
}

function RecentActivityCard({
  events,
  error,
  loading,
  onRetry,
}: {
  events: SecurityEventSummary[] | null;
  error: string | null;
  loading: boolean;
  onRetry: () => void;
}) {
  const isLoading = loading || (events === null && error === null);

  return (
    <Card className="overview-panel activity-card" ariaLabel="Recent security events">
      <div className="card-heading">
        <div>
          <h2>Recent activity</h2>
          <p className="card-description">The latest security events recorded for this account.</p>
        </div>
        <a className="text-link" href="#/security-events">
          View all activity
          <Icon name="arrowRight" size={14} />
        </a>
      </div>
      <div className="activity-feed" aria-busy={isLoading}>
        {isLoading ? (
          <ul className="activity-skeleton" aria-label="Loading recent activity">
            {[0, 1, 2].map((row) => (
              <li key={row}>
                <span className="skeleton" style={{ width: 20, height: 20 }} />
                <span className="activity-skeleton-lines">
                  <span className="skeleton" style={{ width: '58%', height: 11 }} />
                  <span className="skeleton" style={{ width: '38%', height: 9 }} />
                </span>
              </li>
            ))}
          </ul>
        ) : error !== null ? (
          <div className="inline-alert" role="status">
            <Icon name="alert" size={17} />
            <div>
              <strong>Activity unavailable</strong>
              <p>{error}</p>
            </div>
            <Button variant="ghost" onClick={onRetry}>
              Retry
            </Button>
          </div>
        ) : events === null || events.length === 0 ? (
          <div className="empty-state">
            <Icon name="events" size={22} />
            <strong>No events yet</strong>
            <p>Security events appear after your next sign-in or credential change.</p>
          </div>
        ) : (
          <ul className="activity-list">
            {events.map((event) => (
              <ActivityItem event={event} key={event.id} />
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}

function CurrentSessionCard({
  sessions,
  error,
  loading,
}: {
  sessions: SessionSummary[] | null;
  error: string | null;
  loading: boolean;
}) {
  const current = sessions?.find((session) => session.current) ?? null;
  const isLoading = loading || (sessions === null && error === null);

  return (
    <Card className="overview-panel session-summary" ariaLabel="Current session">
      <div className="session-summary-head">
        <div>
          <p className="eyebrow">Current session</p>
          <h2>{current === null ? 'Session details' : methodLabels[current.authMethod]}</h2>
        </div>
        {current !== null && <Badge tone="info">This device</Badge>}
      </div>

      {isLoading ? (
        <p className="session-summary-note">Loading the current session…</p>
      ) : error !== null ? (
        <p className="session-summary-note">{error}</p>
      ) : current === null ? (
        <p className="session-summary-note">
          The current session is not listed for this account right now.
        </p>
      ) : (
        <>
          <p className="session-summary-note">{methodDetails[current.authMethod]}</p>
          <dl className="summary-grid">
            <div>
              <dt>Signed in</dt>
              <dd>
                <time dateTime={current.createdAt}>{formatDateTime(current.createdAt)}</time>
              </dd>
            </div>
            <div>
              <dt>Last active</dt>
              <dd>
                <time dateTime={current.lastSeenAt}>{formatDateTime(current.lastSeenAt)}</time>
              </dd>
            </div>
            <div>
              <dt>Expires</dt>
              <dd>
                <time dateTime={current.expiresAt}>{formatDateTime(current.expiresAt)}</time>
              </dd>
            </div>
          </dl>
        </>
      )}

      <a className="text-link session-summary-link" href="#/sessions">
        Manage sessions
        <Icon name="arrowRight" size={14} />
      </a>
    </Card>
  );
}

function AuthenticatedOverview({
  account,
  sessions,
  sessionsError,
  sessionsLoading,
  events,
  eventsError,
  eventsLoading,
  totp,
  totpError,
  onRefreshEvents,
}: {
  account: CurrentAccount;
  sessions: SessionSummary[] | null;
  sessionsError: string | null;
  sessionsLoading: boolean;
  events: SecurityEventSummary[] | null;
  eventsError: string | null;
  eventsLoading: boolean;
  totp: TotpStatus | null;
  totpError: string | null;
  onRefreshEvents: () => void;
}) {
  const recommendation = getRecommendation(account, totp, totpError);
  const recommendationPending =
    account.hasPassword && totp === null && totpError === null;

  return (
    <div className="dashboard-stack">
      <PageHeader {...previewHeader} />

      <Reveal>
        <Card className="status-band" ariaLabel="Account status">
          <dl className="status-band-grid">
            <div className="status-item">
              <dt>Email</dt>
              <dd className="status-email">{account.user.email}</dd>
            </div>
            <div className="status-item">
              <dt>Current method</dt>
              <dd>
                <Icon name={methodIcons[account.authMethod]} size={15} />
                {methodLabels[account.authMethod]}
              </dd>
            </div>
            <div className="status-item">
              <dt>Passkeys</dt>
              <dd>{account.activePasskeyCount}</dd>
            </div>
            <div className="status-item">
              <dt>Sessions</dt>
              <dd>
                {sessionsError !== null
                  ? 'Unavailable'
                  : sessions === null
                    ? sessionsLoading
                      ? 'Loading…'
                      : '—'
                    : sessions.length}
              </dd>
            </div>
          </dl>
        </Card>
      </Reveal>

      <Reveal delay={60}>
        {recommendationPending ? (
          <Card className="recommendation-card" ariaLabel="Recommended action">
            <span className="recommendation-icon" data-tone="info" aria-hidden="true">
              <Icon name="clock" size={22} strokeWidth={1.6} />
            </span>
            <div className="recommendation-copy">
              <p className="eyebrow">Recommended action</p>
              <h2>Checking your authentication settings</h2>
              <p>Reading two-factor status for this password account.</p>
            </div>
          </Card>
        ) : (
          <RecommendationCard recommendation={recommendation} />
        )}
      </Reveal>

      <Reveal className="dashboard-columns" delay={100}>
        <RecentActivityCard
          events={events}
          error={eventsError}
          loading={eventsLoading}
          onRetry={onRefreshEvents}
        />
        <CurrentSessionCard
          sessions={sessions}
          error={sessionsError}
          loading={sessionsLoading}
        />
      </Reveal>

      <Reveal delay={60}>
        <AccountDetailsCard account={account} />
      </Reveal>

      <Reveal>
        <div className="section-heading">
          <div>
            <p className="eyebrow">Security</p>
            <h2>Authentication security</h2>
          </div>
          <p className="card-description">
            Change your password or configure a one-time code as a second factor.
          </p>
        </div>
      </Reveal>

      <div className="dashboard-grid">
        <Reveal>
          <PasswordSecurityPanel
            hasPassword={account.hasPassword}
            onPasswordChanged={() => undefined}
          />
        </Reveal>
        <Reveal delay={70}>
          <TotpSecurityPanel hasPassword={account.hasPassword} />
        </Reveal>
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="dashboard-stack" aria-busy="true">
      <PageHeader {...previewHeader} />
      <Card className="status-band">
        <div className="status-band-grid" aria-hidden="true">
          {[0, 1, 2, 3].map((item) => (
            <div className="status-item" key={item}>
              <span className="skeleton" style={{ width: 68, height: 9 }} />
              <span className="skeleton" style={{ width: 104, height: 14 }} />
            </div>
          ))}
        </div>
      </Card>
      <div className="recommendation-card" aria-hidden="true">
        <span className="skeleton" style={{ width: 24, height: 24 }} />
        <div className="recommendation-copy">
          <span className="skeleton" style={{ width: 110, height: 9 }} />
          <span className="skeleton" style={{ width: 280, height: 16 }} />
          <span className="skeleton" style={{ width: 340, height: 10 }} />
        </div>
      </div>
      <div className="dashboard-columns">
        <Card className="overview-panel activity-card">
          <div className="card-heading">
            <span className="skeleton" style={{ width: 132, height: 15 }} />
            <span className="skeleton" style={{ width: 84, height: 10 }} />
          </div>
          <div className="overview-panel-body">
            {[0, 1, 2].map((row) => (
              <div className="activity-skeleton" key={row}>
                <span className="skeleton" style={{ width: 20, height: 20 }} />
                <span className="activity-skeleton-lines">
                  <span className="skeleton" style={{ width: '62%', height: 11 }} />
                  <span className="skeleton" style={{ width: '40%', height: 9 }} />
                </span>
              </div>
            ))}
          </div>
        </Card>
        <Card className="overview-panel session-summary">
          <div className="overview-panel-body">
            <span className="skeleton" style={{ width: 96, height: 9 }} />
            <span className="skeleton" style={{ width: 160, height: 18 }} />
            <span className="skeleton" style={{ width: '100%', height: 56 }} />
          </div>
        </Card>
      </div>
    </div>
  );
}

export function DashboardPage() {
  const [account, setAccount] = useState<CurrentAccount | null>(null);
  const [state, setState] = useState<'loading' | 'authenticated' | 'public' | 'error'>(
    'loading',
  );
  const [error, setError] = useState<string | null>(null);

  const [sessions, setSessions] = useState<SessionSummary[] | null>(null);
  const [sessionsError, setSessionsError] = useState<string | null>(null);
  const [sessionsLoading, setSessionsLoading] = useState(false);

  const [events, setEvents] = useState<SecurityEventSummary[] | null>(null);
  const [eventsError, setEventsError] = useState<string | null>(null);
  const [eventsLoading, setEventsLoading] = useState(false);

  const [totp, setTotp] = useState<TotpStatus | null>(null);
  const [totpError, setTotpError] = useState<string | null>(null);

  const loadAccount = useCallback(async () => {
    setState('loading');
    setError(null);

    try {
      const nextAccount = await getCurrentAccount();
      setAccount(nextAccount);
      setState('authenticated');
    } catch (loadError) {
      setAccount(null);

      if (loadError instanceof ApiError && loadError.status === 401) {
        setState('public');
        return;
      }

      setState('error');
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Your account details could not be loaded.',
      );
    }
  }, []);

  useEffect(() => {
    void loadAccount();
  }, [loadAccount]);

  const refreshSessions = useCallback(async () => {
    setSessionsLoading(true);

    try {
      const nextSessions = await listSessions();
      setSessions(nextSessions);
      setSessionsError(null);
    } catch (loadError) {
      setSessionsError(
        loadError instanceof Error ? loadError.message : 'Sessions could not be loaded.',
      );
    } finally {
      setSessionsLoading(false);
    }
  }, []);

  const refreshEvents = useCallback(async () => {
    setEventsLoading(true);

    try {
      const page = await listSecurityEvents({ page: 1, pageSize: 3 });
      setEvents(page.events);
      setEventsError(null);
    } catch (loadError) {
      setEventsError(
        loadError instanceof Error
          ? loadError.message
          : 'Security events could not be loaded.',
      );
    } finally {
      setEventsLoading(false);
    }
  }, []);

  const refreshTotp = useCallback(async () => {
    try {
      const status = await getTotpStatus();
      setTotp(status);
      setTotpError(null);
    } catch (loadError) {
      setTotpError(
        loadError instanceof Error
          ? loadError.message
          : 'Two-factor status could not be read.',
      );
    }
  }, []);

  useEffect(() => {
    if (state !== 'authenticated' || account === null) {
      return;
    }

    void refreshSessions();
    void refreshEvents();

    if (account.hasPassword) {
      void refreshTotp();
    }

    return () => {
      setSessions(null);
      setSessionsError(null);
      setEvents(null);
      setEventsError(null);
      setTotp(null);
      setTotpError(null);
    };
  }, [state, account, refreshSessions, refreshEvents, refreshTotp]);

  if (state === 'loading') {
    return <OverviewSkeleton />;
  }

  if (state === 'error') {
    return (
      <div className="dashboard-stack">
        <PageHeader {...previewHeader} />
        <Notice title="Account details unavailable" tone="warning">
          <p>{error ?? 'Your account details could not be loaded.'}</p>
          <div className="session-notice-actions">
            <Button variant="secondary" onClick={() => void loadAccount()}>
              Try again
            </Button>
          </div>
        </Notice>
      </div>
    );
  }

  if (state === 'public' || account === null) {
    return <PublicOverview />;
  }

  return (
    <AuthenticatedOverview
      account={account}
      sessions={sessions}
      sessionsError={sessionsError}
      sessionsLoading={sessionsLoading}
      events={events}
      eventsError={eventsError}
      eventsLoading={eventsLoading}
      totp={totp}
      totpError={totpError}
      onRefreshEvents={() => void refreshEvents()}
    />
  );
}
