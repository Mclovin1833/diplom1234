import {
  useCallback,
  useEffect,
  useState,
  type CSSProperties,
} from 'react';

import { ApiError } from '../api/client';
import {
  SECURITY_EVENT_LABELS,
  listSecurityEvents,
  type SecurityEventPage,
  type SecurityEventSummary,
  type SecurityEventType,
} from '../api/security-events';

import type { SessionAuthMethod } from '../api/session';

import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { DateField } from '../components/DateField';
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

const eventTypeOptions = Object.entries(SECURITY_EVENT_LABELS) as [
  SecurityEventType,
  string,
][];

type AppliedFilters = {
  eventType: SecurityEventType | '';
  from: string;
  to: string;
};

const emptyFilters: AppliedFilters = {
  eventType: '',
  from: '',
  to: '',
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

function startOfDay(value: string): string {
  const [year, month, day] = value.split('-').map(Number);
  return new Date(year, month - 1, day, 0, 0, 0, 0).toISOString();
}

function endOfDay(value: string): string {
  const [year, month, day] = value.split('-').map(Number);
  return new Date(year, month - 1, day, 23, 59, 59, 999).toISOString();
}

function redirectToLogin() {
  window.location.hash = '#/login';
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

export function SecurityEventsPage() {
  const [data, setData] = useState<SecurityEventPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [appliedFilters, setAppliedFilters] = useState<AppliedFilters>(emptyFilters);
  const [eventType, setEventType] = useState<SecurityEventType | ''>('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');

  const handleUnauthorized = useCallback(() => {
    setError('Your session has expired. Sign in again.');
    redirectToLogin();
  }, []);

  const loadEvents = useCallback(async () => {
    try {
      const nextPage = await listSecurityEvents({
        page,
        pageSize: 20,
        ...(appliedFilters.eventType === ''
          ? {}
          : { eventType: appliedFilters.eventType }),
        ...(appliedFilters.from === ''
          ? {}
          : { from: startOfDay(appliedFilters.from) }),
        ...(appliedFilters.to === ''
          ? {}
          : { to: endOfDay(appliedFilters.to) }),
      });

      setData(nextPage);
      setError(null);
    } catch (loadError) {
      if (loadError instanceof ApiError && loadError.status === 401) {
        handleUnauthorized();
        return;
      }

      setData(null);
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Security events could not be loaded.',
      );
    }
  }, [appliedFilters, handleUnauthorized, page]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const applyFilters = () => {
    if (fromDate !== '' && toDate !== '' && fromDate > toDate) {
      setError('The start date must be on or before the end date.');
      return;
    }

    setError(null);
    setPage(1);
    setAppliedFilters({
      eventType,
      from: fromDate,
      to: toDate,
    });
  };

  const resetFilters = () => {
    setError(null);
    setEventType('');
    setFromDate('');
    setToDate('');
    setPage(1);
    setAppliedFilters(emptyFilters);
  };

  const busy = data === null && error === null;
  const totalPages = data?.totalPages ?? 0;

  return (
    <div className="dashboard-stack">
      <PageHeader
        eyebrow="Security"
        title="Security events"
        description="Review authentication and session activity recorded for this account."
      />

      {error && (
        <Notice title="Security events" tone="warning">
          <p>{error}</p>
          <div className="session-notice-actions">
            <Button
              variant="secondary"
              onClick={() => {
                setData(null);
                setError(null);
                void loadEvents();
              }}
            >
              Try again
            </Button>
          </div>
        </Notice>
      )}

      <Card
        className="overview-panel overview-panel--filters session-panel"
        ariaLabel="Security event filters"
      >
        <div className="card-heading">
          <div>
            <h2>Filters</h2>
            <p className="card-description">
              Narrow the audit log by event type or date range.
            </p>
          </div>
        </div>
        <form
          className="overview-panel-body events-filters"
          onSubmit={(event) => {
            event.preventDefault();
            applyFilters();
          }}
        >
          <div className="text-field">
            <label htmlFor="event-type">Event type</label>
            <select
              id="event-type"
              className="input"
              value={eventType}
              onChange={(event) => setEventType(event.target.value as SecurityEventType | '')}
            >
              <option value="">All event types</option>
              {eventTypeOptions.map(([value, label]) => (
                <option value={value} key={value}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <DateField
            label="From"
            value={fromDate}
            onChange={setFromDate}
          />
          <DateField
            label="To"
            value={toDate}
            onChange={setToDate}
          />
          <div className="events-filter-actions">
            <Button type="submit" variant="secondary">
              Apply filters
            </Button>
            <Button variant="ghost" onClick={resetFilters}>
              Reset
            </Button>
          </div>
        </form>
      </Card>

      <Card className="overview-panel session-panel" ariaLabel="Security events">
        <div className="card-heading">
          <div>
            <h2>Event history</h2>
            <p className="card-description">
              Events are listed newest first. Sensitive values are never recorded.
            </p>
          </div>
          {data !== null && (
            <Badge tone="info">
              {data.total} {data.total === 1 ? 'event' : 'events'}
            </Badge>
          )}
        </div>

        <div className="overview-panel-body session-panel-body" aria-busy={busy}>
          {data === null ? (
            error === null ? (
              <ul
                className="session-list session-list--skeleton"
                aria-label="Loading security events"
              >
                {[0, 1, 2].map((row) => (
                  <li className="session-row" key={row}>
                    <div className="session-top">
                      <span
                        className="skeleton"
                        style={{ width: 36, height: 36, borderRadius: 10 }}
                      />
                      <span className="skeleton" style={{ width: 164, height: 12 }} />
                    </div>
                    <span className="skeleton" style={{ width: '58%', height: 9 }} />
                  </li>
                ))}
              </ul>
            ) : (
              <p className="card-description">Security events are unavailable right now.</p>
            )
          ) : data.events.length === 0 ? (
            <div className="empty-state">
              <span className="empty-state-icon" aria-hidden="true">
                <Icon name="events" size={20} />
              </span>
              <strong>No matching events</strong>
              <p>Adjust the event type or date range to widen the search.</p>
            </div>
          ) : (
            <>
              <div className="events-table-wrap">
                <table className="events-table">
                  <caption className="sr-only">Security event history, newest first</caption>
                  <thead>
                    <tr>
                      <th scope="col">Event</th>
                      <th scope="col">Method</th>
                      <th scope="col">Result</th>
                      <th scope="col">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.events.map((event, index) => (
                      <tr
                        data-outcome={event.outcome}
                        key={event.id}
                        style={{ '--row-index': index } as CSSProperties}
                      >
                        <td className="events-event" data-label="Event">
                          <div className="event-details">
                            <div className="event-title">
                              <span
                                className="row-icon"
                                data-tone={event.outcome === 'SUCCESS' ? 'green' : 'warning'}
                                aria-hidden="true"
                              >
                                <Icon name={eventIcon(event.eventType)} size={17} />
                              </span>
                              <span className="event-description">{event.description}</span>
                            </div>
                            <code className="event-code">{event.eventType}</code>
                            {event.reasonCode !== null && (
                              <span className="event-reason">
                                Reason <code>{event.reasonCode}</code>
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="events-method" data-label="Method">
                          {event.authMethod === null ? (
                            <span className="event-empty">—</span>
                          ) : (
                            methodLabels[event.authMethod]
                          )}
                        </td>
                        <td className="events-outcome" data-label="Result">
                          {outcomeBadge(event)}
                        </td>
                        <td className="events-time" data-label="Timestamp">
                          <time dateTime={event.createdAt}>
                            {formatDateTime(event.createdAt)}
                          </time>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="session-toolbar events-toolbar">
                <Button
                  variant="ghost"
                  disabled={data.page <= 1}
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                >
                  Previous
                </Button>
                <p className="events-page-indicator">
                  Page {data.page} of {Math.max(1, totalPages)}
                </p>
                <Button
                  variant="ghost"
                  disabled={totalPages === 0 || data.page >= totalPages}
                  onClick={() => setPage((current) => current + 1)}
                >
                  Next
                </Button>
              </div>
            </>
          )}
        </div>
      </Card>
    </div>
  );
}
