import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';

import { ApiError } from '../api/client';
import {
  createResearchExperiment,
  downloadResearchCsv,
  getResearchSummary,
  listResearchAttempts,
  listResearchExperiments,
  RESEARCH_ERROR_LABELS,
  RESEARCH_METHOD_LABELS,
  RESEARCH_METHODS,
  RESEARCH_OUTCOME_LABELS,
  type ResearchAttemptPage,
  type ResearchErrorCategory,
  type ResearchExperiment,
  type ResearchFilters,
  type ResearchMethod,
  type ResearchSummary,
} from '../api/research';
import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { AnimatedNumber } from '../components/AnimatedNumber';
import { DateField } from '../components/DateField';
import { Icon } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { Reveal } from '../components/Reveal';
import {
  AttemptsTimelineChart,
  DurationChart,
  ErrorCategoryChart,
  MethodMetricCards,
  OutcomeDistributionChart,
  RateChart,
} from '../components/ResearchCharts';
import { TextField } from '../components/TextField';
import {
  clearActiveExperiment,
  flushPendingAttempts,
  pendingAttemptCount,
  readActiveExperiment,
  startActiveExperiment,
  type ActiveResearchExperiment,
} from '../research/tracker';

const timestampFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'medium',
  timeZone: 'UTC',
});
const experimentDateFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeZone: 'UTC',
});
const numberFormatter = new Intl.NumberFormat('en-US');

const PAGE_SIZE = 20;

type AppliedFilters = {
  method: ResearchMethod | '';
  experimentId: string;
  from: string;
  to: string;
};

const emptyFilters: AppliedFilters = {
  method: '',
  experimentId: '',
  from: '',
  to: '',
};

function formatTimestamp(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? value
    : `${timestampFormatter.format(date)} UTC`;
}

function formatExperimentDate(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? value
    : experimentDateFormatter.format(date);
}

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

function localDateKey(value: string): string {
  const date = new Date(value);

  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

function startOfLocalDay(value: string): string {
  const [year, month, day] = value.split('-').map(Number);
  return new Date(year, month - 1, day, 0, 0, 0, 0).toISOString();
}

function endOfLocalDay(value: string): string {
  const [year, month, day] = value.split('-').map(Number);
  return new Date(year, month - 1, day, 23, 59, 59, 999).toISOString();
}

function buildApiFilters(filters: AppliedFilters): ResearchFilters {
  return {
    method: filters.method === '' ? null : filters.method,
    experimentId: filters.experimentId === '' ? null : filters.experimentId,
    from: filters.from === '' ? null : startOfLocalDay(filters.from),
    to: filters.to === '' ? null : endOfLocalDay(filters.to),
  };
}

function redirectToLogin() {
  window.location.hash = '#/login';
}

function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401;
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

function methodLabel(method: ResearchMethod): string {
  return RESEARCH_METHOD_LABELS[method];
}

function outcomeLabel(value: string): string {
  return RESEARCH_OUTCOME_LABELS[value as keyof typeof RESEARCH_OUTCOME_LABELS] ?? value;
}

function categoryLabel(value: ResearchErrorCategory | null): string {
  if (value === null) {
    return '—';
  }

  return RESEARCH_ERROR_LABELS[value] ?? value;
}

function inLocalRange(value: string, from: string, to: string): boolean {
  const key = localDateKey(value);

  return (from === '' || key >= from) && (to === '' || key <= to);
}

type LoadState = 'loading' | 'ready' | 'error' | 'unauthorized';

export function ResearchDashboardPage() {
  const [ready, setReady] = useState(false);
  const [loadState, setLoadState] = useState<LoadState>('loading');
  const [loadError, setLoadError] = useState<string | null>(null);
  const [summary, setSummary] = useState<ResearchSummary | null>(null);
  const [attemptPage, setAttemptPage] = useState<ResearchAttemptPage | null>(null);
  const [experiments, setExperiments] = useState<ResearchExperiment[]>([]);
  const [page, setPage] = useState(1);
  const [reloadToken, setReloadToken] = useState(0);

  const [appliedFilters, setAppliedFilters] = useState<AppliedFilters>(emptyFilters);
  const [draftMethod, setDraftMethod] = useState<ResearchMethod | ''>('');
  const [draftExperimentId, setDraftExperimentId] = useState('');
  const [draftFrom, setDraftFrom] = useState('');
  const [draftTo, setDraftTo] = useState('');
  const [filterError, setFilterError] = useState<string | null>(null);

  const [activeExperiment, setActiveExperiment] =
    useState<ActiveResearchExperiment | null>(() => readActiveExperiment());
  const [pendingCount, setPendingCount] = useState(() => pendingAttemptCount());
  const [pendingBusy, setPendingBusy] = useState(false);
  const [pendingMessage, setPendingMessage] = useState<string | null>(null);

  const [experimentName, setExperimentName] = useState('');
  const [experimentMethod, setExperimentMethod] = useState<ResearchMethod>('PASSWORD');
  const [experimentBusy, setExperimentBusy] = useState(false);
  const [experimentMessage, setExperimentMessage] = useState<string | null>(null);
  const [experimentError, setExperimentError] = useState<string | null>(null);

  const [exportBusy, setExportBusy] = useState(false);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const apiFilters = useMemo(() => buildApiFilters(appliedFilters), [appliedFilters]);

  useEffect(() => {
    let alive = true;

    flushPendingAttempts()
      .catch(() => undefined)
      .finally(() => {
        if (alive) {
          setPendingCount(pendingAttemptCount());
          setReady(true);
        }
      });

    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    if (!ready) {
      return;
    }

    let cancelled = false;

    async function load() {
      try {
        const [nextExperiments, nextSummary, nextAttemptPage] = await Promise.all([
          listResearchExperiments(),
          getResearchSummary(apiFilters),
          listResearchAttempts(apiFilters, page, PAGE_SIZE),
        ]);

        if (cancelled) {
          return;
        }

        setExperiments(nextExperiments);
        setSummary(nextSummary);
        setAttemptPage(nextAttemptPage);
        setLoadError(null);
        setLoadState('ready');

        const stored = readActiveExperiment();

        if (
          stored !== null &&
          !nextExperiments.some(
            (experiment) => experiment.id === stored.experimentId,
          )
        ) {
          clearActiveExperiment();
          setActiveExperiment(null);
        } else {
          setActiveExperiment(stored);
        }
      } catch (error) {
        if (cancelled) {
          return;
        }

        if (isUnauthorized(error)) {
          setLoadState('unauthorized');
          return;
        }

        setLoadState('error');
        setLoadError(
          errorMessage(error, 'Research data could not be loaded.'),
        );
      }
    }

    void load();

    return () => {
      cancelled = true;
    };
  }, [apiFilters, page, ready, reloadToken]);

  const visibleExperiments = experiments.filter(
    (experiment) =>
      (appliedFilters.method === '' ||
        experiment.authMethod === appliedFilters.method) &&
      inLocalRange(experiment.createdAt, appliedFilters.from, appliedFilters.to),
  );

  const visibleAttempts = attemptPage?.attempts ?? [];
  const totalAttempts = summary?.attemptCount ?? 0;

  const applyFilters = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    if (draftFrom !== '' && draftTo !== '' && draftFrom > draftTo) {
      setFilterError('The start date must be on or before the end date.');
      return;
    }

    setFilterError(null);
    setPage(1);
    setAppliedFilters({
      method: draftMethod,
      experimentId: draftExperimentId,
      from: draftFrom,
      to: draftTo,
    });
  };

  const resetFilters = () => {
    setFilterError(null);
    setDraftMethod('');
    setDraftExperimentId('');
    setDraftFrom('');
    setDraftTo('');
    setPage(1);
    setAppliedFilters(emptyFilters);
  };

  const showExperimentResults = (experimentId: string) => {
    setFilterError(null);
    setDraftExperimentId(experimentId);
    setPage(1);
    setAppliedFilters((current) => ({ ...current, experimentId }));
  };

  const useExperiment = (experiment: ResearchExperiment) => {
    startActiveExperiment({
      experimentId: experiment.id,
      name: experiment.name,
      authMethod: experiment.authMethod,
    });
    setActiveExperiment(readActiveExperiment());
    setExperimentError(null);
    setExperimentMessage(
      `“${experiment.name}” is now the active recording experiment.`,
    );
  };

  const handleStartExperiment = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    if (experimentBusy) {
      return;
    }

    const name = experimentName.trim();

    if (name === '') {
      setExperimentError('Enter a name for the experiment.');
      return;
    }

    setExperimentBusy(true);
    setExperimentError(null);
    setExperimentMessage(null);

    try {
      const experiment = await createResearchExperiment(name, experimentMethod);
      startActiveExperiment({
        experimentId: experiment.id,
        name: experiment.name,
        authMethod: experiment.authMethod,
      });
      setActiveExperiment(readActiveExperiment());
      setExperimentName('');
      setExperimentMessage(
        `“${experiment.name}” is now the active recording experiment. Sign in with a ${methodLabel(experiment.authMethod)} account to record attempts.`,
      );
      setReloadToken((current) => current + 1);
    } catch (error) {
      if (isUnauthorized(error)) {
        redirectToLogin();
        return;
      }

      setExperimentError(
        errorMessage(error, 'The experiment could not be created.'),
      );
    } finally {
      setExperimentBusy(false);
    }
  };

  const handleClearActiveExperiment = () => {
    clearActiveExperiment();
    setActiveExperiment(null);
    setExperimentMessage('The active recording experiment was cleared.');
    setExperimentError(null);
  };

  const handleRetryPending = async () => {
    if (pendingBusy) {
      return;
    }

    setPendingBusy(true);
    setPendingMessage(null);

    try {
      const result = await flushPendingAttempts();
      setPendingCount(result.pending);
      setPendingMessage(
        result.submitted === 0
          ? 'No pending attempts could be uploaded yet. They stay on this device until a sign-in succeeds.'
          : `${result.submitted} pending ${result.submitted === 1 ? 'attempt was' : 'attempts were'} uploaded.`,
      );
      setReloadToken((current) => current + 1);
    } catch {
      setPendingMessage('Pending attempts could not be uploaded yet.');
    } finally {
      setPendingCount(pendingAttemptCount());
      setPendingBusy(false);
    }
  };

  const handleExport = async () => {
    if (exportBusy) {
      return;
    }

    setExportBusy(true);
    setExportError(null);
    setExportMessage(null);

    try {
      const { blob, filename } = await downloadResearchCsv(apiFilters);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');

      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setExportMessage(`Exported ${filename}.`);
    } catch (error) {
      if (isUnauthorized(error)) {
        setLoadState('unauthorized');
        return;
      }

      setExportError(errorMessage(error, 'The export could not be created.'));
    } finally {
      setExportBusy(false);
    }
  };

  const retryLoad = useCallback(() => {
    setLoadError(null);
    setLoadState('loading');
    setReloadToken((current) => current + 1);
  }, []);

  if (!ready) {
    return (
      <div className="dashboard-stack">
        <PageHeader
          eyebrow="Research"
          title="Authentication comparison"
          description="Compare authentication methods using measured sign-in attempts."
        />
        <Notice title="Preparing research dashboard">
          <p>Uploading pending attempts and loading your experiments…</p>
        </Notice>
      </div>
    );
  }

  if (loadState === 'unauthorized') {
    return (
      <div className="dashboard-stack">
        <PageHeader
          eyebrow="Research"
          title="Authentication comparison"
          description="Compare authentication methods using measured sign-in attempts."
        />
        <Notice title="Research data is private" tone="warning">
          <p>
            Sign in to start experiments and view only the research attempts
            associated with your account.
          </p>
          <div className="session-notice-actions">
            <a className="button button--primary" href="#/login">
              Sign in
            </a>
          </div>
        </Notice>
      </div>
    );
  }

  if (loadState === 'error' && summary === null) {
    return (
      <div className="dashboard-stack">
        <PageHeader
          eyebrow="Research"
          title="Authentication comparison"
          description="Compare authentication methods using measured sign-in attempts."
        />
        <Notice title="Research data unavailable" tone="warning">
          <p>{loadError ?? 'Research data could not be loaded.'}</p>
          <div className="session-notice-actions">
            <Button variant="secondary" onClick={retryLoad}>
              Try again
            </Button>
          </div>
        </Notice>
      </div>
    );
  }

  const methods = summary?.methods ?? [];
  const isLoading = loadState === 'loading' && summary === null;

  return (
    <div className="dashboard-stack">
      <PageHeader
        eyebrow="Research"
        title="Authentication comparison"
        description="Compare password, password + TOTP, and passkey attempts measured during real sign-ins. Metrics are descriptive; no statistical significance is implied."
      />

      {loadState === 'error' && (
        <Notice title="Some research data could not be refreshed" tone="warning">
          <p>{loadError ?? 'Research data could not be loaded.'}</p>
          <div className="session-notice-actions">
            <Button variant="secondary" onClick={retryLoad}>
              Try again
            </Button>
          </div>
        </Notice>
      )}

      {pendingCount > 0 && (
        <Notice title="Pending local uploads" tone="warning">
          <p>
            {pendingCount} recorded {pendingCount === 1 ? 'attempt is' : 'attempts are'}{' '}
            waiting on this device. They upload after a successful sign-in.
          </p>
          <div className="session-notice-actions">
            <Button
              variant="secondary"
              disabled={pendingBusy}
              onClick={() => void handleRetryPending()}
            >
              {pendingBusy ? 'Uploading…' : 'Retry upload'}
            </Button>
          </div>
        </Notice>
      )}

      {pendingMessage !== null && <Notice title="Pending uploads">{pendingMessage}</Notice>}

      <Reveal>
        <dl className="metric-grid research-overview-metrics" aria-label="Research overview">
          <div className="metric-card">
            <dt className="metric-label">
              <span className="metric-icon" data-tone="violet" aria-hidden="true">
                <Icon name="events" size={17} />
              </span>
              Recorded attempts
            </dt>
            <dd className="metric-value">
              <AnimatedNumber value={totalAttempts} format={numberFormatter.format} />
            </dd>
            <dd className="metric-detail">
              Finished attempts matching the current filters.
            </dd>
          </div>
          <div className="metric-card">
            <dt className="metric-label">
              <span className="metric-icon" data-tone="blue" aria-hidden="true">
                <Icon name="research" size={17} />
              </span>
              Experiments
            </dt>
            <dd className="metric-value">
              <AnimatedNumber value={experiments.length} format={numberFormatter.format} />
            </dd>
            <dd className="metric-detail">
              Named experiments saved for this account.
            </dd>
          </div>
          <div className="metric-card">
            <dt className="metric-label">
              <span className="metric-icon" data-tone="green" aria-hidden="true">
                <Icon name="gauge" size={17} />
              </span>
              Active experiment
            </dt>
            <dd className="metric-value research-metric-text">
              {activeExperiment === null ? 'None' : activeExperiment.name}
            </dd>
            <dd className="metric-detail">
              {activeExperiment === null
                ? 'Start or select an experiment to record attempts.'
                : `${methodLabel(activeExperiment.authMethod)} recording target.`}
            </dd>
          </div>
        </dl>
      </Reveal>

      <Reveal delay={70}>
        <div className="dashboard-grid research-setup-grid">
          <Card
            className="overview-panel research-panel"
            ariaLabel="Start a research experiment"
          >
            <div className="card-heading">
              <div>
                <h2>Start an experiment</h2>
                <p className="card-description">
                  Name the experiment and select the authentication method to study.
                </p>
              </div>
            </div>
            <div className="overview-panel-body">
              <form className="form-stack research-start-form" onSubmit={handleStartExperiment}>
                <TextField
                  id="research-name"
                  label="Experiment name"
                  placeholder="e.g., Password baseline, group A"
                  maxLength={120}
                  value={experimentName}
                  onChange={(event) => setExperimentName(event.target.value)}
                  disabled={experimentBusy}
                  required
                />
                <div className="text-field">
                  <label htmlFor="research-method">Authentication method</label>
                  <select
                    id="research-method"
                    className="input"
                    value={experimentMethod}
                    onChange={(event) =>
                      setExperimentMethod(event.target.value as ResearchMethod)
                    }
                    disabled={experimentBusy}
                  >
                    {RESEARCH_METHODS.map((method) => (
                      <option value={method} key={method}>
                        {methodLabel(method)}
                      </option>
                    ))}
                  </select>
                </div>
                {experimentError !== null && (
                  <Notice title="Experiment problem" tone="warning">
                    {experimentError}
                  </Notice>
                )}
                {experimentMessage !== null && (
                  <Notice title="Experiment status">{experimentMessage}</Notice>
                )}
                <div className="form-actions">
                  <Button type="submit" disabled={experimentBusy}>
                    {experimentBusy ? 'Starting…' : 'Start experiment'}
                  </Button>
                </div>
              </form>
            </div>
          </Card>

          <Card
            className="overview-panel overview-panel--activity research-panel"
            ariaLabel="Active experiment"
          >
            <div className="card-heading">
              <div>
                <h2>Active experiment</h2>
                <p className="card-description">
                  Attempts are measured automatically while you sign in.
                </p>
              </div>
              {activeExperiment !== null && <Badge tone="info">Recording</Badge>}
            </div>
            <div className="overview-panel-body">
              {activeExperiment === null ? (
                <p className="card-description">
                  No experiment is active. Start an experiment or choose one from
                  the history below before testing a sign-in method.
                </p>
              ) : (
                <>
                  <dl className="session-details research-active-details">
                    <div>
                      <dt>Experiment</dt>
                      <dd>{activeExperiment.name}</dd>
                    </div>
                    <div>
                      <dt>Method</dt>
                      <dd>{methodLabel(activeExperiment.authMethod)}</dd>
                    </div>
                    <div>
                      <dt>Activated</dt>
                      <dd>{formatTimestamp(activeExperiment.startedAt)}</dd>
                    </div>
                  </dl>
                  <p className="card-description">
                    Timing starts when you submit the selected method and ends
                    when the server returns a final result. Sign in with an account
                    that uses {methodLabel(activeExperiment.authMethod)}. The new
                    sign-in replaces the current session.
                  </p>
                  <div className="research-inline-actions">
                    <a className="button button--primary" href="#/login">
                      Open sign-in
                    </a>
                    <Button variant="ghost" onClick={handleClearActiveExperiment}>
                      Clear active experiment
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Card>
        </div>
      </Reveal>

      <Reveal delay={40}>
        <Card
          className="overview-panel overview-panel--filters research-panel"
          ariaLabel="Research filters"
        >
          <div className="card-heading">
            <div>
              <h2>Filters and export</h2>
              <p className="card-description">
                Apply method, experiment, or date filters to metrics, attempts, and
                CSV export.
              </p>
            </div>
          </div>
          <form className="overview-panel-body research-filter-form" onSubmit={applyFilters}>
          <div className="research-filter-grid">
            <div className="text-field">
              <label htmlFor="research-filter-method">Authentication method</label>
              <select
                id="research-filter-method"
                className="input"
                value={draftMethod}
                onChange={(event) =>
                  setDraftMethod(event.target.value as ResearchMethod | '')
                }
              >
                <option value="">All methods</option>
                {RESEARCH_METHODS.map((method) => (
                  <option value={method} key={method}>
                    {methodLabel(method)}
                  </option>
                ))}
              </select>
            </div>
            <div className="text-field">
              <label htmlFor="research-filter-experiment">Experiment</label>
              <select
                id="research-filter-experiment"
                className="input"
                value={draftExperimentId}
                onChange={(event) => setDraftExperimentId(event.target.value)}
              >
                <option value="">All experiments</option>
                {experiments.map((experiment) => (
                  <option value={experiment.id} key={experiment.id}>
                    {experiment.name} · {methodLabel(experiment.authMethod)}
                  </option>
                ))}
              </select>
            </div>
            <DateField label="From" value={draftFrom} onChange={setDraftFrom} />
            <DateField label="To" value={draftTo} onChange={setDraftTo} />
          </div>

          {filterError !== null && (
            <Notice title="Filter problem" tone="warning">
              {filterError}
            </Notice>
          )}
          {exportError !== null && (
            <Notice title="Export problem" tone="warning">
              {exportError}
            </Notice>
          )}
          {exportMessage !== null && <Notice title="Export">{exportMessage}</Notice>}

          <div className="research-filter-actions">
            <Button type="submit" variant="secondary">
              Apply filters
            </Button>
            <Button variant="ghost" onClick={resetFilters}>
              Reset
            </Button>
            <Button
              variant="secondary"
              disabled={exportBusy}
              onClick={() => void handleExport()}
            >
              {exportBusy ? 'Preparing CSV…' : 'Export CSV'}
            </Button>
            {page > 1 && (
              <Button variant="ghost" onClick={() => setPage(1)}>
                Back to first page
              </Button>
            )}
          </div>
        </form>
        </Card>
      </Reveal>

      {isLoading ? (
        <Notice title="Loading research data">
          <p>Loading experiments and measured attempts…</p>
        </Notice>
      ) : (
        <>
          <Reveal>
            <MethodMetricCards methods={methods} />
          </Reveal>

          <Reveal delay={60}>
            <div className="research-chart-grid">
            <Card className="research-chart-card" ariaLabel="Success rate by method">
              <RateChart
                title="Success rate by method"
                description="Share of recorded attempts that ended in success."
                methods={methods}
                value={(metrics) => metrics.successRate}
                tone="success"
              />
            </Card>
            <Card className="research-chart-card" ariaLabel="Failure rate by method">
              <RateChart
                title="Failure rate by method"
                description="Share of recorded attempts that ended in failure."
                methods={methods}
                value={(metrics) => metrics.failureRate}
                tone="failure"
              />
            </Card>
            <Card className="research-chart-card" ariaLabel="Average duration by method">
              <DurationChart methods={methods} />
            </Card>
            <Card className="research-chart-card" ariaLabel="Outcome distribution by method">
              <OutcomeDistributionChart methods={methods} />
            </Card>
            <Card
              className="research-chart-card research-chart-card--wide"
              ariaLabel="Attempts over time"
            >
              <AttemptsTimelineChart timeline={summary?.timeline ?? []} />
            </Card>
            <Card
              className="research-chart-card research-chart-card--wide"
              ariaLabel="Error categories by method"
            >
              <ErrorCategoryChart methods={methods} />
            </Card>
            </div>
          </Reveal>

          <Reveal delay={50}>
            <Card className="overview-panel research-panel" ariaLabel="Experiment history">
            <div className="card-heading">
              <div>
                <h2>Experiment history</h2>
                <p className="card-description">
                  Experiments are listed newest first. Use one to make it the
                  active recording target.
                </p>
              </div>
              <Badge tone="info">
                {visibleExperiments.length} of {experiments.length}
              </Badge>
            </div>
            <div className="overview-panel-body research-panel-body">
              {visibleExperiments.length === 0 ? (
                <p className="card-description">
                  No experiments match the current filters. Start a new
                  experiment above or reset the filters.
                </p>
              ) : (
                <div className="research-table-wrap">
                  <table className="research-table">
                    <caption className="research-table-caption">
                      Experiments matching the current filters
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Name</th>
                        <th scope="col">Method</th>
                        <th scope="col">Created</th>
                        <th scope="col">Attempts</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleExperiments.map((experiment) => (
                        <tr
                          key={experiment.id}
                          data-active={
                            activeExperiment?.experimentId === experiment.id
                              ? 'true'
                              : undefined
                          }
                        >
                          <td>
                            <span className="research-name">{experiment.name}</span>
                            {activeExperiment?.experimentId === experiment.id && (
                              <Badge tone="info">Active</Badge>
                            )}
                          </td>
                          <td>{methodLabel(experiment.authMethod)}</td>
                          <td>
                            <time dateTime={experiment.createdAt}>
                              {formatExperimentDate(experiment.createdAt)}
                            </time>
                          </td>
                          <td>{numberFormatter.format(experiment.attemptCount)}</td>
                          <td>
                            <div className="research-table-actions">
                              <Button
                                variant="ghost"
                                onClick={() => showExperimentResults(experiment.id)}
                              >
                                View results
                              </Button>
                              <Button
                                variant="ghost"
                                disabled={
                                  activeExperiment?.experimentId === experiment.id
                                }
                                onClick={() => useExperiment(experiment)}
                              >
                                Use for recording
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </Card>
          </Reveal>

          <Reveal delay={50}>
            <Card className="overview-panel research-panel" ariaLabel="Recorded attempts">
            <div className="card-heading">
              <div>
                <h2>Recorded attempts</h2>
                <p className="card-description">
                  One final outcome per finished attempt. Unfinished attempts are
                  not counted. Sensitive values are never stored.
                </p>
              </div>
              <Badge tone="info">
                {numberFormatter.format(attemptPage?.total ?? 0)}{' '}
                {attemptPage?.total === 1 ? 'attempt' : 'attempts'}
              </Badge>
            </div>
            <div className="overview-panel-body research-panel-body">
              {visibleAttempts.length === 0 ? (
                <p className="card-description">
                  No attempts match the current filters. Complete a sign-in with
                  the active experiment to record the first attempt.
                </p>
              ) : (
                <>
                  <div className="research-table-wrap">
                    <table className="research-table research-attempt-table">
                      <caption className="research-table-caption">
                        Finished research attempts, newest first
                      </caption>
                      <thead>
                        <tr>
                          <th scope="col">Completed (UTC)</th>
                          <th scope="col">Experiment</th>
                          <th scope="col">Method</th>
                          <th scope="col">Duration</th>
                          <th scope="col">Outcome</th>
                          <th scope="col">Error category</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleAttempts.map((attempt) => (
                          <tr key={attempt.id}>
                            <td>
                              <time dateTime={attempt.completedAt}>
                                {formatTimestamp(attempt.completedAt)}
                              </time>
                            </td>
                            <td>{attempt.experimentName ?? '—'}</td>
                            <td>{methodLabel(attempt.authMethod)}</td>
                            <td className="research-number">
                              {numberFormatter.format(attempt.durationMs)} ms
                            </td>
                            <td>
                              <span
                                className={`research-outcome research-outcome--${attempt.outcome.toLowerCase()}`}
                              >
                                {outcomeLabel(attempt.outcome)}
                              </span>
                            </td>
                            <td>{categoryLabel(attempt.errorCategory)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  <div className="session-toolbar research-pagination">
                    <Button
                      variant="ghost"
                      disabled={page <= 1}
                      onClick={() => setPage((current) => Math.max(1, current - 1))}
                    >
                      Previous
                    </Button>
                    <p className="events-page-indicator">
                      Page {attemptPage?.page ?? page} of{' '}
                      {Math.max(1, attemptPage?.totalPages ?? 0)}
                    </p>
                    <Button
                      variant="ghost"
                      disabled={
                        (attemptPage?.totalPages ?? 0) === 0 ||
                        page >= (attemptPage?.totalPages ?? 0)
                      }
                      onClick={() => setPage((current) => current + 1)}
                    >
                      Next
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Card>
          </Reveal>
        </>
      )}
    </div>
  );
}
