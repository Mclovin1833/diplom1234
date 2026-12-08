import { useState, type PointerEvent as ReactPointerEvent } from 'react';
import { createPortal } from 'react-dom';
import {
  RESEARCH_ERROR_LABELS,
  RESEARCH_METHOD_LABELS,
  RESEARCH_METHODS,
  RESEARCH_OUTCOME_LABELS,
  type ResearchMethod,
  type ResearchMethodMetrics,
  type ResearchOutcome,
  type ResearchTimelinePoint,
} from '../api/research';
import { AnimatedNumber } from './AnimatedNumber';
import { useInView } from '../hooks/useInView';

const numberFormatter = new Intl.NumberFormat('en-US');
const percentFormatter = new Intl.NumberFormat('en-US', {
  style: 'percent',
  maximumFractionDigits: 1,
});
const timelineDateFormatter = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: 'numeric',
  timeZone: 'UTC',
});

const OUTCOMES: ResearchOutcome[] = [
  'SUCCESS',
  'FAILURE',
  'CANCELLED',
  'EXPIRED',
  'ERROR',
];

function methodLabel(method: ResearchMethod): string {
  return RESEARCH_METHOD_LABELS[method];
}

function formatRate(value: number | null): string {
  return value === null ? 'No data' : percentFormatter.format(value);
}

function formatDuration(value: number | null): string {
  return value === null ? 'No data' : `${numberFormatter.format(value)} ms`;
}

function formatCount(value: number): string {
  return `${numberFormatter.format(value)} ${value === 1 ? 'attempt' : 'attempts'}`;
}

function formatTimelineDate(value: string): string {
  return timelineDateFormatter.format(new Date(`${value}T00:00:00.000Z`));
}

type ChartTooltipState = { label: string; x: number; y: number } | null;

function tooltipFromPointer(
  event: ReactPointerEvent<HTMLElement>,
  label: string,
): ChartTooltipState {
  const rect = event.currentTarget.getBoundingClientRect();
  const halfWidth = 110;
  return {
    label,
    x: Math.min(
      Math.max(rect.left + rect.width / 2, halfWidth + 8),
      window.innerWidth - halfWidth - 8,
    ),
    y: Math.max(rect.top - 8, 52),
  };
}

function ChartTooltip({ tooltip }: { tooltip: ChartTooltipState }) {
  return createPortal(
    <span
      aria-hidden="true"
      className={`research-tooltip${tooltip === null ? '' : ' research-tooltip--visible'}`}
      style={
        tooltip === null
          ? undefined
          : { left: `${tooltip.x}px`, top: `${tooltip.y}px` }
      }
    >
      {tooltip?.label}
    </span>,
    document.body,
  );
}

type RateChartProps = {
  title: string;
  description: string;
  methods: ResearchMethodMetrics[];
  value: (metrics: ResearchMethodMetrics) => number | null;
  tone: 'success' | 'failure';
};

export function RateChart({
  title,
  description,
  methods,
  value,
  tone,
}: RateChartProps) {
  const { ref, inView } = useInView<HTMLElement>();
  const hasData = methods.some((metrics) => metrics.hasData);

  return (
    <section ref={ref} className="research-chart" aria-label={title}>
      <header className="research-chart-heading">
        <h3>{title}</h3>
        <p>{description}</p>
      </header>

      {!hasData ? (
        <p className="research-chart-empty">
          No attempts have been recorded for this view.
        </p>
      ) : (
        <div className="research-chart-rows">
          {methods.map((metrics) => {
            const rate = value(metrics);
            const percentage =
              rate === null ? 0 : Math.min(100, Math.max(0, rate * 100));

            return (
              <div className="research-chart-row" key={metrics.authMethod}>
                <span className="research-chart-label">
                  {methodLabel(metrics.authMethod)}
                </span>
                <div
                  className="research-chart-track"
                  role="img"
                  aria-label={`${methodLabel(metrics.authMethod)}: ${
                    rate === null
                      ? 'no recorded attempts'
                      : percentFormatter.format(rate)
                  }`}
                >
                  {rate !== null && (
                    <span
                      className={`research-chart-fill research-chart-fill--${tone}`}
                      style={{ width: inView ? `${percentage}%` : '0%' }}
                    />
                  )}
                </div>
                <span className="research-chart-value">
                  {formatRate(rate)}
                  <small>{formatCount(metrics.totalAttempts)}</small>
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

type DurationChartProps = {
  methods: ResearchMethodMetrics[];
};

export function DurationChart({ methods }: DurationChartProps) {
  const { ref, inView } = useInView<HTMLElement>();
  const averages = methods
    .map((metrics) => metrics.averageDurationMs)
    .filter((value): value is number => value !== null);
  const maximum = Math.max(1, ...averages);
  const hasData = methods.some((metrics) => metrics.hasData);

  return (
    <section ref={ref} className="research-chart" aria-label="Average duration by method">
      <header className="research-chart-heading">
        <h3>Average duration by method</h3>
        <p>
          Mean client-measured authentication time in milliseconds. Lower is
          faster.
        </p>
      </header>

      {!hasData ? (
        <p className="research-chart-empty">
          No attempts have been recorded for this view.
        </p>
      ) : (
        <div className="research-chart-rows">
          {methods.map((metrics) => {
            const average = metrics.averageDurationMs;
            const percentage =
              average === null ? 0 : Math.min(100, (average / maximum) * 100);

            return (
              <div className="research-chart-row" key={metrics.authMethod}>
                <span className="research-chart-label">
                  {methodLabel(metrics.authMethod)}
                </span>
                <div
                  className="research-chart-track"
                  role="img"
                  aria-label={`${methodLabel(metrics.authMethod)}: ${
                    average === null
                      ? 'no recorded attempts'
                      : `${numberFormatter.format(average)} milliseconds average`
                  }`}
                >
                  {average !== null && (
                    <span
                      className="research-chart-fill research-chart-fill--duration"
                      style={{ width: inView ? `${percentage}%` : '0%' }}
                    />
                  )}
                </div>
                <span className="research-chart-value">
                  {formatDuration(average)}
                  <small>{formatCount(metrics.totalAttempts)}</small>
                </span>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

type TimelineChartProps = {
  timeline: ResearchTimelinePoint[];
};

export function AttemptsTimelineChart({ timeline }: TimelineChartProps) {
  const { ref, inView } = useInView<HTMLElement>();
  const [tooltip, setTooltip] = useState<ChartTooltipState>(null);

  if (timeline.length === 0) {
    return (
      <section ref={ref} className="research-chart" aria-label="Attempts over time">
        <header className="research-chart-heading">
          <h3>Attempts over time</h3>
          <p>Recorded attempts grouped by UTC calendar day.</p>
        </header>
        <p className="research-chart-empty">
          No attempts have been recorded for this view.
        </p>
      </section>
    );
  }

  const dailyTotals = timeline.map((point) =>
    RESEARCH_METHODS.reduce(
      (total, method) => total + point.counts[method],
      0,
    ),
  );
  const maximum = Math.max(1, ...dailyTotals);
  const middle = Math.ceil(maximum / 2);

  return (
    <section
      ref={ref}
      className="research-chart research-chart--timeline"
      aria-label="Attempts over time"
    >
      <header className="research-chart-heading">
        <h3>Attempts over time</h3>
        <p>
          Recorded attempts per UTC calendar day. Days without attempts are not
          shown.
        </p>
      </header>

      <div className="research-timeline">
        <div className="research-timeline-axis" aria-hidden="true">
          <span>{numberFormatter.format(maximum)}</span>
          <span>{numberFormatter.format(middle)}</span>
          <span>0</span>
        </div>
        <div className="research-timeline-scroll">
          <div
            className="research-timeline-plot"
            style={{ minWidth: `${timeline.length * 46}px` }}
          >
            {timeline.map((point) => {
              const total = RESEARCH_METHODS.reduce(
                (sum, method) => sum + point.counts[method],
                0,
              );

              return (
                <div className="research-timeline-day" key={point.date}>
                  <div
                    className="research-timeline-bars"
                    role="img"
                    aria-label={`${formatTimelineDate(point.date)}: ${formatCount(total)}`}
                  >
                    {RESEARCH_METHODS.map((method) => {
                      const count = point.counts[method];
                      const height = (count / maximum) * 100;

                      const tooltipLabel = `${formatTimelineDate(point.date)} · ${methodLabel(method)}: ${formatCount(count)}`;

                      return (
                        <span
                          key={method}
                          className={`research-timeline-bar research-timeline-bar--${method.toLowerCase()}`}
                          style={{ height: inView ? `${height}%` : '0%' }}
                          onPointerEnter={(event) =>
                            setTooltip(tooltipFromPointer(event, tooltipLabel))
                          }
                          onPointerLeave={() => setTooltip(null)}
                        />
                      );
                    })}
                  </div>
                  <span className="research-timeline-date">
                    {formatTimelineDate(point.date)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <ul className="research-legend" aria-label="Method legend">
        {RESEARCH_METHODS.map((method) => (
          <li key={method}>
            <span
              className={`research-legend-swatch research-legend-swatch--${method.toLowerCase()}`}
              aria-hidden="true"
            />
            {methodLabel(method)}
          </li>
        ))}
      </ul>
      <ChartTooltip tooltip={tooltip} />
    </section>
  );
}

type OutcomeChartProps = {
  methods: ResearchMethodMetrics[];
};

export function OutcomeDistributionChart({ methods }: OutcomeChartProps) {
  const { ref, inView } = useInView<HTMLElement>();
  const [tooltip, setTooltip] = useState<ChartTooltipState>(null);
  const hasData = methods.some((metrics) => metrics.hasData);

  return (
    <section ref={ref} className="research-chart" aria-label="Outcome distribution by method">
      <header className="research-chart-heading">
        <h3>Outcome distribution by method</h3>
        <p>Recorded outcomes grouped by authentication method.</p>
      </header>

      {!hasData ? (
        <p className="research-chart-empty">
          No attempts have been recorded for this view.
        </p>
      ) : (
        <>
          <div className="research-outcome-rows">
            {methods.map((metrics) => {
              const counts: Record<ResearchOutcome, number> = {
                SUCCESS: metrics.successCount,
                FAILURE: metrics.failureCount,
                CANCELLED: metrics.cancelledCount,
                EXPIRED: metrics.expiredCount,
                ERROR: metrics.errorCount,
              };

              return (
                <div className="research-outcome-row" key={metrics.authMethod}>
                  <span className="research-chart-label">
                    {methodLabel(metrics.authMethod)}
                  </span>
                  <div
                    className="research-outcome-bar"
                    role="img"
                    aria-label={`${methodLabel(metrics.authMethod)}: ${OUTCOMES.map(
                      (outcome) =>
                        `${RESEARCH_OUTCOME_LABELS[outcome]} ${counts[outcome]}`,
                    ).join(', ')}`}
                  >
                    {metrics.totalAttempts === 0 ? (
                      <span className="research-outcome-empty">No attempts</span>
                    ) : (
                      OUTCOMES.map((outcome) => {
                        const count = counts[outcome];
                        const tooltipLabel = `${methodLabel(metrics.authMethod)} · ${RESEARCH_OUTCOME_LABELS[outcome]}: ${formatCount(count)}`;

                        return count === 0 ? null : (
                          <span
                            key={outcome}
                            className={`research-outcome-segment research-outcome-segment--${outcome.toLowerCase()}`}
                            style={{
                              width: inView
                                ? `${(count / metrics.totalAttempts) * 100}%`
                                : '0%',
                            }}
                            onPointerEnter={(event) =>
                              setTooltip(tooltipFromPointer(event, tooltipLabel))
                            }
                            onPointerLeave={() => setTooltip(null)}
                          />
                        );
                      })
                    )}
                  </div>
                  <span className="research-chart-value">
                    {formatCount(metrics.totalAttempts)}
                  </span>
                </div>
              );
            })}
          </div>

          <ul className="research-legend" aria-label="Outcome legend">
            {OUTCOMES.map((outcome) => (
              <li key={outcome}>
                <span
                  className={`research-legend-swatch research-legend-swatch--${outcome.toLowerCase()}`}
                  aria-hidden="true"
                />
                {RESEARCH_OUTCOME_LABELS[outcome]}
              </li>
            ))}
          </ul>
        </>
      )}
      <ChartTooltip tooltip={tooltip} />
    </section>
  );
}

type ErrorChartProps = {
  methods: ResearchMethodMetrics[];
};

export function ErrorCategoryChart({ methods }: ErrorChartProps) {
  const { ref, inView } = useInView<HTMLElement>();
  const hasData = methods.some((metrics) => metrics.hasData);

  return (
    <section ref={ref} className="research-chart" aria-label="Error categories by method">
      <header className="research-chart-heading">
        <h3>Error categories by method</h3>
        <p>
          Safe error categories recorded for failed, cancelled, expired, or
          errored attempts.
        </p>
      </header>

      {!hasData ? (
        <p className="research-chart-empty">
          No attempts have been recorded for this view.
        </p>
      ) : (
        <div className="research-error-groups">
          {methods.map((metrics) => {
            const entries = Object.entries(metrics.errorCategories).sort(
              ([leftCategory, leftCount], [rightCategory, rightCount]) =>
                rightCount - leftCount ||
                leftCategory.localeCompare(rightCategory),
            );
            const maximum = Math.max(
              1,
              ...entries.map(([, count]) => count),
            );

            return (
              <div className="research-error-group" key={metrics.authMethod}>
                <h4>
                  {methodLabel(metrics.authMethod)}
                  <span>{formatCount(metrics.totalAttempts)}</span>
                </h4>

                {metrics.totalAttempts === 0 ? (
                  <p className="research-chart-empty">No attempts recorded.</p>
                ) : entries.length === 0 ? (
                  <p className="research-chart-empty">
                    No error categories recorded.
                  </p>
                ) : (
                  <div className="research-chart-rows">
                    {entries.map(([category, count]) => (
                      <div className="research-chart-row" key={category}>
                        <span className="research-chart-label">
                          {RESEARCH_ERROR_LABELS[
                            category as keyof typeof RESEARCH_ERROR_LABELS
                          ] ?? category}
                        </span>
                        <div
                          className="research-chart-track"
                          role="img"
                          aria-label={`${
                            RESEARCH_ERROR_LABELS[
                              category as keyof typeof RESEARCH_ERROR_LABELS
                            ] ?? category
                          }: ${formatCount(count)}`}
                        >
                          <span
                            className="research-chart-fill research-chart-fill--error"
                            style={{
                              width: inView ? `${(count / maximum) * 100}%` : '0%',
                            }}
                          />
                        </div>
                        <span className="research-chart-value">{count}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function MethodMetricCards({
  methods,
}: {
  methods: ResearchMethodMetrics[];
}) {
  return (
    <dl className="research-method-grid" aria-label="Metrics by authentication method">
      {methods.map((metrics) => (
        <div
          className="metric-card research-method-card"
          data-method={metrics.authMethod.toLowerCase()}
          key={metrics.authMethod}
        >
          <dt className="metric-label">
            <span
              className={`research-method-dot research-method-dot--${metrics.authMethod.toLowerCase()}`}
              aria-hidden="true"
            />
            {methodLabel(metrics.authMethod)}
          </dt>

          <dd className="research-method-count">
            <AnimatedNumber value={metrics.totalAttempts} format={formatCount} />
          </dd>

          <dd className="research-method-stats">
            <span>
              <strong>
                <AnimatedNumber value={metrics.successCount} format={numberFormatter.format} />
              </strong>{' '}
              success
            </span>
            <span>
              <strong>
                <AnimatedNumber value={metrics.failureCount} format={numberFormatter.format} />
              </strong>{' '}
              failure
            </span>
            <span>
              <strong>
                <AnimatedNumber
                  value={metrics.cancelledCount}
                  format={numberFormatter.format}
                />
              </strong>{' '}
              cancelled
            </span>
            <span>
              <strong>
                <AnimatedNumber value={metrics.expiredCount} format={numberFormatter.format} />
              </strong>{' '}
              expired
            </span>
            <span>
              <strong>
                <AnimatedNumber value={metrics.errorCount} format={numberFormatter.format} />
              </strong>{' '}
              error
            </span>
          </dd>

          <dd className="research-method-rates">
            <span>
              <strong>Success rate</strong>
              {formatRate(metrics.successRate)}
            </span>
            <span>
              <strong>Failure rate</strong>
              {formatRate(metrics.failureRate)}
            </span>
          </dd>

          <dd className="research-method-durations">
            <span>
              <strong>Average</strong>
              {formatDuration(metrics.averageDurationMs)}
            </span>
            <span>
              <strong>Median</strong>
              {formatDuration(metrics.medianDurationMs)}
            </span>
            <span>
              <strong>Minimum</strong>
              {formatDuration(metrics.minDurationMs)}
            </span>
            <span>
              <strong>Maximum</strong>
              {formatDuration(metrics.maxDurationMs)}
            </span>
          </dd>
        </div>
      ))}
    </dl>
  );
}
