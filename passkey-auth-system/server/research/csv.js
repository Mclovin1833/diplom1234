const timestampFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'medium',
  timeZone: 'UTC',
});

const FORMULA_PREFIX = /^[=+\-@\t\r]/;

export function formatCsvTimestamp(value) {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return '';
  }

  return `${timestampFormatter.format(date)} UTC`;
}

function escapeCsvValue(value) {
  let text = value === null || value === undefined ? '' : String(value);

  if (FORMULA_PREFIX.test(text)) {
    text = `'${text}`;
  }

  return `"${text.replaceAll('"', '""')}"`;
}

export function serializeResearchCsv(rows) {
  const header = [
    'Experiment ID',
    'Experiment name',
    'Authentication method',
    'Attempt timestamp (UTC)',
    'Authentication duration (ms)',
    'Outcome',
    'Error category',
  ];
  const lines = rows.map((row) => [
    row.experimentId,
    row.experimentName,
    row.authMethod,
    formatCsvTimestamp(row.completedAt),
    row.durationMs,
    row.outcome,
    row.errorCategory ?? '',
  ]);

  return [header, ...lines]
    .map((line) => line.map(escapeCsvValue).join(','))
    .join('\r\n')
    .concat('\r\n');
}
