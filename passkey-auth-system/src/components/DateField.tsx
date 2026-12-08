import { useEffect, useId, useMemo, useRef, useState } from 'react';

import { Icon } from './Icon';

type DateFieldProps = {
  id?: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  hint?: string;
  disabled?: boolean;
};

const displayFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeZone: 'UTC',
});
const monthFormatter = new Intl.DateTimeFormat('en-US', {
  month: 'long',
  year: 'numeric',
  timeZone: 'UTC',
});
const fullDateFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'full',
  timeZone: 'UTC',
});
const WEEKDAYS = Array.from({ length: 7 }, (_, index) =>
  new Intl.DateTimeFormat('en-US', {
    weekday: 'short',
    timeZone: 'UTC',
  }).format(new Date(Date.UTC(2024, 0, 7 + index))),
);

function parseDateValue(value: string): Date | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return null;
  }

  const [year, month, day] = value.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    return null;
  }

  return date;
}

function formatDateValue(year: number, month: number, day: number): string {
  return [
    String(year).padStart(4, '0'),
    String(month + 1).padStart(2, '0'),
    String(day).padStart(2, '0'),
  ].join('-');
}

function todayValue(): string {
  const now = new Date();

  return formatDateValue(now.getFullYear(), now.getMonth(), now.getDate());
}

function initialView(value: string): { year: number; month: number } {
  const parsed = parseDateValue(value);
  const date = parsed ?? new Date();

  return {
    year: date.getUTCFullYear(),
    month: date.getUTCMonth(),
  };
}

export function DateField({
  id,
  label,
  value,
  onChange,
  hint,
  disabled = false,
}: DateFieldProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const hintId = `${inputId}-hint`;
  const dialogId = `${inputId}-dialog`;
  const rootRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const [isOpen, setIsOpen] = useState(false);
  const [view, setView] = useState(() => initialView(value));

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    function handlePointerDown(event: MouseEvent) {
      if (
        rootRef.current !== null &&
        event.target instanceof Node &&
        !rootRef.current.contains(event.target)
      ) {
        setIsOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setIsOpen(false);
      }
    }

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    dialogRef.current?.focus();

    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const days = useMemo(() => {
    const firstOfMonth = Date.UTC(view.year, view.month, 1);
    const startOffset = new Date(firstOfMonth).getUTCDay();
    const start = firstOfMonth - startOffset * 86_400_000;
    const today = todayValue();

    return Array.from({ length: 42 }, (_, index) => {
      const date = new Date(start + index * 86_400_000);
      const year = date.getUTCFullYear();
      const month = date.getUTCMonth();
      const day = date.getUTCDate();
      const dateValue = formatDateValue(year, month, day);

      return {
        dateValue,
        day,
        isOutside: month !== view.month,
        isSelected: dateValue === value,
        isToday: dateValue === today,
        label: fullDateFormatter.format(date),
      };
    });
  }, [value, view]);

  const selectedDate = parseDateValue(value);
  const displayValue =
    selectedDate === null ? '' : displayFormatter.format(selectedDate);
  const monthLabel = monthFormatter.format(
    new Date(Date.UTC(view.year, view.month, 1)),
  );

  function moveMonth(offset: number) {
    const next = new Date(Date.UTC(view.year, view.month + offset, 1));

    setView({
      year: next.getUTCFullYear(),
      month: next.getUTCMonth(),
    });
  }

  function openPicker() {
    setView(initialView(value));
    setIsOpen(true);
  }

  function choose(dateValue: string) {
    onChange(dateValue);
    setIsOpen(false);
  }

  return (
    <div className="text-field date-field" ref={rootRef}>
      <label htmlFor={inputId}>{label}</label>
      <button
        type="button"
        id={inputId}
        className="input date-field-trigger"
        aria-haspopup="dialog"
        aria-expanded={isOpen}
        aria-controls={isOpen ? dialogId : undefined}
        aria-describedby={hint === undefined ? undefined : hintId}
        disabled={disabled}
        onClick={() => {
          if (isOpen) {
            setIsOpen(false);
          } else {
            openPicker();
          }
        }}
      >
        <span className={displayValue === '' ? 'date-field-placeholder' : ''}>
          {displayValue === '' ? 'Select date' : displayValue}
        </span>
        <span className="date-field-icon" aria-hidden="true">
          <Icon name="chevronDown" size={14} />
        </span>
      </button>

      {isOpen && (
        <div
          className="date-field-popover"
          id={dialogId}
          role="dialog"
          aria-label={`Choose ${label.toLowerCase()}`}
          ref={dialogRef}
          tabIndex={-1}
          lang="en-US"
        >
          <div className="date-field-header">
            <button
              type="button"
              className="date-field-nav"
              aria-label="Previous month"
              title="Previous month"
              onClick={() => moveMonth(-1)}
            >
              <Icon name="chevronLeft" size={16} />
            </button>
            <h3>{monthLabel}</h3>
            <button
              type="button"
              className="date-field-nav"
              aria-label="Next month"
              title="Next month"
              onClick={() => moveMonth(1)}
            >
              <Icon name="chevronRight" size={16} />
            </button>
          </div>

          <div className="date-field-weekdays" aria-hidden="true">
            {WEEKDAYS.map((weekday) => (
              <span key={weekday}>{weekday}</span>
            ))}
          </div>

          <div className="date-field-grid" role="grid" aria-label={monthLabel}>
            {days.map((day) => (
              <button
                type="button"
                key={day.dateValue}
                className={[
                  'date-field-day',
                  day.isOutside ? 'date-field-day--outside' : '',
                  day.isSelected ? 'date-field-day--selected' : '',
                  day.isToday ? 'date-field-day--today' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
                role="gridcell"
                aria-label={day.label}
                aria-selected={day.isSelected}
                aria-current={day.isToday ? 'date' : undefined}
                onClick={() => choose(day.dateValue)}
              >
                {day.day}
              </button>
            ))}
          </div>

          <div className="date-field-footer">
            <button
              type="button"
              className="button button--ghost date-field-action"
              onClick={() => choose(todayValue())}
            >
              <span>Today</span>
            </button>
            <button
              type="button"
              className="button button--ghost date-field-action"
              disabled={value === ''}
              onClick={() => choose('')}
            >
              <span>Clear</span>
            </button>
          </div>
        </div>
      )}

      {hint && (
        <p className="field-hint" id={hintId}>
          {hint}
        </p>
      )}
    </div>
  );
}
