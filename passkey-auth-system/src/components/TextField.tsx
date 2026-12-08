import { useId, type InputHTMLAttributes, type ReactNode } from 'react';

type TextFieldProps = InputHTMLAttributes<HTMLInputElement> & {
  label: string;
  hint?: string;
  trailing?: ReactNode;
};

export function TextField({
  label,
  hint,
  trailing,
  id,
  className = '',
  ...props
}: TextFieldProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const hintId = `${inputId}-hint`;
  const input = (
    <input
      {...props}
      id={inputId}
      className={`input ${className}`.trim()}
      aria-describedby={hint ? hintId : undefined}
    />
  );

  return (
    <div className="text-field">
      <label htmlFor={inputId}>{label}</label>
      {trailing ? (
        <div className="input-shell">
          {input}
          <span className="input-trailing">{trailing}</span>
        </div>
      ) : (
        input
      )}
      {hint && (
        <p className="field-hint" id={hintId}>
          {hint}
        </p>
      )}
    </div>
  );
}
