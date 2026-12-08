import type { ButtonHTMLAttributes, ReactNode } from 'react';

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  children: ReactNode;
  variant?: 'primary' | 'secondary' | 'ghost';
  fullWidth?: boolean;
  placeholder?: boolean;
};

export function Button({
  children,
  variant = 'primary',
  fullWidth = false,
  placeholder = false,
  className = '',
  disabled = false,
  type = 'button',
  ...props
}: ButtonProps) {
  const classes = [
    'button',
    `button--${variant}`,
    fullWidth ? 'button--full-width' : '',
    placeholder ? 'button--placeholder' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <button
      {...props}
      type={type}
      className={classes}
      disabled={disabled || placeholder}
      data-placeholder={placeholder || undefined}
    >
      <span>{children}</span>
      {placeholder && <span className="button-placeholder">Placeholder</span>}
    </button>
  );
}
