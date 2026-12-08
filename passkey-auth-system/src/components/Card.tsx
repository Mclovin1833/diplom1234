import type { ReactNode } from 'react';

type CardProps = {
  children: ReactNode;
  className?: string;
  ariaLabel?: string;
};

export function Card({ children, className = '', ariaLabel }: CardProps) {
  return (
    <section className={`card ${className}`.trim()} aria-label={ariaLabel}>
      {children}
    </section>
  );
}
