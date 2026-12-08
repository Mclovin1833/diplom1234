import { useEffect, useRef, useState } from 'react';

import { useInView } from '../hooks/useInView';

type AnimatedNumberProps = {
  value: number;
  format?: (value: number) => string;
  className?: string;
  duration?: number;
};

export function AnimatedNumber({
  value,
  format = (current) => String(current),
  className,
  duration = 720,
}: AnimatedNumberProps) {
  const { ref, inView } = useInView<HTMLSpanElement>();
  const [display, setDisplay] = useState(0);
  const previous = useRef(0);

  useEffect(() => {
    if (!inView) {
      return;
    }

    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      previous.current = value;
      setDisplay(value);
      return;
    }

    const from = previous.current;
    const start = performance.now();
    let frame = 0;

    const step = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);

      setDisplay(Math.round(from + (value - from) * eased));

      if (progress < 1) {
        frame = requestAnimationFrame(step);
      } else {
        previous.current = value;
      }
    };

    frame = requestAnimationFrame(step);

    return () => cancelAnimationFrame(frame);
  }, [duration, inView, value]);

  return (
    <span ref={ref} className={className} aria-label={format(value)}>
      <span aria-hidden="true">{format(display)}</span>
    </span>
  );
}
