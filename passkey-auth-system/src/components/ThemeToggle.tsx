import { useTheme } from '../hooks/useTheme';
import { Icon } from './Icon';

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();

  return (
    <div className="theme-toggle" role="group" aria-label="Color theme">
      <button
        type="button"
        className="theme-toggle-option"
        aria-pressed={theme === 'light'}
        aria-label="Use light theme"
        title="Light theme"
        onClick={() => setTheme('light')}
      >
        <Icon name="sun" size={15} />
      </button>
      <button
        type="button"
        className="theme-toggle-option"
        aria-pressed={theme === 'dark'}
        aria-label="Use dark theme"
        title="Dark theme"
        onClick={() => setTheme('dark')}
      >
        <Icon name="moon" size={15} />
      </button>
    </div>
  );
}
