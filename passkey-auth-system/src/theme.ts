export type Theme = 'light' | 'dark';

const STORAGE_KEY = 'theme';
const THEME_COLORS: Record<Theme, string> = {
  light: '#F4F6FB',
  dark: '#0E1626',
};

const listeners = new Set<() => void>();
let systemListenerAttached = false;

function isTheme(value: string | null | undefined): value is Theme {
  return value === 'light' || value === 'dark';
}

export function getStoredTheme(): Theme | null {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);

    return isTheme(stored) ? stored : null;
  } catch {
    return null;
  }
}

function getSystemTheme(): Theme {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function applyToDocument(theme: Theme) {
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.style.colorScheme = theme;

  const meta = document.getElementById('theme-color');

  if (meta) {
    meta.setAttribute('content', THEME_COLORS[theme]);
  }
}

export function applyTheme(theme: Theme) {
  applyToDocument(theme);
}

export function getTheme(): Theme {
  const fromDocument = document.documentElement.dataset.theme;

  if (isTheme(fromDocument)) {
    return fromDocument;
  }

  return getStoredTheme() ?? getSystemTheme();
}

function emit() {
  listeners.forEach((listener) => listener());
}

function ensureSystemListener() {
  if (systemListenerAttached) {
    return;
  }

  systemListenerAttached = true;
  const media = window.matchMedia('(prefers-color-scheme: dark)');

  media.addEventListener('change', (event) => {
    if (getStoredTheme() !== null) {
      return;
    }

    applyToDocument(event.matches ? 'dark' : 'light');
    emit();
  });
}

export function setTheme(theme: Theme) {
  try {
    window.localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // The preference still applies for this session if storage is unavailable.
  }

  applyToDocument(theme);
  emit();
}

export function subscribeToTheme(listener: () => void) {
  ensureSystemListener();
  listeners.add(listener);

  return () => {
    listeners.delete(listener);
  };
}

export function getThemeSnapshot(): Theme {
  return getTheme();
}

export function toggleTheme(current: Theme): Theme {
  const next: Theme = current === 'dark' ? 'light' : 'dark';
  setTheme(next);

  return next;
}
