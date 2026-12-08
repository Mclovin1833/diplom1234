import type { IconName } from './components/Icon';
import type { AppRoute } from './routes';

export const PAGE_TITLES: Record<AppRoute, string> = {
  welcome: 'Welcome',
  login: 'Sign in',
  register: 'Create account',
  dashboard: 'Overview',
  sessions: 'Sessions',
  credentials: 'Passkeys',
  'security-events': 'Security events',
  settings: 'Settings',
  research: 'Authentication comparison',
};

export type NavigationGroup = {
  label: string;
  items: {
    route: AppRoute;
    label: string;
    icon: IconName;
  }[];
};

export const NAVIGATION_GROUPS: NavigationGroup[] = [
  {
    label: 'Account',
    items: [
      { route: 'dashboard', label: 'Overview', icon: 'overview' },
      { route: 'credentials', label: 'Passkeys', icon: 'passkeys' },
      { route: 'sessions', label: 'Sessions', icon: 'sessions' },
    ],
  },
  {
    label: 'Security',
    items: [
      { route: 'security-events', label: 'Security events', icon: 'events' },
      { route: 'settings', label: 'Settings', icon: 'settings' },
    ],
  },
  {
    label: 'Research',
    items: [
      { route: 'research', label: 'Authentication comparison', icon: 'research' },
    ],
  },
];

export const PUBLIC_NAVIGATION_GROUPS: NavigationGroup[] = [
  {
    label: 'Access',
    items: [
      { route: 'login', label: 'Sign in', icon: 'login' },
      { route: 'register', label: 'Create account', icon: 'register' },
    ],
  },
];
