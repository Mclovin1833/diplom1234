export type AppRoute =
  | 'welcome'
  | 'login'
  | 'register'
  | 'dashboard'
  | 'sessions'
  | 'credentials'
  | 'security-events'
  | 'settings'
  | 'research';

export function routeFromHash(hash: string): AppRoute {
  const route = hash.replace(/^#\/?/, '').replace(/\/$/, '');

  if (
    route === 'welcome' ||
    route === 'login' ||
    route === 'register' ||
    route === 'dashboard' ||
    route === 'sessions' ||
    route === 'credentials' ||
    route === 'security-events' ||
    route === 'settings' ||
    route === 'research'
  ) {
    return route;
  }

  return 'welcome';
}
