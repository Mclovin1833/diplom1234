import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { AppShell } from './components/AppShell';
import { CredentialsPage } from './pages/CredentialsPage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { ResearchDashboardPage } from './pages/ResearchDashboardPage';
import { SecurityEventsPage } from './pages/SecurityEventsPage';
import { SessionsPage } from './pages/SessionsPage';
import { SettingsPage } from './pages/SettingsPage';
import { WelcomePage } from './pages/WelcomePage';
import { PAGE_TITLES } from './navigation';
import { routeFromHash, type AppRoute } from './routes';

type ViewTransitionDocument = Document & {
  startViewTransition?: (callback: () => void) => { finished: Promise<void> };
};

export function App() {
  const [route, setRoute] = useState<AppRoute>(() => routeFromHash(window.location.hash));
  const routeRef = useRef(route);

  const navigateTo = useCallback((nextRoute: AppRoute) => {
    if (nextRoute === routeRef.current) {
      return;
    }

    routeRef.current = nextRoute;
    const commit = () => {
      flushSync(() => setRoute(nextRoute));
    };
    const viewDocument = document as ViewTransitionDocument;
    const reducedMotion = window.matchMedia(
      '(prefers-reduced-motion: reduce)',
    ).matches;

    if (
      !reducedMotion &&
      typeof viewDocument.startViewTransition === 'function'
    ) {
      try {
        const transition = viewDocument.startViewTransition(commit);
        void transition.finished.catch(() => undefined);
        return;
      } catch {
        // Fall through to the keyed route animation.
      }
    }

    commit();
  }, []);

  useEffect(() => {
    const handleHashChange = () => {
      navigateTo(routeFromHash(window.location.hash));
    };

    window.addEventListener('hashchange', handleHashChange);

    return () => window.removeEventListener('hashchange', handleHashChange);
  }, [navigateTo]);

  useEffect(() => {
    document.title = `${PAGE_TITLES[route]} · Passkey Security Center`;
  }, [route]);

  if (route === 'welcome') {
    return <WelcomePage />;
  }

  return (
    <AppShell currentRoute={route}>
      {route === 'register' && <RegisterPage />}
      {route === 'dashboard' && <DashboardPage />}
      {route === 'sessions' && <SessionsPage />}
      {route === 'credentials' && <CredentialsPage />}
      {route === 'security-events' && <SecurityEventsPage />}
      {route === 'settings' && <SettingsPage />}
      {route === 'research' && <ResearchDashboardPage />}
      {route === 'login' && <LoginPage />}
    </AppShell>
  );
}
