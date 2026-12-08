import { useEffect, useRef, useState, type ReactNode } from 'react';

import { checkBackendHealth, type BackendStatus } from '../api/health';
import { logout } from '../api/session';
import { useCurrentAccount } from '../hooks/useCurrentAccount';
import {
  NAVIGATION_GROUPS,
  PAGE_TITLES,
  PUBLIC_NAVIGATION_GROUPS,
} from '../navigation';
import type { AppRoute } from '../routes';
import { Icon } from './Icon';
import { ThemeToggle } from './ThemeToggle';

type AppShellProps = {
  children: ReactNode;
  currentRoute: AppRoute;
};

const backendStatusLabel: Record<BackendStatus, string> = {
  checking: 'Checking service',
  connected: 'Service online',
  unavailable: 'Service unavailable',
};

function accountInitials(label: string): string {
  const trimmed = label.trim();

  return trimmed.length === 0 ? '?' : trimmed.slice(0, 1).toUpperCase();
}

export function AppShell({ children, currentRoute }: AppShellProps) {
  const workspace = useRef<HTMLElement>(null);
  const [backendStatus, setBackendStatus] = useState<BackendStatus>('checking');
  const [isSigningOut, setIsSigningOut] = useState(false);
  const isPublicRoute = currentRoute === 'login' || currentRoute === 'register';
  const { account, state: accountState, reload } = useCurrentAccount({
    enabled: !isPublicRoute,
  });

  useEffect(() => {
    const controller = new AbortController();

    checkBackendHealth(controller.signal)
      .then(() => {
        if (!controller.signal.aborted) {
          setBackendStatus('connected');
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setBackendStatus('unavailable');
        }
      });

    return () => controller.abort();
  }, []);

  async function handleSignOut() {
    if (isSigningOut) {
      return;
    }

    setIsSigningOut(true);

    try {
      await logout();
    } catch {
      // The session may already be gone; continue to the sign-in screen.
    } finally {
      window.location.hash = '#/login';
      await reload();
      setIsSigningOut(false);
    }
  }

  const accountLabel =
    account?.user.displayName?.trim() || account?.user.email || 'Signed in';
  const navigationGroups =
    accountState === 'public' ? PUBLIC_NAVIGATION_GROUPS : NAVIGATION_GROUPS;
  const homeHref = accountState === 'authenticated' ? '#/dashboard' : '#/welcome';

  return (
    <div className="app-shell">
      <a
        className="skip-link"
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          workspace.current?.focus();
        }}
      >
        Skip to content
      </a>

      <aside className="sidebar">
        <a
          className="brand"
          href={homeHref}
          aria-label="Passkey Security Center home"
        >
          <span className="brand-mark" aria-hidden="true">
            <Icon name="passkey" size={21} strokeWidth={1.9} />
          </span>
          <span className="brand-copy">
            <span className="brand-title">Passkey</span>
            <span className="brand-subtitle">Security Center</span>
          </span>
        </a>

        <nav className="primary-nav" aria-label="Primary navigation">
          {navigationGroups.map((group) => (
            <div className="nav-group" key={group.label}>
              <p className="nav-group-label">{group.label}</p>
              <ul className="nav-list">
                {group.items.map((item) => (
                  <li key={item.route}>
                    <a
                      href={`#/${item.route}`}
                      className="nav-link"
                      aria-current={
                        currentRoute === item.route ? 'page' : undefined
                      }
                      title={item.label}
                    >
                      <span className="nav-icon" aria-hidden="true">
                        <Icon name={item.icon} />
                      </span>
                      <span className="nav-label">{item.label}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span
            className="status-pill"
            data-status={backendStatus}
            role="status"
            aria-live="polite"
          >
            <span className="status-dot" aria-hidden="true" />
            {backendStatusLabel[backendStatus]}
          </span>
          <p className="sidebar-note">WebAuthn research prototype</p>
          <p className="sidebar-credit">Kubekova Alfiya · Alzhan Nurshat</p>
        </div>
      </aside>

      <div className="shell-main">
        <header className="topbar">
          <nav className="breadcrumbs" aria-label="Breadcrumb">
            <span className="breadcrumb-root">Passkey Security Center</span>
            <span className="breadcrumb-separator" aria-hidden="true">
              /
            </span>
            <span className="breadcrumb-current">{PAGE_TITLES[currentRoute]}</span>
          </nav>

          <div className="topbar-actions">
            <ThemeToggle />

            {accountState === 'authenticated' && account !== null ? (
              <div className="account-chip">
                <span className="account-avatar" aria-hidden="true">
                  {accountInitials(accountLabel)}
                </span>
                <span className="account-email" title={account.user.email}>
                  {account.user.email}
                </span>
                <button
                  type="button"
                  className="icon-button"
                  onClick={() => void handleSignOut()}
                  disabled={isSigningOut}
                  aria-label="Sign out"
                  title="Sign out"
                >
                  <Icon name="logout" size={16} />
                </button>
              </div>
            ) : accountState === 'loading' ? (
              <span className="account-chip account-chip--loading" aria-label="Checking session">
                <span className="account-avatar account-avatar--empty" />
                <span className="account-skeleton" />
              </span>
            ) : null}
          </div>
        </header>

        <main className="page-container" id="main-content" ref={workspace} tabIndex={-1}>
          <div className="route-view" key={currentRoute}>
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
