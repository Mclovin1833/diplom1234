import { useCurrentAccount } from '../hooks/useCurrentAccount';
import { useTheme } from '../hooks/useTheme';
import type { Theme } from '../theme';

import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { Icon } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { PasswordSecurityPanel } from '../components/PasswordSecurityPanel';
import { Reveal } from '../components/Reveal';
import { TotpSecurityPanel } from '../components/TotpSecurityPanel';

const appearanceOptions: {
  value: Theme;
  label: string;
  description: string;
  icon: 'sun' | 'moon';
}[] = [
  {
    value: 'light',
    label: 'Light',
    description: 'Cool, bright surfaces for daytime use.',
    icon: 'sun',
  },
  {
    value: 'dark',
    label: 'Dark',
    description: 'Midnight navy and indigo surfaces for low light.',
    icon: 'moon',
  },
];

export function SettingsPage() {
  const { account, state, error, reload } = useCurrentAccount();
  const { theme, setTheme } = useTheme();

  return (
    <div className="settings-stack">
      <PageHeader
        eyebrow="Account security"
        title="Settings"
        description="Manage your password, two-factor authentication, and appearance."
      />

      {state === 'error' && (
        <Notice title="Account settings unavailable" tone="warning">
          <p>{error ?? 'Your account details could not be loaded.'}</p>
          <div className="session-notice-actions">
            <Button variant="secondary" onClick={() => void reload()}>
              Try again
            </Button>
          </div>
        </Notice>
      )}

      {state === 'public' && (
        <Notice title="Sign in required">
          <p>Sign in to manage the security settings for your account.</p>
          <div className="session-notice-actions">
            <a className="button button--primary" href="#/login">
              <span>Sign in</span>
            </a>
          </div>
        </Notice>
      )}

      {state === 'loading' && (
        <div className="settings-grid" aria-busy="true" aria-label="Loading settings">
          {[0, 1, 2].map((row) => (
            <Card className="overview-panel" key={row}>
              <div className="overview-panel-body">
                <span className="skeleton" style={{ width: '38%', height: 14 }} />
                <span className="skeleton" style={{ width: '86%', height: 10 }} />
                <span className="skeleton" style={{ width: '64%', height: 10 }} />
              </div>
            </Card>
          ))}
        </div>
      )}

      {state === 'authenticated' && account !== null && (
        <div className="settings-grid">
          <Reveal className="settings-column">
            <Card className="overview-panel" ariaLabel="Appearance">
              <div className="card-heading">
                <div>
                  <h2>Appearance</h2>
                  <p className="card-description">
                    Your choice is saved on this device and applies across the prototype.
                  </p>
                </div>
                <Badge tone="info">{theme === 'light' ? 'Light' : 'Dark'}</Badge>
              </div>
              <div className="overview-panel-body">
                <div className="appearance-options" role="group" aria-label="Color theme">
                  {appearanceOptions.map((option) => (
                    <button
                      type="button"
                      className="appearance-option"
                      aria-pressed={theme === option.value}
                      key={option.value}
                      onClick={() => setTheme(option.value)}
                    >
                      <span className="appearance-option-icon" aria-hidden="true">
                        <Icon name={option.icon} size={18} />
                      </span>
                      <span>
                        <strong>{option.label}</strong>
                        <small>{option.description}</small>
                      </span>
                      {theme === option.value && (
                        <Icon name="check" size={16} strokeWidth={2} />
                      )}
                    </button>
                  ))}
                </div>
              </div>
            </Card>

            <PasswordSecurityPanel
              hasPassword={account.hasPassword}
              onPasswordChanged={() => undefined}
            />
          </Reveal>

          <Reveal className="settings-column" delay={70}>
            <TotpSecurityPanel hasPassword={account.hasPassword} />

            <Card className="overview-panel" ariaLabel="Account details">
              <div className="card-heading">
                <h2>Account</h2>
              </div>
              <div className="overview-panel-body">
                <dl className="settings-account-list">
                  <div>
                    <dt>Email</dt>
                    <dd>{account.user.email}</dd>
                  </div>
                  <div>
                    <dt>Display name</dt>
                    <dd>{account.user.displayName ?? 'Not set'}</dd>
                  </div>
                </dl>
                <p className="card-description">
                  Profile details are read-only in this research prototype.
                </p>
              </div>
            </Card>
          </Reveal>
        </div>
      )}
    </div>
  );
}
