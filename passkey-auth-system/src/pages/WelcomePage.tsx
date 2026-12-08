import { useEffect } from 'react';

import { Card } from '../components/Card';
import { Icon } from '../components/Icon';
import { Reveal } from '../components/Reveal';
import { useCurrentAccount } from '../hooks/useCurrentAccount';
import { useTheme } from '../hooks/useTheme';
import '../styles/welcome.css';

const authMethods = [
  {
    name: 'Password',
    description: 'Traditional password-based authentication.',
  },
  {
    name: 'Password + TOTP',
    description:
      'Two-factor authentication using a time-based one-time password.',
  },
  {
    name: 'Passkey (WebAuthn)',
    description:
      'Passwordless authentication based on public-key cryptography.',
  },
];

function WelcomeThemeToggle() {
  const { theme, setTheme } = useTheme();
  const nextTheme = theme === 'dark' ? 'light' : 'dark';
  const label =
    nextTheme === 'light' ? 'Switch to light theme' : 'Switch to dark theme';

  return (
    <button
      type="button"
      className="welcome-theme-toggle"
      aria-label={label}
      title={label}
      onClick={() => setTheme(nextTheme)}
    >
      <Icon name={nextTheme === 'light' ? 'sun' : 'moon'} size={18} />
    </button>
  );
}

export function WelcomePage() {
  const { state } = useCurrentAccount();

  useEffect(() => {
    if (state === 'authenticated') {
      window.location.hash = '#/dashboard';
    }
  }, [state]);

  return (
    <main className="welcome-page">
      <section className="welcome-hero" aria-labelledby="welcome-title">
        <div className="welcome-hero-copy">
          <p className="welcome-brand">
            <span className="welcome-brand-mark" aria-hidden="true">
              <Icon name="passkey" size={19} strokeWidth={1.8} />
            </span>
            <span className="welcome-brand-name">Passkey Security Center</span>
          </p>
          <h1 id="welcome-title">
            <span className="welcome-title-line welcome-title-line--accent">
              Beyond Passwords.
            </span>
            <span className="welcome-title-line">
              Towards Stronger Authentication.
            </span>
          </h1>
          <p className="welcome-lead">
            An academic research platform for exploring and comparing modern
            authentication methods.
          </p>
          <div className="welcome-actions">
            <a className="button button--primary" href="#/register">
              <span>Create Account</span>
              <Icon name="arrowRight" size={15} />
            </a>
            <a className="button button--secondary" href="#/login">
              <span>Sign In</span>
            </a>
          </div>
        </div>
      </section>

      <div className="welcome-content">
        <Reveal>
          <div className="section-heading">
            <div>
              <h2>Authentication Methods</h2>
            </div>
          </div>
        </Reveal>

        <Reveal delay={60}>
          <Card className="welcome-section-card" ariaLabel="Authentication Methods">
            <div className="overview-panel-body">
              <ul className="method-list welcome-method-list">
                {authMethods.map((method, index) => (
                  <li key={method.name}>
                    <span className="method-number">
                      {String(index + 1).padStart(2, '0')}
                    </span>
                    <div>
                      <h3>{method.name}</h3>
                      <p>{method.description}</p>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </Card>
        </Reveal>

        <Reveal delay={80}>
          <Card className="welcome-section-card" ariaLabel="About the Project">
            <div className="card-heading">
              <div>
                <h2>About the Project</h2>
              </div>
            </div>
            <div className="overview-panel-body">
              <p className="welcome-copy">
                Passkey Security Center is an academic research platform
                designed to explore and evaluate modern authentication
                technologies. It provides an environment for comparing
                traditional password authentication, password-based
                authentication with TOTP, and passwordless authentication using
                Passkeys.
              </p>
            </div>
          </Card>
        </Reveal>

        <Reveal delay={100}>
          <Card className="welcome-section-card" ariaLabel="Why Passkeys?">
            <div className="card-heading">
              <div>
                <h2>Why Passkeys?</h2>
              </div>
            </div>
            <div className="overview-panel-body">
              <p className="welcome-copy">
                Passkeys use public-key cryptography to provide
                phishing-resistant authentication. Users authenticate using
                cryptographic credentials protected by their devices.
              </p>
            </div>
          </Card>
        </Reveal>

        <Reveal delay={120}>
          <Card
            className="welcome-section-card"
            ariaLabel="Research & Evaluation"
          >
            <div className="card-heading">
              <div>
                <h2>Research &amp; Evaluation</h2>
              </div>
            </div>
            <div className="overview-panel-body">
              <p className="welcome-copy">
                The platform provides an environment for exploring
                authentication methods and comparing their security
                characteristics, usability, and authentication performance.
              </p>
            </div>
          </Card>
        </Reveal>
      </div>

      <WelcomeThemeToggle />
    </main>
  );
}
