import {
  useCallback,
  useEffect,
  useState,
  type CSSProperties,
} from 'react';

import { ApiError } from '../api/client';
import {
  listCredentials,
  renameCredential,
  revokeCredential,
  type CredentialAttachment,
  type CredentialDeviceType,
  type CredentialSummary,
} from '../api/credentials';

import { Badge } from '../components/Badge';
import { Button } from '../components/Button';
import { Card } from '../components/Card';
import { Icon } from '../components/Icon';
import { Notice } from '../components/Notice';
import { PageHeader } from '../components/PageHeader';
import { TextField } from '../components/TextField';

const dateTimeFormatter = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
});

const attachmentLabels: Record<
  Exclude<CredentialAttachment, null>,
  string
> = {
  PLATFORM: 'Platform',
  CROSS_PLATFORM: 'Cross-platform',
};

const deviceTypeLabels: Record<CredentialDeviceType, string> = {
  SINGLE_DEVICE: 'Single-device',
  MULTI_DEVICE: 'Multi-device',
  UNKNOWN: 'Unknown',
};

function formatDateTime(value: string): string {
  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? value : dateTimeFormatter.format(date);
}

function redirectToLogin() {
  window.location.hash = '#/login';
}

export function CredentialsPage() {
  const [credentials, setCredentials] = useState<CredentialSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [confirmingId, setConfirmingId] = useState<string | null>(null);

  const handleUnauthorized = useCallback(() => {
    setError('Your session has expired. Sign in again.');
    redirectToLogin();
  }, []);

  const loadCredentials = useCallback(async () => {
    try {
      const nextCredentials = await listCredentials();
      setCredentials(nextCredentials);
      setError(null);
    } catch (loadError) {
      if (loadError instanceof ApiError && loadError.status === 401) {
        handleUnauthorized();
        return;
      }

      setCredentials([]);
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Passkeys could not be loaded.',
      );
    }
  }, [handleUnauthorized]);

  useEffect(() => {
    void loadCredentials();
  }, [loadCredentials]);

  const handleActionError = (actionError: unknown, fallback: string) => {
    if (actionError instanceof ApiError && actionError.status === 401) {
      handleUnauthorized();
      return;
    }

    setError(
      actionError instanceof Error ? actionError.message : fallback,
    );
  };

  const startRename = (credential: CredentialSummary) => {
    setRenamingId(credential.id);
    setRenameValue(credential.name);
    setConfirmingId(null);
    setError(null);
    setMessage(null);
  };

  const cancelRename = () => {
    setRenamingId(null);
    setRenameValue('');
  };

  const submitRename = async (credential: CredentialSummary) => {
    const nextName = renameValue.trim();

    if (nextName.length === 0) {
      setError('Enter a name for this passkey.');
      return;
    }

    setPending(`rename:${credential.id}`);
    setError(null);
    setMessage(null);

    try {
      await renameCredential(credential.id, nextName);
      await loadCredentials();
      setRenamingId(null);
      setRenameValue('');
      setMessage('The passkey was renamed.');
    } catch (actionError) {
      handleActionError(actionError, 'The passkey could not be renamed.');
    } finally {
      setPending(null);
    }
  };

  const confirmRevoke = async (credential: CredentialSummary) => {
    setPending(`revoke:${credential.id}`);
    setError(null);
    setMessage(null);

    try {
      await revokeCredential(credential.id);
      await loadCredentials();
      setConfirmingId(null);
      setMessage('The selected passkey was revoked.');
    } catch (actionError) {
      handleActionError(actionError, 'The passkey could not be revoked.');
    } finally {
      setPending(null);
    }
  };

  const busy = pending !== null;
  const activeCount =
    credentials?.filter((credential) => credential.status === 'ACTIVE').length ?? 0;

  return (
    <div className="dashboard-stack">
      <PageHeader
        eyebrow="Account"
        title="Passkeys"
        description="Review, rename, and revoke the passkeys registered to this account."
      />

      {error && (
        <Notice title="Passkey management" tone="warning">
          <p>{error}</p>
          {credentials !== null && credentials.length === 0 && (
            <div className="session-notice-actions">
              <Button
                variant="secondary"
                onClick={() => {
                  setCredentials(null);
                  setError(null);
                  void loadCredentials();
                }}
              >
                Try again
              </Button>
            </div>
          )}
        </Notice>
      )}

      {message && (
        <Notice title="Passkeys updated" tone="success">
          <p>{message}</p>
        </Notice>
      )}

      <Card className="overview-panel session-panel" ariaLabel="Registered passkeys">
        <div className="card-heading">
          <div>
            <h2>Registered passkeys</h2>
            <p className="card-description">
              Revoked passkeys remain listed for your records but can no longer sign in.
            </p>
          </div>
          {credentials !== null && (
            <Badge tone="info">
              {credentials.length} {credentials.length === 1 ? 'passkey' : 'passkeys'}
            </Badge>
          )}
        </div>

        <div
          className="overview-panel-body session-panel-body"
          aria-busy={busy}
        >
          {credentials === null ? (
            <ul className="session-list session-list--skeleton" aria-label="Loading passkeys">
              {[0, 1].map((row) => (
                <li className="session-row" key={row}>
                  <div className="session-top">
                    <span
                      className="skeleton"
                      style={{ width: 36, height: 36, borderRadius: 10 }}
                    />
                    <span className="skeleton" style={{ width: 148, height: 12 }} />
                  </div>
                  <span className="skeleton" style={{ width: '64%', height: 9 }} />
                </li>
              ))}
            </ul>
          ) : credentials.length === 0 ? (
            error !== null ? (
              <p className="card-description">Passkeys are unavailable right now.</p>
            ) : (
              <div className="empty-state">
                <span className="empty-state-icon" aria-hidden="true">
                  <Icon name="passkey" size={20} />
                </span>
                <strong>No passkeys registered</strong>
                <p>
                  Register a passkey from the registration page to sign in without a shared
                  secret.
                </p>
                <a className="button button--secondary" href="#/register">
                  Add a passkey
                  <Icon name="arrowRight" size={15} />
                </a>
              </div>
            )
          ) : (
            <ul className="session-list" aria-label="Registered passkeys">
              {credentials.map((credential, index) => {
                const isActive = credential.status === 'ACTIVE';
                const isRenaming = renamingId === credential.id;
                const isConfirming = confirmingId === credential.id;
                const lastActive = activeCount <= 1 && isActive;

                return (
                  <li
                    className="session-row credential-row"
                    data-status={isActive ? 'active' : 'revoked'}
                    key={credential.id}
                    style={{ '--row-index': index } as CSSProperties}
                  >
                    <div className="session-top">
                      <span
                        className="row-icon"
                        data-tone={isActive ? 'violet' : 'muted'}
                        aria-hidden="true"
                      >
                        <Icon name="passkey" size={17} />
                      </span>
                      {isRenaming ? (
                        <form
                          className="credential-rename"
                          onSubmit={(event) => {
                            event.preventDefault();
                            void submitRename(credential);
                          }}
                        >
                          <TextField
                            label="Passkey name"
                            value={renameValue}
                            maxLength={100}
                            autoFocus
                            onChange={(event) => setRenameValue(event.target.value)}
                          />
                          <div className="credential-rename-actions">
                            <Button
                              type="submit"
                              variant="secondary"
                              disabled={busy}
                            >
                              {pending === `rename:${credential.id}` ? 'Saving…' : 'Save'}
                            </Button>
                            <Button
                              variant="ghost"
                              disabled={busy}
                              onClick={cancelRename}
                            >
                              Cancel
                            </Button>
                          </div>
                        </form>
                      ) : (
                        <span className="session-method">{credential.name}</span>
                      )}

                      <Badge tone={isActive ? 'info' : 'neutral'}>
                        {isActive ? 'Active' : 'Revoked'}
                      </Badge>
                    </div>

                    <dl className="session-details">
                      <div>
                        <dt>Authenticator</dt>
                        <dd>
                          {credential.attachment === null
                            ? 'Unknown'
                            : attachmentLabels[credential.attachment]}
                        </dd>
                      </div>
                      <div>
                        <dt>Capability</dt>
                        <dd>{deviceTypeLabels[credential.deviceType]}</dd>
                      </div>
                      <div>
                        <dt>Registered</dt>
                        <dd>
                          <time dateTime={credential.createdAt}>
                            {formatDateTime(credential.createdAt)}
                          </time>
                        </dd>
                      </div>
                      <div>
                        <dt>Last used</dt>
                        <dd>
                          {credential.lastUsedAt === null ? (
                            'Not used yet'
                          ) : (
                            <time dateTime={credential.lastUsedAt}>
                              {formatDateTime(credential.lastUsedAt)}
                            </time>
                          )}
                        </dd>
                      </div>
                    </dl>

                    <p className="session-id">
                      Passkey ID {credential.id.slice(0, 8)}
                    </p>

                    {isActive && !isRenaming && (
                      <div className="session-actions">
                        <Button
                          variant="ghost"
                          disabled={busy}
                          onClick={() => startRename(credential)}
                        >
                          Rename
                        </Button>
                        <Button
                          variant="ghost"
                          disabled={busy || isConfirming || lastActive}
                          title={
                            lastActive
                              ? 'Add another passkey before revoking your only passkey.'
                              : undefined
                          }
                          onClick={() => {
                            setConfirmingId(credential.id);
                            setRenamingId(null);
                            setError(null);
                            setMessage(null);
                          }}
                        >
                          Revoke
                        </Button>
                      </div>
                    )}

                    {isConfirming && (
                      <div
                        className="credential-confirm"
                        role="group"
                        aria-label="Confirm passkey revocation"
                      >
                        <p>
                          This passkey will stop working immediately. This action
                          cannot be undone.
                        </p>
                        <div className="session-notice-actions">
                          <Button
                            variant="secondary"
                            disabled={busy}
                            onClick={() => void confirmRevoke(credential)}
                          >
                            {pending === `revoke:${credential.id}`
                              ? 'Revoking…'
                              : 'Confirm revoke'}
                          </Button>
                          <Button
                            variant="ghost"
                            disabled={busy}
                            onClick={() => setConfirmingId(null)}
                          >
                            Cancel
                          </Button>
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </Card>
    </div>
  );
}
