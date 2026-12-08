import { useCallback, useEffect, useState } from 'react';

import { getCurrentAccount, type CurrentAccount } from '../api/account';
import { ApiError } from '../api/client';

export type AccountState = 'loading' | 'authenticated' | 'public' | 'error';

export function useCurrentAccount({ enabled = true }: { enabled?: boolean } = {}) {
  const [account, setAccount] = useState<CurrentAccount | null>(null);
  const [state, setState] = useState<AccountState>(enabled ? 'loading' : 'public');
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setState('loading');
    setError(null);

    try {
      const nextAccount = await getCurrentAccount();
      setAccount(nextAccount);
      setState('authenticated');
    } catch (loadError) {
      setAccount(null);

      if (loadError instanceof ApiError && loadError.status === 401) {
        setState('public');
        return;
      }

      setState('error');
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Your account details could not be loaded.',
      );
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      setAccount(null);
      setState('public');
      setError(null);
      return;
    }

    void reload();

    const handleHashChange = () => {
      void reload();
    };

    window.addEventListener('hashchange', handleHashChange);

    return () => window.removeEventListener('hashchange', handleHashChange);
  }, [enabled, reload]);

  return { account, state, error, reload };
}
