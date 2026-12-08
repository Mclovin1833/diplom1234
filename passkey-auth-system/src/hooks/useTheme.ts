import { useSyncExternalStore } from 'react';

import {
  getThemeSnapshot,
  setTheme,
  subscribeToTheme,
  type Theme,
} from '../theme';

export function useTheme() {
  const theme = useSyncExternalStore(subscribeToTheme, getThemeSnapshot, getThemeSnapshot);

  return {
    theme,
    setTheme: (next: Theme) => setTheme(next),
  };
}
