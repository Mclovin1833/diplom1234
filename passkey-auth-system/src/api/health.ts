export type BackendStatus = 'checking' | 'connected' | 'unavailable';

export async function checkBackendHealth(signal: AbortSignal): Promise<void> {
  const response = await fetch('/api/health', {
    cache: 'no-store',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!response.ok) {
    throw new Error(`Backend health check failed with status ${response.status}`);
  }

  const data: unknown = await response.json();

  if (
    typeof data !== 'object' ||
    data === null ||
    !('status' in data) ||
    data.status !== 'ok'
  ) {
    throw new Error('Backend health response is invalid');
  }
}
