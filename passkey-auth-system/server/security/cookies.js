export function parseCookieHeader(cookieHeader) {
  const rawHeader = typeof cookieHeader === 'string' ? cookieHeader : '';

  return rawHeader.split(';').reduce((result, item) => {
    const separatorIndex = item.indexOf('=');

    if (separatorIndex === -1) {
      return result;
    }

    const name = item.slice(0, separatorIndex).trim();
    const value = item.slice(separatorIndex + 1).trim();

    if (name && !(name in result)) {
      result[name] = value;
    }

    return result;
  }, Object.create(null));
}
