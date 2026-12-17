export function load({ setHeaders }: { setHeaders: (headers: Record<string, string>) => void }) {
  setHeaders({
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "frame-ancestors 'none'; script-src 'self' 'unsafe-inline'; frame-src 'none'; img-src 'self' data:",
  });
}
