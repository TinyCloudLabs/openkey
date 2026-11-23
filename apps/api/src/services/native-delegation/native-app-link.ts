/**
 * Native clients whose registered redirect URI is an https URL on a domain TinyCloud controls. The operating system
 * hands that URL only to an app listed in the association files served from that domain, so a sign-in that returns
 * to it returns to the genuine app. The server does not check the files or the platform; it recognizes the exact
 * pair below and nothing else. Both strings are compared with `===`: no URL parsing, no case folding, no prefix.
 *
 * The matching `redirectUris` value on the client row is data set by an admin. It goes live only once the Play app
 * signing certificate (SHA-256) is in assetlinks.json and the apple-app-site-association file lists the app.
 */
export const NATIVE_APP_LINK_CLIENTS: readonly { clientId: string; redirectUri: string }[] = [
  { clientId: 'ok_e1d13d0b220379f37a553aa0391d28a4', redirectUri: 'https://tinycloud.one/openkey/callback' },
];

/** Is this exact client id and exact redirect URI one of the app-link pairs? */
export function isNativeAppLinkPair(clientId: string | null | undefined, redirectUri: string | null | undefined): boolean {
  return NATIVE_APP_LINK_CLIENTS.some((client) => client.clientId === clientId && client.redirectUri === redirectUri);
}
