import fs from 'node:fs/promises';
import path from 'node:path';

/** Hosts that only a process on this machine can dial. */
const isLoopbackHost = (hostname: string): boolean =>
  hostname === '127.0.0.1'
  || hostname === 'localhost'
  || hostname === '::1'
  || hostname === '[::1]';

const readRecord = async (file: string): Promise<Record<string, unknown>> => {
  try {
    const value: unknown = JSON.parse(await fs.readFile(file, 'utf8'));
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? value as Record<string, unknown> : {};
  } catch {
    return {};
  }
};

/**
 * A cookie for the parent host's UI session, read from the instance file the
 * server writes when it was started with a UI password.
 *
 * This is the fallback for a headless install: it has no desktop-local token,
 * so the bearer in `serverHeaders()` is not available. The password is only
 * read for a loopback listener that is either owned by our parent process or
 * has the server's own instance file (`run/openchamber-<port>.json`) in the
 * data directory, and only sent back to that same origin; redirects are refused
 * so neither credential can travel anywhere else. The file is the evidence that
 * matters on Windows, where `netstat` can leave a socket's PID unnamed and the
 * port set comes back empty. `OPENCHAMBER_LIVE_TPS_UI_PASSWORD` supplies the
 * password explicitly when the host's data directory is not visible.
 *
 * Desktop 2.9.x no longer writes that instance file for the server it launches
 * itself, while `settings.json` still names the same port (`desktopLocalPort`)
 * and carries the same UI password (`desktopUiPassword`). That pair is the
 * second piece of evidence and the second place to read the password, so a
 * desktop-locked service keeps its credential across a restart.
 */
export const passwordAuthHeaders = async (
  origin: string,
  dataDir: string,
  parentPorts: ReadonlySet<number>,
  signal: AbortSignal,
): Promise<Record<string, string>> => {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return {};
  }
  if (!isLoopbackHost(url.hostname)) return {};
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
  if (!Number.isInteger(port) || port <= 0) return {};

  // The instance file is written by the server for its own port, so it is
  // evidence the port is ours even when the scan could not name a PID.
  // The instance file is written by the server for its own port, so it is
  // evidence the port is ours even when the scan could not name a PID.
  // OpenChamber 2.9 no longer writes that file; the desktop's own port in
  // settings is the same evidence.
  const instance = await readRecord(path.join(dataDir, 'run', `openchamber-${port}.json`));
  const settings = await readRecord(path.join(dataDir, 'settings.json'));
  const desktopPort = Number(settings.desktopLocalPort);
  if (!parentPorts.has(port) && Object.keys(instance).length === 0 && desktopPort !== port) return {};
  // A desktop server launched by the app itself writes no instance file in
  // 2.9.x; its settings still name the port and the password.
  const settings = await readRecord(path.join(dataDir, 'settings.json'));
  const desktopPort = Number(settings.desktopLocalPort);
  const desktopOwnsPort = Number.isInteger(desktopPort) && desktopPort === port;
  if (!parentPorts.has(port) && !desktopOwnsPort && Object.keys(instance).length === 0) return {};

  let password = process.env.OPENCHAMBER_LIVE_TPS_UI_PASSWORD?.trim() ?? '';
  if (!password) {
    const value = instance.uiPassword;
    if (typeof value === 'string') password = value;
  }
  if (!password) {
    // OpenChamber 2.9 keeps the desktop's UI password in `desktopUiPassword`.
    // The same loopback-only login path still applies.
    const value = settings.desktopUiPassword;
    if (typeof value === 'string') password = value;
    const value = settings.desktopUiPassword;
    if (typeof value === 'string') password = value.trim();
  }
  if (!password) return {};

  try {
    const response = await fetch(new URL('/auth/session', url), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ password }),
      signal: AbortSignal.any([signal, AbortSignal.timeout(2_000)]),
      redirect: 'manual',
    });
    const cookie = response.headers.get('set-cookie')
      ?.match(/(?:^|,\s*)(oc_ui_session(?:_\d+)?=[^;]+)/)?.[1];
    await response.body?.cancel();
    if (response.ok && cookie) return { Cookie: cookie };
  } catch {
    // No login endpoint, or it did not answer in time: another credential or
    // the next candidate origin may still work.
  }
  return {};
};
