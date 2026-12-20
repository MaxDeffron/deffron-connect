import { getLocale, getTranslator, localizeError } from '../i18n';
import {
  AppSettings,
  DPIPresetInfo,
  DiscoveredApp,
  ExternalIPInfo,
  HealReport,
  LiveConnection,
  LogEntry,
  Profile,
  RuleCatalogGroup,
  RuntimeStatus,
  SubClientMode,
} from '../types/api';

async function reqJSON<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error ? localizeError(data.error) : getTranslator()('Ошибка запроса ({status})', { status: res.status }));
  }
  return data as T;
}

let settingsQueue: Promise<any> = Promise.resolve();

function enqueueSettingsOp<T>(fn: () => Promise<T>): Promise<T> {
  const next = settingsQueue.then(fn, fn);
  settingsQueue = next.catch(() => {});
  return next;
}

export interface ComponentCheck {
  group: 'core' | 'tun' | 'service' | 'dpi';
  state: 'verified' | 'missing' | 'changed' | 'locked' | 'unreadable' | 'unsafe' | 'unverified' | 'optional';
  file?: string;
}

export interface ConfigCheck {
  result: 'ok' | 'empty' | 'missing' | 'dns' | 'ports' | 'generation' | 'checker' | 'integrity';
  routes: number;
  dns: number;
}

export type SettingsPatch = Partial<Omit<AppSettings, 'dpi' | 'openvpn' | 'failover'>> & {
  failover?: Partial<AppSettings['failover']>;
  dpi?: Partial<AppSettings['dpi']>;
  openvpn?: Partial<AppSettings['openvpn']>;
};

export const api = {
  getStatus: () => reqJSON<RuntimeStatus>('/api/status'),

  getExternalIP: (via: 'vpn' | 'direct', signal?: AbortSignal) =>
    reqJSON<ExternalIPInfo>(`/api/ip?via=${via}`, { method: 'POST', signal }),

  getProfiles: () =>
    reqJSON<{
      profiles: Profile[];
      active_profile_id: string;
      selected_node_tag: string;
    }>('/api/profiles'),

  importProfile: (name: string, url: string, rawText: string, clientMode: SubClientMode = 'auto') =>
    reqJSON<Profile>('/api/profiles/import', {
      method: 'POST',
      body: JSON.stringify({ name, url, raw_text: rawText, client_mode: clientMode }),
    }),

  refreshProfile: (id: string, clientMode?: SubClientMode) =>
    reqJSON<Profile>('/api/profiles/refresh', {
      method: 'POST',
      body: JSON.stringify({ id, client_mode: clientMode }),
    }),

  deleteProfile: (id: string) =>
    reqJSON<{ ok: boolean }>('/api/profiles/delete', {
      method: 'POST',
      body: JSON.stringify({ id }),
    }),

  selectNode: (profileId: string, nodeTag: string) =>
    reqJSON<{ ok: boolean }>('/api/nodes/select', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId, node_tag: nodeTag }),
    }),

  pingNodes: (profileId: string, nodeTag = '') =>
    reqJSON<Profile>('/api/nodes/ping', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId, node_tag: nodeTag }),
    }),

  connect: () => reqJSON<RuntimeStatus>('/api/connect', { method: 'POST' }),
  disconnect: () => reqJSON<RuntimeStatus>('/api/disconnect', { method: 'POST' }),

  getSettings: () => reqJSON<AppSettings>('/api/settings'),
  saveSettings: (settings: SettingsPatch) =>
    enqueueSettingsOp(() =>
      reqJSON<AppSettings>('/api/settings', {
        method: 'POST',
        body: JSON.stringify(settings),
      })
    ),

  getConnections: () =>
    reqJSON<{ connections: LiveConnection[]; up_total?: number; down_total?: number }>(
      '/api/connections'
    ),

  closeAllConnections: () =>
    reqJSON<{ ok: boolean }>('/api/connections/close', { method: 'POST' }),

  getLogs: () => reqJSON<{ logs: LogEntry[] }>('/api/logs'),

  installService: () => reqJSON<{ ok: boolean }>('/api/service/install', { method: 'POST' }),
  uninstallService: () => reqJSON<{ ok: boolean }>('/api/service/uninstall', { method: 'POST' }),

  healNetwork: (dryRun = false) =>
    reqJSON<HealReport>('/api/heal', {
      method: 'POST',
      body: JSON.stringify({ dry_run: dryRun }),
    }),

  checkComponents: () => reqJSON<ComponentCheck[]>('/api/components'),
  getDebugBundle: () => reqJSON<{ bundle: string }>(`/api/debug-bundle?lang=${getLocale()}`),
  checkConfig: () => reqJSON<ConfigCheck>('/api/check-config', { method: 'POST' }),

  scanSystemApps: () => reqJSON<{ apps: DiscoveredApp[] }>('/api/perapp/scan'),

  pickExeDialog: () =>
    reqJSON<{ selected: boolean; app?: DiscoveredApp }>(`/api/perapp/pick-exe?lang=${getLocale()}`, {
      method: 'POST',
    }),

  pickFolderDialog: () =>
    reqJSON<{ selected: boolean; app?: DiscoveredApp }>(`/api/perapp/pick-folder?lang=${getLocale()}`, {
      method: 'POST',
    }),

  getAppIcons: (paths: string[]) =>
    reqJSON<{ icons: Record<string, string> }>('/api/perapp/icons', {
      method: 'POST',
      body: JSON.stringify({ paths }),
    }),

  getDPIPresets: () => reqJSON<{ presets: DPIPresetInfo[] }>('/api/dpi/presets'),
  startDPI: () => reqJSON<RuntimeStatus>('/api/dpi/start', { method: 'POST' }),
  stopDPI: () => reqJSON<RuntimeStatus>('/api/dpi/stop', { method: 'POST' }),

  getRulesCatalog: () => reqJSON<{ groups: RuleCatalogGroup[] }>('/api/rules/catalog'),
  mutateRuleOverride: (payload: {
    action: 'toggle_builtin' | 'add_item' | 'remove_item' | 'reset_group';
    group_id: string;
    value?: string;
    enabled?: boolean;
  }) =>
    reqJSON<{ settings: AppSettings; groups: RuleCatalogGroup[] }>('/api/rules/override', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};

export function formatBytes(bytes: number): string {
  const units = getLocale() === 'en' ? ['B', 'KB', 'MB', 'GB', 'TB'] : ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  if (!bytes || bytes <= 0) return '0 ' + units[0];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  return `${formatBytes(bps)}/${getLocale() === 'en' ? 's' : 'с'}`;
}

// maskAddress оставляет видимыми только первые 2 цифры/символа (например 18*.***.***.*** или 45.***.***.***), снимая цензуру по клику.
export function maskAddress(addr: string, revealed: boolean): string {
  if (!addr) return '—';
  if (revealed) return addr;

  const v4Parts = addr.split('.');
  if (v4Parts.length === 4 && v4Parts.every((p) => /^\d+$/.test(p))) {
    if (v4Parts[0].length <= 2) {
      return `${v4Parts[0]}.***.***.***`;
    }
    return `${v4Parts[0].slice(0, 2)}*.***.***.***`;
  }
  return `${addr.slice(0, 2)}***`;
}
