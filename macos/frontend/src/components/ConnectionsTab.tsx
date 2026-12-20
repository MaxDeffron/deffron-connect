import React, { useEffect, useState } from 'react';
import { useI18n } from '../i18n';
import { api, formatBytes } from '../api/client';
import { AppSettings, AppTargetRule, LiveConnection, LogEntry } from '../types/api';
import { IconFolder, IconPlus, IconTrash } from './Icons';

interface Props {
  settings: AppSettings;
  onRefreshAll: () => Promise<void>;
  onGoApps: () => void;
  onNotify: (msg: string) => void;
}

export const ConnectionsTab: React.FC<Props> = ({ settings, onRefreshAll, onNotify, onGoApps }) => {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<'connections' | 'logs'>('connections');
  const [connections, setConnections] = useState<LiveConnection[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [filter, setFilter] = useState('');
  const [logLevel, setLogLevel] = useState<'all' | 'error' | 'warn' | 'info'>('all');
  const [saving, setSaving] = useState(false);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    let mounted = true;

    const load = async () => {
      try {
        if (subTab === 'connections') {
          const res = await api.getConnections();
          if (mounted) setConnections(res.connections || []);
        } else {
          const res = await api.getLogs();
          if (mounted) setLogs(res.logs || []);
        }
      } catch {
        // Игнорируем ошибку во время перезапуска ядра
      }
    };

    load();
    const id = setInterval(load, 1100);
    return () => {
      mounted = false;
      clearInterval(id);
    };
  }, [subTab, paused]);

  const handleRouteHostToOpenVPN = async (host: string) => {
    const clean = host.trim().toLowerCase();
    if (!clean) return;
    const existing = settings.openvpn.custom_domains || [];
    if (existing.includes(clean)) {
      onNotify(t('Домен {domain} уже добавлен в OpenVPN', { domain: clean }));
      return;
    }
    try {
      setSaving(true);
      await api.saveSettings({
        openvpn: {
          enabled: true,
          custom_domains: [...existing, clean],
        },
      });
      await onRefreshAll();
      onNotify(t('Домен {domain} направлен через OpenVPN', { domain: clean }));
    } catch (e: any) {
      onNotify(t('Не удалось сохранить настройки: {error}', { error: e.message }));
    } finally {
      setSaving(false);
    }
  };

  const handleAddAppFromConn = async (conn: LiveConnection, asFolder: boolean) => {
    const fullPath = (conn.process_path || '').trim().replace(/\\/g, '/');
    const procName = (conn.process || '').trim();
    const detectedBundle = extractMacAppBundle(fullPath);

    let value = '';
    let kind: AppTargetRule['kind'] = 'exe';
    if (asFolder) {
      value = extractSmartRootFolder(fullPath);
      kind = value.toLowerCase().endsWith('.app') ? 'app' : 'folder';
    } else if (detectedBundle) {
      value = detectedBundle;
      kind = 'app';
    } else {
      value = fullPath || procName;
      kind = 'exe';
    }
    if (!value) return;

    const existing = settings.per_app.targets || [];
    if (existing.some((t) => t.value.toLowerCase() === value.toLowerCase())) {
      onNotify(t('Уже в списке приложений: {app}', { app: value }));
      return;
    }

    const baseName = value.split('/').filter(Boolean).pop() || procName || value;
    const label = baseName.replace(/\.app$/i, '') || procName || value;
    const rule: AppTargetRule = {
      id: Math.random().toString(36).slice(2, 10),
      enabled: true,
      kind,
      name: label,
      value,
    };
    const { mode } = settings.per_app;
    try {
      setSaving(true);
      await api.saveSettings({
        per_app: {
          ...settings.per_app,
          ...(mode === 'global' ? { active_preset_id: '' } : {}),
          targets: [...existing, rule],
        },
      });
      await onRefreshAll();
      onNotify(
        mode === 'global'
          ? t('Добавлено «{name}». Выберите режим в разделе «Приложения», чтобы включить список.', { name: label })
          : mode === 'whitelist'
          ? t('«{label}» добавлено в список VPN', { label })
          : t('«{label}» добавлено в исключения VPN', { label })
      );
    } catch (e: any) {
      onNotify(t('Не удалось сохранить настройки: {error}', { error: e.message }));
    } finally {
      setSaving(false);
    }
  };

  const q = filter.trim().toLowerCase();
  const filteredConnections = connections.filter((c) => {
    if (!q) return true;
    return (
      (c.process || '').toLowerCase().includes(q) ||
      (c.host || '').toLowerCase().includes(q) ||
      (c.dest_ip || '').toLowerCase().includes(q) ||
      (c.chains?.join(' ') || '').toLowerCase().includes(q)
    );
  });

  const filteredLogs = logs.filter((l) => {
    if (logLevel !== 'all' && l.level !== logLevel) return false;
    if (q && !l.message.toLowerCase().includes(q)) return false;
    return true;
  });

  const levelColorVar = (lvl: string) => {
    if (lvl === 'error') return 'var(--danger-fg)';
    if (lvl === 'warn') return 'var(--warning-fg)';
    return 'var(--text-primary)';
  };

  return (
    <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div className="between" style={{ flexWrap: 'wrap' }}>
        <div className="row" role="tablist">
          <button
            className={`btn ${subTab === 'connections' ? 'btn-primary' : ''}`}
            onClick={() => setSubTab('connections')}
          >
            {t('Соединения')} ({connections.length})
          </button>
          <button
            className={`btn ${subTab === 'logs' ? 'btn-primary' : ''}`}
            onClick={() => setSubTab('logs')}
          >
            {t('Журнал ядра')} ({logs.length})
          </button>
        </div>

        <div className="row">
          <input
            className="input"
            style={{ width: 210 }}
            placeholder={subTab === 'logs' ? t('Поиск по журналу…') : t('Процесс, домен или IP…')}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          {subTab === 'logs' && (
            <select
              className="select"
              style={{ width: 115 }}
              value={logLevel}
              onChange={(e) => setLogLevel(e.target.value as any)}
            >
              <option value="all">{t('Все уровни')}</option>
              <option value="error">{t('Ошибки')}</option>
              <option value="warn">{t('Предупр.')}</option>
              <option value="info">{t('Инфо')}</option>
            </select>
          )}
          <button className="btn" onClick={() => setPaused(!paused)}>
            {paused ? t('Продолжить') : t('Пауза')}
          </button>
          {subTab === 'connections' && (
            <button
              className="btn btn-danger"
              onClick={() =>
                api
                  .closeAllConnections()
                  .then(() => onNotify(t('Активные соединения сброшены')))
                  .catch((e: any) => onNotify(t('Ошибка сброса соединений: {error}', { error: e.message })))
              }
            >
              <IconTrash size={13} />
              <span>{t('Сбросить все')}</span>
            </button>
          )}
        </div>
      </div>

      {subTab === 'connections' && connections.length > 0 && (
        <div className="between text-sub">
          <span>{settings.per_app.mode === 'global' ? t('Список приложений не действует')
            : settings.per_app.mode === 'whitelist' ? t('Только выбранные в VPN') : t('Выбранные мимо VPN')}</span>
          <button className="btn btn-sm" onClick={onGoApps}>{t('Приложения')}</button>
        </div>
      )}
      {subTab === 'connections' ? (
        <div className="table-container">
          <table>
            <thead>
              <tr>
                <th>{t('Процесс')}</th>
                <th>{t('Назначение')}</th>
                <th>{t('Сеть')}</th>
                <th>{t('Маршрут')}</th>
                <th>{t('Трафик')}</th>
                <th style={{ width: 215 }}>{t('Быстрые правила')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredConnections.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: 24 }} className="text-muted">
                    {q ? t('Нет совпадений по фильтру') : t('Активных соединений нет')}
                  </td>
                </tr>
              ) : (
                filteredConnections.map((c) => {
                  const target = c.host ? `${c.host}:${c.dest_port}` : `${c.dest_ip}:${c.dest_port}`;
                  const routeChain = c.chains && c.chains.length > 0 ? c.chains[0] : '—';
                  const isDirect = routeChain.toLowerCase().includes('direct');
                  return (
                    <tr key={c.id}>
                      <td title={c.process_path} style={{ fontWeight: 500 }}>
                        {c.process || t('система')}
                      </td>
                      <td className="mono selectable">{target}</td>
                      <td className="mono" style={{ textTransform: 'uppercase' }}>
                        {c.network}
                      </td>
                      <td>
                        <span className={isDirect ? 'badge badge-success' : 'badge badge-info'}>
                          {routeChain}
                        </span>
                      </td>
                      <td className="mono text-sub">
                        ↑ {formatBytes(c.upload)} · ↓ {formatBytes(c.download)}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          {(c.process_path || c.process) && (
                            <button
                              className="btn btn-sm"
                              disabled={saving}
                              title={t('Добавить процесс в список приложений')}
                              onClick={() => handleAddAppFromConn(c, false)}
                            >
                              <IconPlus size={11} />
                              <span>.app</span>
                            </button>
                          )}
                          {c.process_path && (
                            <button
                              className="btn btn-sm"
                              disabled={saving}
                              title={t('Добавить корневую папку приложения')}
                              onClick={() => handleAddAppFromConn(c, true)}
                            >
                              <IconFolder size={11} />
                              <span>{t('Папку')}</span>
                            </button>
                          )}
                          {c.host && (
                            <button
                              className="btn btn-sm"
                              disabled={saving}
                              title={t('Направить домен через OpenVPN')}
                              onClick={() => handleRouteHostToOpenVPN(c.host)}
                            >
                              <span>OpenVPN</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="log-console selectable">
          {filteredLogs.length === 0 ? (
            <div className="text-muted">{q || logLevel !== 'all' ? t('Нет совпадений по фильтру') : t('Журнал событий пуст.')}</div>
          ) : (
            filteredLogs.map((l, idx) => (
              <div key={idx} style={{ color: levelColorVar(l.level), marginBottom: 2 }}>
                <span className="text-muted">[{l.time}]</span>{' '}
                <span className="text-sub">[{l.source}]</span> {l.message}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};

// extractMacAppBundle находит внешний корневой бандл /Applications/Name.app (включая Helper-процессы внутри Frameworks).
function extractMacAppBundle(posixPath: string): string {
  if (!posixPath) return '';
  const clean = posixPath.replace(/\\/g, '/');
  const lower = clean.toLowerCase();
  if (lower.endsWith('.app')) return clean;
  const idx = lower.indexOf('.app/');
  if (idx !== -1) {
    return clean.slice(0, idx + 4);
  }
  return '';
}

// extractSmartRootFolder на macOS поднимается к корню игры в steamapps/common/<Game>, внешнему .app бандлу или родительской папке.
function extractSmartRootFolder(exePath: string): string {
  if (!exePath) return '';
  const clean = exePath.replace(/\\/g, '/').replace(/\/+$/, '');
  const steamMatch = clean.match(/^(.*\/steamapps\/common\/[^/]+)\//i);
  if (steamMatch && steamMatch[1]) {
    return steamMatch[1];
  }
  const bundle = extractMacAppBundle(clean);
  if (bundle) {
    return bundle;
  }
  const idx = clean.lastIndexOf('/');
  return idx > 0 ? clean.slice(0, idx) : '';
}
