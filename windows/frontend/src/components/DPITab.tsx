import React, { useEffect, useRef, useState } from 'react';
import { targetLabel } from '../locales/routing';
import { localizeError, useI18n } from '../i18n';
import { api } from '../api/client';
import {
  AppSettings,
  AppTargetRule,
  DPIPresetInfo,
  DPISettings,
  DiscoveredApp,
  RuntimeStatus,
} from '../types/api';
import { AppPickerModal } from './AppPickerModal';
import { IconCheck, IconFolder, IconGrid, IconPlus, IconPower, IconSliders, IconTrash } from './Icons';

interface Props {
  status: RuntimeStatus;
  settings: AppSettings;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoRules?: (filter?: 'all' | 'dpi' | 'direct' | 'vpn' | 'block') => void;
}

export const DPITab: React.FC<Props> = ({ status, settings, onRefreshAll, onNotify, onGoRules }) => {
  const { t } = useI18n();
  const [presets, setPresets] = useState<DPIPresetInfo[]>([]);
  const [busy, setBusy] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [domainsText, setDomainsText] = useState((settings.dpi.custom_domains || []).join(', '));
  const [icons, setIcons] = useState<Record<string, string>>({});

  const latestSettingsRef = useRef(settings);
  useEffect(() => {
    latestSettingsRef.current = settings;
  }, [settings]);

  const dpiCfg = settings.dpi;
  const dpiLive = status.dpi;
  const isRunning = dpiLive.running;
  const isVPNConnected = status.state === 'connected';
  const perApp = settings.per_app;
  const bypassTargets = perApp.mode === 'blacklist' ? perApp.targets || [] : [];

  const enDiscord = dpiCfg.enable_discord !== false;
  const enGames = dpiCfg.enable_games !== false && dpiCfg.game_filter !== 'off';
  const enYouTube = Boolean(dpiCfg.enable_youtube);
  const enWeb = dpiCfg.enable_web !== false;
  const bypassVPNForDPI = dpiCfg.bypass_vpn_for_dpi !== false;

  const selectedPresetObj = presets.find((p) => p.id === (dpiCfg.preset || 'general'));

  useEffect(() => {
    api
      .getDPIPresets()
      .then((res) => setPresets(res.presets || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    setDomainsText((settings.dpi.custom_domains || []).join(', '));
  }, [settings.dpi.custom_domains]);

  useEffect(() => {
    const paths = bypassTargets.map((t) => t.value).filter((v) => v.includes('\\') || v.includes('/'));
    if (paths.length === 0) return;
    api
      .getAppIcons(paths)
      .then((res) => setIcons((prev) => ({ ...prev, ...(res.icons || {}) })))
      .catch(() => {});
  }, [perApp.mode, perApp.targets]);

  const patchDPI = async (patch: Partial<DPISettings>, msg?: string) => {
    try {
      const cur = latestSettingsRef.current;
      const nextDPI: DPISettings = { ...cur.dpi, ...patch };
      const nextSettings: AppSettings = { ...cur, dpi: nextDPI };
      latestSettingsRef.current = nextSettings;
      await api.saveSettings(nextSettings);
      await onRefreshAll();
      if (msg) onNotify(msg);
    } catch (e: any) {
      latestSettingsRef.current = settings;
      onNotify(t('Ошибка настройки DPI: {error}', { error: e.message }));
    }
  };

  const handleToggleCategory = (key: 'enable_discord' | 'enable_games' | 'enable_youtube' | 'enable_web', nextVal: boolean, label: string) => {
    const patch: Partial<DPISettings> = { [key]: nextVal };
    if (key === 'enable_games' && nextVal && dpiCfg.game_filter === 'off') {
      patch.game_filter = 'all';
    }
    patchDPI(patch, `${label}: ${nextVal ? t('обход DPI включён') : t('обход DPI выключен')}`);
  };

  const handleToggleDPI = async () => {
    setBusy(true);
    try {
      if (isRunning) {
        await api.stopDPI();
        onNotify(t('Обход DPI остановлен, драйвер WinDivert выгружен'));
      } else {
        await api.startDPI();
        onNotify(
          settings.dry_run_mode
            ? t('Стратегия DPI прошла проверку')
            : t('Обход DPI запущен со стратегией «{preset}»', { preset: dpiCfg.preset || 'general' })
        );
      }
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Ошибка управления DPI: {error}', { error: e.message }));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveDomains = () => {
    const parsed = domainsText
      .split(/[,;\n]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    patchDPI({ custom_domains: parsed }, t('Дополнительные домены DPI сохранены'));
  };

  const handleAddDirectAppForDPI = async (app: DiscoveredApp) => {
    const cur = latestSettingsRef.current;
    const curPerApp = cur.per_app;
    const curTargets = curPerApp.mode === 'blacklist' ? curPerApp.targets || [] : [];
    if (curTargets.some((t) => t.value.toLowerCase() === app.value.toLowerCase())) {
      return;
    }
    const rule: AppTargetRule = {
      id: Math.random().toString(36).slice(2, 10),
      enabled: true,
      kind: app.kind,
      name: app.name,
      value: app.value,
    };
    if (app.icon_data_url) {
      setIcons((prev) => ({ ...prev, [app.value]: app.icon_data_url! }));
    }
    try {
      const nextSettings: AppSettings = {
        ...cur,
        per_app: {
          ...curPerApp,
          mode: 'blacklist',
          targets: [...curTargets, rule],
        },
      };
      latestSettingsRef.current = nextSettings;
      await api.saveSettings(nextSettings);
      await onRefreshAll();
      onNotify(t('«{name}» добавлено в исключения VPN', { name: app.name }));
    } catch (e: any) {
      latestSettingsRef.current = settings;
      onNotify(t('Ошибка сохранения: {error}', { error: e.message }));
    }
  };

  const handleRemoveBypassApp = async (id: string) => {
    try {
      const cur = latestSettingsRef.current;
      const next = (cur.per_app.targets || []).filter((t) => t.id !== id);
      const nextSettings: AppSettings = {
        ...cur,
        per_app: { ...cur.per_app, targets: next },
      };
      latestSettingsRef.current = nextSettings;
      await api.saveSettings(nextSettings);
      await onRefreshAll();
    } catch (e: any) {
      latestSettingsRef.current = settings;
      onNotify(t('Ошибка удаления: {error}', { error: e.message }));
    }
  };

  const existingSet = new Set(bypassTargets.map((t) => t.value.toLowerCase()));

  return (
    <>
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="between">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3, minWidth: 0 }}>
            <div className="row" style={{ flexWrap: 'wrap' }}>
              <span className={isRunning ? 'status-dot online' : 'status-dot'} />
              <span style={{ fontSize: 15, fontWeight: 600 }}>
                {isRunning ? t('Обход DPI активен') : t('Обход DPI отключён')}
              </span>
              <span className={isRunning ? 'badge badge-success' : 'badge'}>
                {isRunning
                  ? isVPNConnected
                    ? t('Физический адаптер · отдельно от TUN')
                    : t('Автономно без VPN')
                  : t('WinDivert выгружен')}
              </span>
              {isRunning && dpiLive.physical_if_idx ? (
                <span className="badge badge-info">{t('Адаптер №{id}', { id: dpiLive.physical_if_idx })}</span>
              ) : null}
            </div>
            <div className="text-sub">
              {t('Выберите категории для обхода DPI. Для остальных действуют обычные правила маршрутизации.')}
            </div>
          </div>

          <button
            className={`btn ${isRunning ? 'btn-danger' : 'btn-primary'}`}
            style={{ height: 34, padding: '0 16px', flexShrink: 0 }}
            disabled={busy || !dpiLive.available}
            onClick={handleToggleDPI}
          >
            <IconPower size={14} />
            <span>
              {busy
                ? t('Выполнение…')
                : isRunning
                ? t('Выключить DPI')
                : settings.dry_run_mode
                ? t('Проверить DPI')
                : t('Включить DPI')}
            </span>
          </button>
        </div>

        {dpiLive.last_error && (
          <div className="notice-bar">
            <span>{localizeError(dpiLive.last_error)}</span>
          </div>
        )}

        <div>
          <div className="between" style={{ marginBottom: 6 }}>
            <div className="field-label" style={{ flex: 1 }}>
              <span>{t('Категории трафика')}</span>
              <span className="text-muted">{t('Изменения применяются сразу')}</span>
            </div>
            {onGoRules && (
              <button
                type="button"
                className="btn btn-sm"
                style={{ flexShrink: 0 }}
                onClick={() => onGoRules('dpi')}
              >
                <IconSliders size={12} />
                <span>{t('Списки DPI')}</span>
              </button>
            )}
          </div>
          <div className="grid-4">
            <button
              type="button"
              className={`cat-tile ${enDiscord ? 'active' : ''}`}
              onClick={() => handleToggleCategory('enable_discord', !enDiscord, 'Discord')}
            >
              <div style={{ minWidth: 0 }}>
                <div className="cat-tile-title">Discord</div>
                <div className="cat-tile-sub">{enDiscord ? t('Чат и голос') : t('Выкл.')}</div>
              </div>
              <span className="cat-check">{enDiscord && <IconCheck size={12} />}</span>
            </button>

            <button
              type="button"
              className={`cat-tile ${enGames ? 'active' : ''}`}
              onClick={() => handleToggleCategory('enable_games', !enGames, t('Приложения и порты'))}
            >
              <div style={{ minWidth: 0 }}>
                <div className="cat-tile-title">{t('Приложения и порты')}</div>
                <div className="cat-tile-sub">{enGames ? '1024–65535' : t('Выкл.')}</div>
              </div>
              <span className="cat-check">{enGames && <IconCheck size={12} />}</span>
            </button>

            <button
              type="button"
              className={`cat-tile ${enYouTube ? 'active' : ''}`}
              onClick={() => handleToggleCategory('enable_youtube', !enYouTube, 'YouTube')}
            >
              <div style={{ minWidth: 0 }}>
                <div className="cat-tile-title">YouTube</div>
                <div className="cat-tile-sub">{enYouTube ? t('Видео и QUIC') : t('Выкл.')}</div>
              </div>
              <span className="cat-check">{enYouTube && <IconCheck size={12} />}</span>
            </button>

            <button
              type="button"
              className={`cat-tile ${enWeb ? 'active' : ''}`}
              onClick={() => handleToggleCategory('enable_web', !enWeb, t('Сайты и CDN'))}
            >
              <div style={{ minWidth: 0 }}>
                <div className="cat-tile-title">{t('Сайты и CDN')}</div>
                <div className="cat-tile-sub">{enWeb ? t('Cloudflare и свои домены') : t('Только свои домены')}</div>
              </div>
              <span className="cat-check">{enWeb && <IconCheck size={12} />}</span>
            </button>
          </div>
        </div>

        <div className="grid-3">
          <div className="field-col">
            <div className="field-label">
              <span>{t('Стратегия Zapret')}</span>
              {selectedPresetObj?.uses_fooling_ts && (
                <span className="badge badge-info" style={{ height: 17, fontSize: 10 }}>
                  {dpiCfg.auto_fix_fooling_ts !== false ? t('Автокоррекция TS') : 'fooling=ts'}
                </span>
              )}
            </div>
            <select
              className="select"
              value={dpiCfg.preset || 'general'}
              onChange={(e) =>
                patchDPI(
                  { preset: e.target.value },
                  isRunning ? t('Выбрана стратегия DPI «{preset}»', { preset: e.target.value }) : undefined
                )
              }
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.id.toLowerCase() === 'general' ? t('general (Основной)') : p.label}
                </option>
              ))}
            </select>
          </div>

          <div className="field-col">
            <div className="field-label">
              <span>{t('Диапазон портов (1024–65535)')}</span>
            </div>
            <select
              className="select"
              value={enGames ? dpiCfg.game_filter || 'all' : 'off'}
              onChange={(e) => {
                const val = e.target.value as DPISettings['game_filter'];
                patchDPI(
                  { game_filter: val, enable_games: val !== 'off' },
                  t('Фильтр портов DPI обновлён')
                );
              }}
            >
              <option value="all">TCP + UDP</option>
              <option value="udp">{t('Только UDP')}</option>
              <option value="tcp">{t('Только TCP')}</option>
              <option value="off">{t('Выключен')}</option>
            </select>
          </div>

          <div className="field-col">
            <div className="field-label">
              <span>{t('Подсети IPSet')}</span>
            </div>
            <select
              className="select"
              value={dpiCfg.ipset_mode || 'loaded'}
              onChange={(e) =>
                patchDPI(
                  { ipset_mode: e.target.value as DPISettings['ipset_mode'] },
                  t('Режим IPSet обновлён')
                )
              }
            >
              <option value="loaded">{t('РКН / Cloudflare / AWS')}</option>
              <option value="any">{t('Все IP-адреса')}</option>
              <option value="none">{t('Только домены из списка')}</option>
            </select>
          </div>
        </div>

        <div className="grid-2">
          <div className="panel-subtle between">
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                {t('Направлять трафик мимо VPN')}
              </div>
              <div className="text-muted">
                {t('Для выбранных категорий DPI с прямым маршрутом.')}
              </div>
            </div>
            <label className="switch">
              <input
                type="checkbox"
                checked={bypassVPNForDPI}
                onChange={(e) =>
                  patchDPI(
                    { bypass_vpn_for_dpi: e.target.checked },
                    e.target.checked
                      ? t('Прямые маршруты DPI включены')
                      : t('Прямые маршруты DPI отключены')
                  )
                }
              />
              <span className="switch-track" />
            </label>
          </div>

          <div className="panel-subtle between">
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>
                {t('Обход DPI для VPN-серверов')}
              </div>
              <div className="text-muted">
                {t('Если провайдер ограничивает соединения с серверами VPN.')}
              </div>
            </div>
            <label className="switch">
              <input
                type="checkbox"
                checked={dpiCfg.apply_to_vpn_servers}
                onChange={(e) => patchDPI({ apply_to_vpn_servers: e.target.checked })}
              />
              <span className="switch-track" />
            </label>
          </div>
        </div>

        <label className="panel-subtle between">
          <span>
            <span style={{ fontSize: 12.5, fontWeight: 500 }}>{t('DNS для доменов DPI')}</span>
            <span className="text-muted" style={{ display: 'block' }}>
              {!dpiCfg.use_remote_dns
                ? t('При активном VPN прямой DNS видит IP вашего подключения.')
                : settings.remote_dns?.trim() === 'local'
                ? t('В настройках удалённого DNS выбран системный резолвер. Он может отправлять запросы вне VPN.')
                : t('При активном VPN запросы DNS идут через туннель. Приложения в исключениях сохраняют прямой маршрут.')}
            </span>
          </span>
          <select className="select" style={{ width: 176, flexShrink: 0 }}
            aria-label={t('DNS для доменов DPI')} value={dpiCfg.use_remote_dns ? 'remote' : 'direct'}
            onChange={(e) => patchDPI({ use_remote_dns: e.currentTarget.value === 'remote' })}>
            <option value="direct">{t('Прямой DNS')}</option>
            <option value="remote">{t('Удалённый DNS')}</option>
          </select>
        </label>

        <div className="panel-subtle row" style={{ justifyContent: 'space-between' }}>
          <span className="text-muted" style={{ flexShrink: 0 }}>
            {t('Свои домены')}
          </span>
          <input
            className="input mono"
            placeholder={t('Через запятую, например example.com, example.org')}
            value={domainsText}
            onChange={(e) => setDomainsText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') handleSaveDomains();
            }}
          />
          <button className="btn" onClick={handleSaveDomains}>
            {t('Применить')}
          </button>
        </div>
      </div>

      <div className="panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between">
          <div style={{ minWidth: 0 }}>
            <div className="row" style={{ flexWrap: 'wrap' }}>
              <span className="panel-title">
                {t('Приложения с прямым DPI ({count})', { count: bypassTargets.length })}
              </span>
              {perApp.mode === 'whitelist' && (
                <span className="badge badge-warning">
                  {t('В VPN только выбранные приложения')}
                </span>
              )}
            </div>
            <div className="text-sub" style={{ marginTop: 2 }}>
              {t('Добавленные приложения и папки обходят VPN. При включённом DPI к ним применяются выбранные правила.')}
            </div>
          </div>

          <button className="btn btn-primary" style={{ flexShrink: 0 }} onClick={() => setPickerOpen(true)}>
            <IconPlus size={13} />
            <span>{t('Добавить приложение')}</span>
          </button>
        </div>

        {bypassTargets.length === 0 ? (
          <div style={{ padding: '26px 0', textAlign: 'center' }} className="text-sub">
            {perApp.mode === 'whitelist'
              ? t('Другие приложения уже обходят VPN. Добавление сюда заменит текущий список исключениями.')
              : t('Список пуст. Добавьте приложение, чтобы оно подключалось напрямую.')}
          </div>
        ) : (
          <div className="table-container">
            <table style={{ tableLayout: 'fixed' }}>
              <thead>
                <tr>
                  <th style={{ width: 220 }}>{t('Приложение')}</th>
                  <th style={{ width: 115 }}>{t('Тип')}</th>
                  <th>{t('Путь')}</th>
                  <th style={{ width: 44 }}></th>
                </tr>
              </thead>
              <tbody>
                {bypassTargets.map((target) => (
                  <tr key={target.id}>
                    <td style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      <div className="row" style={{ minWidth: 0 }}>
                        {icons[target.value] ? (
                          <img src={icons[target.value]} width={16} height={16} alt="" style={{ flexShrink: 0 }} />
                        ) : target.kind === 'folder' ? (
                          <IconFolder size={14} />
                        ) : (
                          <IconGrid size={14} />
                        )}
                        <span style={{ fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {targetLabel(target, t)}
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className={target.kind === 'folder' ? 'badge badge-info' : 'badge'}>
                        {target.kind === 'folder' ? t('Вся папка') : t('Процесс .exe')}
                      </span>
                    </td>
                    <td className="mono text-sub selectable path-cell" title={target.value}>
                      {target.value}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <button
                        className="btn btn-sm btn-ghost"
                        title={t('Убрать из списка')}
                        onClick={() => handleRemoveBypassApp(target.id)}
                      >
                        <IconTrash size={12} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {pickerOpen && (
        <AppPickerModal
          existingValues={existingSet}
          onAdd={handleAddDirectAppForDPI}
          onClose={() => setPickerOpen(false)}
        />
      )}
    </>
  );
};
