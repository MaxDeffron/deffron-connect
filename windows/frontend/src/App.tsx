import React, { useCallback, useEffect, useRef, useState } from 'react';
import { localizeError, useI18n, type MessageKey } from './i18n';
import { api } from './api/client';
import { connectionView, openVPNGuard } from './connection';
import { APP_VERSION, applyBrandToDocument } from './brand/brandConfig';
import { BrandSidebarLogo } from './brand/BrandVisuals';
import { AppsTab } from './components/AppsTab';
import { ConnectionsTab } from './components/ConnectionsTab';
import { DPITab } from './components/DPITab';
import { DashboardTab } from './components/DashboardTab';
import { DebugModal, ResetDialog } from './components/DebugModal';
import {
  IconActivity,
  IconGrid,
  IconLifeBuoy,
  IconLayers,
  IconMoon,
  IconPower,
  IconSettings,
  IconShield,
  IconSun,
  IconTerminal,
  IconZap,
} from './components/Icons';
import { ProfilesTab } from './components/ProfilesTab';
import { RulesTab } from './components/RulesTab';
import { WindowClosePrompt } from './components/WindowClose';
import { SettingsTab } from './components/SettingsTab';
import { AppSettings, Profile, RuntimeStatus } from './types/api';

type TabKey = 'dashboard' | 'dpi' | 'apps' | 'rules' | 'profiles' | 'connections' | 'settings';
type RulesFilter = 'all' | 'dpi' | 'direct' | 'vpn' | 'block';

const TAB_TITLES: Record<TabKey, MessageKey> = {
  dashboard: 'Управление туннелем и узлами',
  dpi: 'Управление обходом DPI',
  apps: 'Раздельное туннелирование приложений',
  rules: 'Правила, списки DPI и прямые маршруты',
  profiles: 'Профили и подписки',
  connections: 'Соединения и журнал ядра',
  settings: 'Параметры сети, DNS и службы',
};

applyBrandToDocument();

export const App: React.FC = () => {
  const { t, locale, setLocale } = useI18n();
  const [tab, setTab] = useState<TabKey>('dashboard');
  const focusOpenVPN = useRef(false);
  useEffect(() => {
    if (tab !== 'settings' || !focusOpenVPN.current) return;
    focusOpenVPN.current = false;
    const panel = document.getElementById('openvpn-settings');
    panel?.focus();
    panel?.scrollIntoView({ block: 'center' });
  }, [tab]);
  const [rulesFilter, setRulesFilter] = useState<RulesFilter>('all');
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('myvpn-theme') as 'dark' | 'light') || 'dark';
  });
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [notice, setNotice] = useState<{ text: string; profile?: string }>();
  const [dismissedRecovery, setDismissedRecovery] = useState<string>();
  const [resetOpen, setResetOpen] = useState(false);
  const [debugBundle, setDebugBundle] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('myvpn-theme', theme);
  }, [theme]);

  const noticeTimer = useRef<number>();
  const notify = useCallback((text: string, profile?: string) => {
    clearTimeout(noticeTimer.current);
    setNotice({ text, profile });
    noticeTimer.current = window.setTimeout(() => setNotice(undefined), 4500);
  }, []);
  useEffect(() => () => clearTimeout(noticeTimer.current), []);

  // Record disabled and initial events too, so enabling notices or changing profiles never replays them.
  const lastSwitch = useRef<{ profile: string; sequence: number }>();
  useEffect(() => {
    if (!status || !settings) return;
    const previous = lastSwitch.current;
    const profile = status.active_profile_id;
    const { sequence = 0, from, to } = status.failover ?? {};
    lastSwitch.current = { profile, sequence };
    if (!previous || previous.profile !== profile || sequence <= previous.sequence
      || status.state !== 'connected' || !from || !to || from === to || settings.failover?.notify === false) return;
    notify(t('Сервер автоматически изменён с «{from}» на «{to}»', { from, to }), profile);
  }, [status, settings, notify, t]);

  const handleGoRules = (flt?: RulesFilter) => {
    setRulesFilter(flt || 'all');
    setTab('rules');
  };

  // A delayed poll must not revert the status returned after a disconnect or restart.
  const requests = useRef({ sent: 0, status: 0, settings: 0 });
  const refreshStatus = useCallback(async () => {
    const id = ++requests.current.sent;
    const next = await api.getStatus();
    if (id > requests.current.status) {
      requests.current.status = id;
      setStatus(next);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    const id = ++requests.current.sent;
    const [profData, cfg] = await Promise.all([api.getProfiles(), api.getSettings(), refreshStatus()]);
    if (id > requests.current.settings) {
      requests.current.settings = id;
      setProfiles(profData.profiles || []);
      setSettings(cfg);
    }
  }, [refreshStatus]);

  const settingsLoadedRef = useRef(false);
  settingsLoadedRef.current = settings !== null;

  useEffect(() => {
    refreshAll().catch(() => {});
    const id = setInterval(() => {
      if (!settingsLoadedRef.current) {
        refreshAll().catch(() => {});
        return;
      }
      refreshStatus().catch(() => {});
    }, 1200);
    return () => clearInterval(id);
  }, [refreshAll, refreshStatus]);

  const showDiagnostics = async () => {
    try {
      const res = await api.getDebugBundle();
      setDebugBundle(res.bundle);
    } catch (e: any) {
      notify(t('Ошибка диагностики') + ': ' + e.message);
    }
  };

  const handleEmergencyReset = async () => {
    try {
      const rep = await api.healNetwork(false);
      await refreshAll();
      notify([t('Сброс сети выполнен'), ...(rep.actions || []).map(localizeError)].join(' · '));
    } catch (e: any) {
      notify(t('Ошибка сброса') + ': ' + e.message);
    }
  };

  if (!status || !settings) {
    return <div style={{ padding: 24 }} className="text-sub">{t('Инициализация клиента…')}</div>;
  }

  const { connected: isConnected, warning, detail, blocked, uncertain, dotClass } = connectionView(status);
  const workWarning = tab === 'dashboard' && status.openvpn.adapter_up && !uncertain && openVPNGuard(settings, status)?.warning;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-bar">
          <BrandSidebarLogo theme={theme} state={warning ? 'disconnected' : status.state} />
          <span className="badge mono" title={APP_VERSION}>{APP_VERSION}</span>
        </div>

        <div className="nav-section">
          <div className="nav-section-label">{t('Рабочая область')}</div>
          <div className="nav-list">
            <button
              className={`nav-item ${tab === 'dashboard' ? 'active' : ''}`}
              onClick={() => setTab('dashboard')}
            >
              <span className="nav-item-left">
                <IconPower size={14} />
                <span>{t('Подключение')}</span>
              </span>
              <span className={dotClass} />
            </button>
            <button
              className={`nav-item ${tab === 'dpi' ? 'active' : ''}`}
              onClick={() => setTab('dpi')}
            >
              <span className="nav-item-left">
                <IconZap size={14} />
                <span>{t('Обход DPI')}</span>
              </span>
              {status.dpi?.running ? (
                <span className="badge badge-success">{t('Вкл')}</span>
              ) : (
                <span className="status-dot" />
              )}
            </button>
            <button
              className={`nav-item ${tab === 'apps' ? 'active' : ''}`}
              onClick={() => setTab('apps')}
            >
              <span className="nav-item-left">
                <IconGrid size={14} />
                <span>{t('Приложения')}</span>
              </span>
              {settings.per_app.mode !== 'global' && (
                <span className="badge badge-info">
                  {settings.per_app.mode === 'whitelist' ? t('В VPN') : t('Мимо VPN')}
                </span>
              )}
            </button>
            <button
              className={`nav-item ${tab === 'rules' ? 'active' : ''}`}
              onClick={() => {
                setRulesFilter('all');
                setTab('rules');
              }}
            >
              <span className="nav-item-left">
                <IconShield size={14} />
                <span>{t('Правила и списки')}</span>
              </span>
            </button>
            <button
              className={`nav-item ${tab === 'profiles' ? 'active' : ''}`}
              onClick={() => setTab('profiles')}
            >
              <span className="nav-item-left">
                <IconLayers size={14} />
                <span>{t('Подписки')}</span>
              </span>
              <span className="text-muted mono">{profiles.length}</span>
            </button>
          </div>
        </div>

        <div className="nav-section">
          <div className="nav-section-label">{t('Мониторинг и среда')}</div>
          <div className="nav-list">
            <button
              className={`nav-item ${tab === 'connections' ? 'active' : ''}`}
              onClick={() => setTab('connections')}
            >
              <span className="nav-item-left">
                <IconActivity size={14} />
                <span>{t('Соединения и логи')}</span>
              </span>
            </button>
            <button
              className={`nav-item ${tab === 'settings' ? 'active' : ''}`}
              onClick={() => setTab('settings')}
            >
              <span className="nav-item-left">
                <IconSettings size={14} />
                <span>{t('Настройки')}</span>
              </span>
            </button>
          </div>
        </div>

        <div className="sidebar-bottom">
          <button className="btn" onClick={showDiagnostics}>
            <IconTerminal size={14} />
            <span>{t('Диагностика')}</span>
          </button>
          <button className="btn btn-danger" onClick={() => setResetOpen(true)}>
            <IconLifeBuoy size={14} />
            <span>{t('Аварийный сброс сети')}</span>
          </button>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="row">
            <span className="topbar-title">{t(TAB_TITLES[tab])}</span>
            {settings.dry_run_mode && <span className="badge badge-warning">DRY-RUN</span>}
          </div>
          <div className="row">
            <div className="language-switch" role="group" aria-label={t('Язык интерфейса')}>
              {(['ru', 'en'] as const).map(code => (
                <button
                  key={code}
                  lang={code}
                  title={code === 'ru' ? 'Русский' : 'English'}
                  aria-pressed={locale === code}
                  onClick={() => {
                    setLocale(code);
                    if (code !== locale) setNotice(undefined);
                  }}
                >
                  {code.toUpperCase()}
                </button>
              ))}
            </div>
            <button
              className="btn btn-ghost btn-icon"
              title={theme === 'dark' ? t('Светлая тема') : t('Тёмная тема')}
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            >
              {theme === 'dark' ? <IconSun size={14} /> : <IconMoon size={14} />}
            </button>
          </div>
        </header>

        {(blocked || uncertain || status.core_warning || status.proxy_warning || workWarning || settings.mode === 'system_proxy') && (
          <div className="network-warnings" data-blocked={!!blocked}>
            {(blocked || uncertain) && (
              <div className="between" role="alert">
                <span>
                  {uncertain ? t('Служба не подтвердила состояние Kill Switch. Трафик может быть заблокирован.')
                    : t('Kill Switch блокирует трафик VPN. Приложения без точного исключения могут временно потерять прямой доступ.')}
                  {blocked && settings.kill_switch === false && ' ' + t('Чтобы восстановить доступ, нажмите «Отключить и снять блокировку».')}
                </span>
                {tab !== 'dashboard' && (
                  <button className="btn btn-sm" onClick={() => setTab('dashboard')}>{t('Открыть подключение')}</button>
                )}
              </div>
            )}
            {status.core_warning && <div role="alert">{localizeError(status.core_warning)}</div>}
            {status.proxy_warning && <div role="alert">{localizeError(status.proxy_warning)}</div>}
            {workWarning && (
              <div className="between" role="status">
                <span>{t(workWarning)}</span>
                <button className="btn btn-sm" onClick={() => { focusOpenVPN.current = true; setTab('settings'); }}>
                  {t('Настроить OpenVPN')}
                </button>
              </div>
            )}
            {settings.mode === 'system_proxy' && (
              <div>{t('Правила действуют только для трафика, который приложения отправляют через системный прокси. Остальные соединения могут идти напрямую.')}</div>
            )}
          </div>
        )}
        <main className="content-scroll">
          {status.self_heal_triggered && status.self_heal_triggered !== dismissedRecovery && (
            <div className="notice-bar">
              <span>{t('Восстановление после сбоя')}: {status.self_heal_triggered.split('; ').map(localizeError).join(' · ')}</span>
              <button className="btn btn-sm" onClick={() => setDismissedRecovery(status.self_heal_triggered)}>
                {t('Закрыть')}
              </button>
            </div>
          )}
          {notice && (!notice.profile || (isConnected && notice.profile === status.active_profile_id && status.failover?.to)) && (
            <div className="notice-bar" role="status">
              <span>{notice.text}</span>
            </div>
          )}

          {tab === 'dashboard' && (
            <DashboardTab
              theme={theme}
              status={status}
              settings={settings}
              profiles={profiles}
              onRefreshAll={refreshAll}
              onNotify={notify}
              onGoProfiles={() => setTab('profiles')}
              onGoApps={() => setTab('apps')}
              onGoDPI={() => setTab('dpi')}
            />
          )}
          {tab === 'dpi' && (
            <DPITab
              onGoApps={() => setTab('apps')}
              status={status}
              settings={settings}
              onRefreshAll={refreshAll}
              onNotify={notify}
              onGoRules={handleGoRules}
            />
          )}
          {tab === 'apps' && (
            <AppsTab
              settings={settings}
              onRefreshAll={refreshAll}
              onNotify={notify}
            />
          )}
          {tab === 'rules' && (
            <RulesTab
              status={status}
              settings={settings}
              initialFilter={rulesFilter}
              onRefreshAll={refreshAll}
              onNotify={notify}
              onGoApps={() => setTab('apps')}
            />
          )}
          {tab === 'profiles' && (
            <ProfilesTab
              profiles={profiles}
              activeProfileId={status.active_profile_id}
              onRefreshAll={refreshAll}
              onNotify={notify}
            />
          )}
          {tab === 'connections' && (
            <ConnectionsTab
              onGoApps={() => setTab('apps')}
              settings={settings}
              onRefreshAll={refreshAll}
              onNotify={notify}
            />
          )}
          {tab === 'settings' && (
            <SettingsTab
              profiles={profiles}
              settings={settings}
              status={status}
              onRefreshAll={refreshAll}
              onNotify={notify}
              onGoRules={handleGoRules}
            />
          )}
        </main>
      </div>

      <footer className="statusbar">
        <div className="row" style={{ gap: 14 }}>
          <span className="row" style={{ gap: 6 }}>
            <span className={dotClass} />
            <span>{detail ? t(detail)
              : isConnected && settings.mode === 'system_proxy' ? t('Системный прокси включён')
              : isConnected ? t('Туннель активен') : t('VPN откл.')}</span>
          </span>
          <span className="row" style={{ gap: 6 }}>
            <span className={status.dpi?.running ? 'status-dot online' : 'status-dot'} />
            <span>{status.dpi?.running ? `DPI: ${status.dpi.active_preset || t('Активен')}` : t('DPI откл.')}</span>
          </span>
          <span className="mono">{t('Прокси')}: 127.0.0.1:{settings.mixed_port}</span>
          <span>
            {t('Служба')}: {status.service.running ? t('Активна') : status.service.installed ? t('Спит') : t('Не установлена')}
          </span>
        </div>
        <div className="row" style={{ gap: 14 }}>
          {settings.openvpn.enabled && (
            <span className="openvpn-footer" title={status.openvpn.interface_name}>
              OpenVPN: {status.openvpn.adapter_up ? status.openvpn.interface_name : t('Ожидание')}
            </span>
          )}
          <span className="mono">{localizeError(status.sing_box_version || '')}</span>
        </div>
      </footer>

      {debugBundle !== null && <DebugModal bundle={debugBundle} onClose={() => setDebugBundle(null)} />}
      {resetOpen && (
        <ResetDialog
          killSwitchActive={status.kill_switch_active || uncertain}
          onClose={() => setResetOpen(false)}
          onConfirm={() => {
            setResetOpen(false);
            handleEmergencyReset();
          }}
        />
      )}
      <WindowClosePrompt />
    </div>
  );
};
