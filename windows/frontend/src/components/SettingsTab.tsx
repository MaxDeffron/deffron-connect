import React, { useState } from 'react';
import { localizeError, useI18n } from '../i18n';
import { api, type SettingsPatch } from '../api/client';
import { AppSettings, DomainStrategy, FailoverSettings, Profile, RuntimeStatus } from '../types/api';
import { WindowCloseSetting } from './WindowClose';
import { IconShield, IconSliders } from './Icons';
import { failoverModes, openVPNGuard } from '../connection';
import { PriorityList } from './PriorityList';

const modeHints = {
  smart: 'Сначала ищет сервер в той же стране, затем в других.',
  same_country: 'Ждёт доступного сервера в той же стране.',
  priority: 'Использует только серверы из списка активного профиля, по порядку.',
  manual: 'Вы сами выбираете другой сервер при сбое.',
} as const;

interface Props {
  settings: AppSettings;
  status: RuntimeStatus;
  profiles: Profile[];
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoRules?: (filter?: 'all' | 'dpi' | 'direct' | 'vpn' | 'block') => void;
}

function OpenVPNDiagnostics({ settings, status }: Pick<Props, 'settings' | 'status'>) {
  const { t } = useI18n();
  const info = status.openvpn;
  const guard = openVPNGuard(settings, status);
  if (!settings.openvpn.enabled || (!info.adapter_up && !guard)) return null;
  const dns = info.dns_count ?? info.dns_servers?.length;
  const domains = info.domains_count ?? info.dns_suffixes?.length;
  return (
    <div className="panel-subtle openvpn-diagnostics text-sub">
      {info.adapter_up && (
        <div className="row">
          {info.driver && <span className="badge">{info.driver === 'other' ? t('Другой драйвер') : info.driver.toUpperCase()}</span>}
          <span className="badge">{t('Маршруты · {count}', { count: info.routes_count })}</span>
          {dns != null && <span className="badge">{t('DNS-серверы · {count}', { count: dns })}</span>}
          {domains != null && <span className="badge">{t('Рабочие домены · {count}', { count: domains })}</span>}
        </div>
      )}
      {guard && (
        <div className="row" role="status">
          {guard.warning && <span className="warning">{t(guard.warning)}</span>}
          {guard.state === 'updating' && t('Служба обновляет правила Kill Switch для OpenVPN…')}
          {guard.state === 'ready' && <span>{t('Правила Kill Switch установлены.')}</span>}
          {(guard.state === 'ready' || guard.state === 'no_dns') && (
            <>
              {info.guard_routes != null && <span className="badge">{t('Разрешено подсетей · {count}', { count: info.guard_routes })}</span>}
              {info.guard_dns != null && <span className="badge">{t('Разрешено DNS-серверов · {count}', { count: info.guard_dns })}</span>}
            </>
          )}
        </div>
      )}
      {info.adapter_up && dns === 0 && <div>{t('Рабочие DNS-серверы не обнаружены. Проверьте настройки DNS в профиле OpenVPN.')}</div>}
      {info.adapter_up && !!dns && domains === 0 && <div>{t('Если внутренний сайт не открывается, добавьте его имя в рабочие домены.')}</div>}
    </div>
  );
}

type Draft = Omit<SettingsPatch, 'mixed_port' | 'mtu'> & {
  mixed_port?: string;
  mtu?: string;
  domains?: string;
  cidrs?: string;
};

export const SettingsTab: React.FC<Props> = ({ settings, status, profiles, onRefreshAll, onNotify, onGoRules }) => {
  const { t } = useI18n();
  // Keep only edits here. A refresh can update untouched fields without discarding drafts.
  const [draft, setDraft] = useState<Draft>({});
  const [saving, setSaving] = useState<'settings' | 'startup' | null>(null);
  const form = { ...settings, ...draft, openvpn: { ...settings.openvpn, ...draft.openvpn } };
  const proxyOnly = settings.mode === 'system_proxy';
  const profile = profiles.find(item => item.id === status.active_profile_id);
  const failover = { ...settings.failover, ...draft.failover };
  const setFailover = (changes: Partial<FailoverSettings>) => {
    setDraft({ ...draft, failover: { ...draft.failover, ...changes } });
  };
  const mode = failover.mode ?? 'smart';
  const dirty = Object.keys(draft).length > 0;
  const port = Number(form.mixed_port);
  const invalidPort = !Number.isInteger(port) || port < 1024 || port > 65535;
  const portError = invalidPort ? t('Укажите разные порты от 1024 до 65535')
    : port === settings.clash_api_port ? t('Порты локального прокси и API должны отличаться') : '';

  const parseCommaList = (txt: string) => txt.split(/[,;\n]+/).map(s => s.trim()).filter(Boolean);

  const handleSave = async () => {
    if (portError || saving) return;
    const { mixed_port, mtu, domains, cidrs, ...changes } = draft;
    const patch: SettingsPatch = changes;
    if (mixed_port !== undefined) patch.mixed_port = port;
    if (mtu !== undefined) patch.mtu = Number(mtu);
    if (domains !== undefined || cidrs !== undefined) {
      patch.openvpn = { ...patch.openvpn };
      if (domains !== undefined) patch.openvpn.custom_domains = parseCommaList(domains);
      if (cidrs !== undefined) patch.openvpn.custom_cidrs = parseCommaList(cidrs);
    }
    setSaving('settings');
    try {
      await api.saveSettings(patch);
      await onRefreshAll();
      setDraft(current => current === draft ? {} : current);
      onNotify(t('Параметры сохранены'));
    } catch (e: any) {
      onNotify(t('Не удалось сохранить настройки: {error}', { error: e.message }));
    } finally {
      setSaving(null);
    }
  };

  const saveStartup = async (key: 'launch_on_startup' | 'service_autostart', enabled: boolean) => {
    setSaving('startup');
    try {
      await api.saveSettings({ [key]: enabled });
      await onRefreshAll();
      if (key === 'launch_on_startup') {
        onNotify(enabled ? t('Автозапуск приложения включён') : t('Автозапуск приложения отключён'));
      } else {
        onNotify(enabled ? t('Служба будет запускаться вместе с Windows') : t('Служба будет запускаться по запросу'));
      }
    } catch (e: any) {
      onNotify(t(key === 'launch_on_startup' ? 'Ошибка автозапуска: {error}' : 'Ошибка режима службы: {error}', { error: e.message }));
    } finally {
      setSaving(null);
    }
  };

  const handleServiceAction = async (install: boolean) => {
    try {
      if (install) {
        await api.installService();
        onNotify(t('Служба DeffronConnectService установлена и запущена'));
      } else {
        await api.uninstallService();
        onNotify(t('Служба DeffronConnectService удалена, сетевые параметры восстановлены'));
      }
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Операция со службой: {error}', { error: e.message }));
    }
  };

  return (
    <div className="settings-page">
      <div className="panel protection-panel">
        <div className="row panel-title"><IconShield size={15} />{t('Защита соединения')}</div>
        <ToggleRow
          title={t('Kill Switch')}
          desc={proxyOnly ? t('Доступно только в режимах TUN и TUN + прокси.')
            : [t('При сбое туннеля блокирует выход в интернет вне исключений. Действует на весь ПК и может прервать работу другого VPN. Чтобы снять блокировку, нажмите «Отключить».'),
              t('При остановке службы Windows блокировка снимается.')].join(' ')}
          disabled={proxyOnly}
          checked={!proxyOnly && form.kill_switch !== false}
          onChange={kill_switch => setDraft({ ...draft, kill_switch })}
        />
        {!proxyOnly && form.kill_switch !== false && form.openvpn.enabled && (
          <div className="text-sub">{t('Kill Switch может заблокировать нераспознанный корпоративный адаптер, например Wintun.')}</div>
        )}
        <div className="between">
          <div>
            <label htmlFor="failover-mode">{t('Смена сервера при сбое')}</label>
            <div className="text-muted" id="failover-hint">{t(modeHints[mode])}</div>
          </div>
          <select className="select" id="failover-mode" aria-describedby="failover-hint" value={mode}
            onChange={e => setFailover({ mode: e.target.value as FailoverSettings['mode'] })}>
            {Object.entries(failoverModes).map(([key, label]) => <option key={key} value={key}>{t(label)}</option>)}
          </select>
        </div>
        {mode === 'priority' && (profile ? (
          <PriorityList profile={profile}
            order={draft.failover?.priority?.[profile.id] ?? settings.failover?.priority?.[profile.id] ?? []}
            onChange={order => setFailover({ priority: { ...draft.failover?.priority, [profile.id]: order } })}
          />
        ) : <div className="text-muted">{t('Активируйте профиль в разделе «Подписки».')}</div>)}
        <div className="grid-3 failover-options">
          <ToggleRow
            title={t('Фоновая проверка')}
            desc={t('Проверять текущий сервер раз в 90 секунд.')}
            disabled={mode === 'manual'}
            checked={mode !== 'manual' && !!failover.background_checks}
            onChange={background_checks => setFailover({ background_checks })}
          />
          <ToggleRow
            title={t('Автовозврат')}
            desc={mode === 'priority' ? t('Дополнительно проверять и возвращать выбранный сервер, даже если его нет в списке.')
              : t('Дополнительно проверять выбранный сервер и возвращаться к нему.')}
            checked={mode !== 'manual' && !!failover.auto_return}
            disabled={mode === 'manual'}
            onChange={auto_return => setFailover({ auto_return })}
          />
          <ToggleRow
            title={t('Уведомления')}
            desc={t('Сообщать о смене сервера в приложении.')}
            disabled={mode === 'manual'}
            checked={mode !== 'manual' && failover.notify !== false}
            onChange={notify => setFailover({ notify })}
          />
        </div>
      </div>
      <section id="openvpn-settings" tabIndex={-1} aria-labelledby="openvpn-title" className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between">
          <div>
            <div className="row openvpn-header">
              <span id="openvpn-title" className="panel-title">{t('Совместимость с OpenVPN')}</span>
              <span className="badge">
                {!form.openvpn.enabled
                  ? t('Выключена')
                  : !settings.openvpn.enabled
                  ? t('Включится после сохранения')
                  : status.openvpn.adapter_up
                  ? status.openvpn.interface_name || 'OpenVPN'
                  : t('Ожидание адаптера…')}
              </span>
            </div>
            <div className="text-sub" style={{ marginTop: 2 }}>
              {t('Автоматически исключать маршруты OpenVPN и использовать отдельный DNS для корпоративных доменов.')}
            </div>
          </div>

          <label className="switch">
            <input
              type="checkbox"
              aria-label={t('Совместимость с OpenVPN')}
              checked={form.openvpn.enabled}
              onChange={(e) =>
                setDraft({ ...draft, openvpn: { ...draft.openvpn, enabled: e.target.checked } })
              }
            />
            <span className="switch-track" />
          </label>
        </div>

        {form.openvpn.enabled && <OpenVPNDiagnostics settings={settings} status={status} />}
        {form.openvpn.enabled && (
          <div className="grid-2">
            <div>
              <label className="text-muted">
                {t('Сервер OpenVPN (из профиля или вручную)')}
              </label>
              <input
                className="input mono"
                placeholder={t('Автопоиск в OpenVPN Connect')}
                value={form.openvpn.gateway_host || ''}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    openvpn: { ...draft.openvpn, gateway_host: e.target.value },
                  })
                }
              />
            </div>
            <div>
              <label className="text-muted" htmlFor="work-domains">{t('Рабочие домены через запятую')}</label>
              <input
                id="work-domains"
                aria-describedby="work-domains-hint"
                className="input mono"
                placeholder="corp.example.com, intranet.example.com"
                value={draft.domains ?? (settings.openvpn.custom_domains || []).join(', ')}
                onChange={(e) => setDraft({ ...draft, domains: e.target.value })}
              />
              <div className="text-muted" id="work-domains-hint">{t('Укажите имя сайта без https:// и пути. Правило охватит и его поддомены.')}</div>
            </div>
            <div>
              <label className="text-muted">{t('Рабочие подсети (необязательно)')}</label>
              <input
                className="input mono"
                placeholder="192.0.2.0/24"
                value={draft.cidrs ?? (settings.openvpn.custom_cidrs || []).join(', ')}
                onChange={(e) => setDraft({ ...draft, cidrs: e.target.value })}
              />
            </div>
            <div>
              <label className="text-muted">{t('Адаптер OpenVPN (пустое поле для автопоиска)')}</label>
              <input
                className="input"
                placeholder={t('Автопоиск')}
                value={form.openvpn.adapter_name}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    openvpn: { ...draft.openvpn, adapter_name: e.target.value },
                  })
                }
              />
            </div>
          </div>
        )}
      </section>

      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between">
          <div>
            <div className="row">
              <span className="panel-title">{t('Служба и автозапуск Windows')}</span>
              <span className={status.service.running ? 'badge badge-success' : 'badge'}>
                {status.service.running
                  ? t('Активна')
                  : status.service.installed
                  ? t('Остановлена (по запросу)')
                  : t('Не установлена')}
              </span>
            </div>
            <div className="text-sub" style={{ marginTop: 2 }}>
              {t('По умолчанию служба запускается вместе с приложением и останавливается при выходе.')}
            </div>
          </div>

          <div className="row">
            <button className="btn" onClick={() => handleServiceAction(true)}>
              {status.service.installed ? t('Переустановить') : t('Установить службу')}
            </button>
            {status.service.installed && (
              <button className="btn btn-danger" onClick={() => handleServiceAction(false)}>
                {t('Удалить службу')}
              </button>
            )}
          </div>
        </div>

        {status.service.message && <div className="text-sub">{localizeError(status.service.message)}</div>}
        <div className="grid-2">
          <ToggleRow
            title={t('Открывать приложение при входе в Windows')}
            desc={t('По умолчанию автозапуск отключён')}
            disabled={!!saving}
            checked={Boolean(settings.launch_on_startup)}
            onChange={v => saveStartup('launch_on_startup', v)}
          />
          <ToggleRow
            title={t('Запускать службу вместе с Windows')}
            desc={t('Рекомендуем отключить, чтобы служба завершалась при выходе из приложения')}
            disabled={!!saving}
            checked={Boolean(settings.service_autostart)}
            onChange={v => saveStartup('service_autostart', v)}
          />
        </div>
        <WindowCloseSetting />
      </div>

      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between">
          <span className="panel-title">{t('DNS и маршрутизация')}</span>
          {onGoRules && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onGoRules('all')}
            >
              <IconSliders size={12} />
              <span>{t('Домены и подсети')}</span>
            </button>
          )}
        </div>

        <div className="grid-2">
          <div>
            <label className="text-muted">{t('Удалённый DNS (через туннель)')}</label>
            <input
              className="input mono"
              value={form.remote_dns}
              onChange={(e) => setDraft({ ...draft, remote_dns: e.target.value })}
            />
          </div>
          <div>
            <label className="text-muted">{t('Прямой DNS (исходящий сервер и .ru)')}</label>
            <input
              className="input mono"
              value={form.direct_dns}
              onChange={(e) => setDraft({ ...draft, direct_dns: e.target.value })}
            />
          </div>
        </div>

        <div className="grid-2">
          <div>
            <label className="text-muted">{t('Разрешение доменных имён')}</label>
            <select
              className="select"
              value={form.domain_strategy}
              onChange={(e) => setDraft({ ...draft, domain_strategy: e.target.value as DomainStrategy })}
            >
              <option value="prefer_ipv4">{t('Предпочитать IPv4')}</option>
              <option value="ipv4_only">{t('Только IPv4')}</option>
              <option value="prefer_ipv6">{t('Предпочитать IPv6')}</option>
              <option value="as_is">{t('Без изменений')}</option>
            </select>
          </div>
          <div className="grid-2">
            <div>
              <label className="text-muted">{t('Локальный порт прокси')}</label>
              <input
                className="input mono"
                type="number"
                aria-label={t('Локальный порт прокси')}
                aria-invalid={!!portError}
                aria-describedby={portError ? 'port-error' : undefined}
                min={1024}
                max={65535}
                value={form.mixed_port}
                onChange={(e) => setDraft({ ...draft, mixed_port: e.target.value })}
              />
              {portError && <div id="port-error" role="alert" style={{ color: 'var(--danger)' }}>{portError}</div>}
            </div>
            <div>
              <label className="text-muted">{t('MTU интерфейса TUN')}</label>
              <input
                className="input mono"
                type="number"
                aria-label={t('MTU интерфейса TUN')}
                disabled={proxyOnly}
                value={form.mtu}
                onChange={(e) => setDraft({ ...draft, mtu: e.target.value })}
              />
            </div>
          </div>
        </div>

        <div className="grid-2">
          <ToggleRow
            title={t('Строгая маршрутизация')}
            desc={proxyOnly ? t('MTU и строгая маршрутизация доступны только с TUN.')
              : form.openvpn.enabled ? t('Отключена для совместимости с OpenVPN.')
              : t('Блокировать DNS-запросы вне TUN через WFP')}
            disabled={proxyOnly || form.openvpn.enabled}
            checked={!proxyOnly && !form.openvpn.enabled && form.strict_route}
            onChange={(v) => setDraft({ ...draft, strict_route: v })}
          />
          <ToggleRow
            title={t('Прямой доступ к .ru / РФ')}
            desc={t('Направлять домены .ru, .рф, сервисы Яндекса и VK, подсети РФ мимо VPN')}
            checked={form.direct_ru}
            onChange={(v) => setDraft({ ...draft, direct_ru: v })}
          />
          <ToggleRow
            title={t('Защита от .ru-зеркал ИИ-сервисов')}
            desc={t('Блокировать openai.ru и claude.ru, направлять google.ru через VPN')}
            checked={form.block_foreign_ru_mirrors}
            onChange={(v) => setDraft({ ...draft, block_foreign_ru_mirrors: v })}
          />
          <ToggleRow
            title={t('Защита WebRTC (блокировка STUN)')}
            desc={proxyOnly ? t('Блокирует только запросы STUN, отправленные через прокси.') : t('Снижает риск раскрытия IP-адреса через WebRTC')}
            checked={form.block_webrtc}
            onChange={(v) => setDraft({ ...draft, block_webrtc: v })}
          />
          <ToggleRow
            title={t('Фрагментация TLS')}
            desc={t('Включите при фильтрации TLS ClientHello')}
            checked={form.tls_tricks}
            onChange={(v) => setDraft({ ...draft, tls_tricks: v })}
          />
          <ToggleRow
            title={t('Прямой доступ к локальной сети')}
            desc={t('Подключаться к локальным устройствам и роутеру без VPN')}
            checked={form.bypass_lan}
            onChange={(v) => setDraft({ ...draft, bypass_lan: v })}
          />
          <ToggleRow
            title={t('Проверка конфигурации (Dry Run)')}
            desc={t('Выполнить sing-box check без запуска TUN')}
            checked={form.dry_run_mode}
            onChange={(v) => setDraft({ ...draft, dry_run_mode: v })}
          />
        </div>

      </div>
      <div className="row settings-actions" data-dirty={dirty}>
        {dirty && <span className="text-sub">{t('Есть несохранённые изменения')}</span>}
        <button className="btn btn-primary" disabled={!!saving || !!portError || !dirty} onClick={handleSave}>
          {saving === 'settings' ? t('Сохранение…') : t('Сохранить настройки')}
        </button>
      </div>
    </div>
  );
};

const ToggleRow: React.FC<{
  title: string;
  desc: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
}> = ({ title, desc, checked, disabled, onChange }) => (
  <div className="panel-subtle between">
    <div>
      <div style={{ fontSize: 12.5, fontWeight: 500 }}>{title}</div>
      <div className="text-muted">{desc}</div>
    </div>
    <label className="switch">
      <input type="checkbox" aria-label={title} disabled={disabled} checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="switch-track" />
    </label>
  </div>
);
