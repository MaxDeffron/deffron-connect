import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { api } from '../api/client';
import { AppSettings, DomainStrategy, RuntimeStatus } from '../types/api';
import { WindowCloseSetting } from './WindowClose';
import { IconSliders } from './Icons';

interface Props {
  settings: AppSettings;
  status: RuntimeStatus;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoRules?: (filter?: 'all' | 'dpi' | 'direct' | 'vpn' | 'block') => void;
}

export const SettingsTab: React.FC<Props> = ({ settings, status, onRefreshAll, onNotify, onGoRules }) => {
  const { t } = useI18n();
  const [form, setForm] = useState<AppSettings>(settings);
  const [ovpnDomainsText, setOvpnDomainsText] = useState(
    (settings.openvpn.custom_domains || []).join(', ')
  );
  const [ovpnCidrsText, setOvpnCidrsText] = useState(
    (settings.openvpn.custom_cidrs || []).join(', ')
  );
  const [saving, setSaving] = useState(false);
  const lastExtDomainsRef = useRef((settings.openvpn.custom_domains || []).join(', '));
  const lastExtCidrsRef = useRef((settings.openvpn.custom_cidrs || []).join(', '));

  useEffect(() => {
    setForm(settings);
    const nextDom = (settings.openvpn.custom_domains || []).join(', ');
    const nextCidr = (settings.openvpn.custom_cidrs || []).join(', ');
    if (nextDom !== lastExtDomainsRef.current) {
      lastExtDomainsRef.current = nextDom;
      setOvpnDomainsText(nextDom);
    }
    if (nextCidr !== lastExtCidrsRef.current) {
      lastExtCidrsRef.current = nextCidr;
      setOvpnCidrsText(nextCidr);
    }
  }, [settings]);

  const parseCommaList = (txt: string) =>
    txt
      .split(/[,;\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const buildMergedForm = (base: AppSettings): AppSettings => ({
    ...base,
    openvpn: {
      ...base.openvpn,
      custom_domains: parseCommaList(ovpnDomainsText),
      custom_cidrs: parseCommaList(ovpnCidrsText),
    },
  });

  const handleSave = async () => {
    setSaving(true);
    try {
      const next: AppSettings = {
        ...form,
        openvpn: {
          ...form.openvpn,
          custom_domains: parseCommaList(ovpnDomainsText),
          custom_cidrs: parseCommaList(ovpnCidrsText),
        },
      };
      await api.saveSettings(next);
      await onRefreshAll();
      onNotify(t('Параметры сохранены'));
    } catch (e: any) {
      onNotify(t('Не удалось сохранить настройки: {error}', { error: e.message }));
    } finally {
      setSaving(false);
    }
  };

  const handleServiceAction = async (install: boolean) => {
    try {
      if (install) {
        await api.installService();
        onNotify(t('Служба MyVPNService установлена и запущена'));
      } else {
        await api.uninstallService();
        onNotify(t('Служба MyVPNService удалена, сетевые параметры восстановлены'));
      }
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Операция со службой: {error}', { error: e.message }));
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between">
          <div>
            <div className="row">
              <span className="panel-title">{t('Совместимость с OpenVPN')}</span>
              <span className={status.openvpn.adapter_up ? 'badge badge-success' : 'badge'}>
                {!form.openvpn.enabled
                  ? t('Выключена')
                  : status.openvpn.adapter_up
                  ? t('{adapter} (маршрутов: {count})', { adapter: status.openvpn.interface_name || 'OpenVPN', count: status.openvpn.routes_count })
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
                setForm({ ...form, openvpn: { ...form.openvpn, enabled: e.target.checked } })
              }
            />
            <span className="switch-track" />
          </label>
        </div>

        {form.openvpn.enabled && (
          <div className="grid-2">
            <div>
              <label className="text-muted">
                {t('Сервер OpenVPN (из профиля или вручную)')}
              </label>
              <input
                className="input mono"
                placeholder={t('Автопоиск в OpenVPN Connect или vpn.example.com')}
                value={form.openvpn.gateway_host || ''}
                onChange={(e) =>
                  setForm({
                    ...form,
                    openvpn: { ...form.openvpn, gateway_host: e.target.value },
                  })
                }
              />
            </div>
            <div>
              <label className="text-muted">{t('Рабочие домены через запятую')}</label>
              <input
                className="input mono"
                placeholder="corp.example.com, intranet.example.com"
                value={ovpnDomainsText}
                onChange={(e) => setOvpnDomainsText(e.target.value)}
              />
            </div>
            <div>
              <label className="text-muted">{t('Рабочие подсети (необязательно)')}</label>
              <input
                className="input mono"
                placeholder="192.0.2.0/24"
                value={ovpnCidrsText}
                onChange={(e) => setOvpnCidrsText(e.target.value)}
              />
            </div>
            <div>
              <label className="text-muted">{t('Адаптер OpenVPN (пустое поле для автопоиска)')}</label>
              <input
                className="input"
                placeholder={t('Автопоиск')}
                value={form.openvpn.adapter_name}
                onChange={(e) =>
                  setForm({
                    ...form,
                    openvpn: { ...form.openvpn, adapter_name: e.target.value },
                  })
                }
              />
            </div>
          </div>
        )}
      </div>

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

        <div className="grid-2">
          <ToggleRow
            title={t('Открывать приложение при входе в Windows')}
            desc={t('По умолчанию автозапуск отключён')}
            checked={Boolean(form.launch_on_startup)}
            onChange={async (v) => {
              const prevForm = form;
              const next = buildMergedForm({ ...form, launch_on_startup: v });
              setForm(next);
              try {
                await api.saveSettings(next);
                await onRefreshAll();
                onNotify(v ? t('Автозапуск приложения включён') : t('Автозапуск приложения отключён'));
              } catch (e: any) {
                setForm(prevForm);
                onNotify(t('Ошибка автозапуска: {error}', { error: e.message }));
              }
            }}
          />
          <ToggleRow
            title={t('Запускать службу вместе с Windows')}
            desc={t('Рекомендуем отключить, чтобы служба завершалась при выходе из приложения')}
            checked={Boolean(form.service_autostart)}
            onChange={async (v) => {
              const prevForm = form;
              const next = buildMergedForm({ ...form, service_autostart: v });
              setForm(next);
              try {
                await api.saveSettings(next);
                await onRefreshAll();
                onNotify(
                  v
                    ? t('Служба будет запускаться вместе с Windows')
                    : t('Служба будет запускаться по запросу')
                );
              } catch (e: any) {
                setForm(prevForm);
                onNotify(t('Ошибка режима службы: {error}', { error: e.message }));
              }
            }}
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
              onChange={(e) => setForm({ ...form, remote_dns: e.target.value })}
            />
          </div>
          <div>
            <label className="text-muted">{t('Прямой DNS (исходящий сервер и .ru)')}</label>
            <input
              className="input mono"
              value={form.direct_dns}
              onChange={(e) => setForm({ ...form, direct_dns: e.target.value })}
            />
          </div>
        </div>

        <div className="grid-2">
          <div>
            <label className="text-muted">{t('Разрешение доменных имён')}</label>
            <select
              className="select"
              value={form.domain_strategy}
              onChange={(e) => setForm({ ...form, domain_strategy: e.target.value as DomainStrategy })}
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
                value={form.mixed_port}
                onChange={(e) => setForm({ ...form, mixed_port: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="text-muted">{t('MTU интерфейса TUN')}</label>
              <input
                className="input mono"
                type="number"
                value={form.mtu}
                onChange={(e) => setForm({ ...form, mtu: Number(e.target.value) })}
              />
            </div>
          </div>
        </div>

        <div className="grid-2">
          <ToggleRow
            title={t('Строгая маршрутизация')}
            desc={t('Блокировать DNS-запросы вне TUN через WFP')}
            checked={form.strict_route}
            onChange={(v) => setForm({ ...form, strict_route: v })}
          />
          <ToggleRow
            title={t('Прямой доступ к .ru / РФ')}
            desc={t('Направлять домены .ru, .рф, сервисы Яндекса и VK, подсети РФ мимо VPN')}
            checked={form.direct_ru}
            onChange={(v) => setForm({ ...form, direct_ru: v })}
          />
          <ToggleRow
            title={t('Защита от .ru-зеркал ИИ-сервисов')}
            desc={t('Блокировать openai.ru и claude.ru, направлять google.ru через VPN')}
            checked={form.block_foreign_ru_mirrors}
            onChange={(v) => setForm({ ...form, block_foreign_ru_mirrors: v })}
          />
          <ToggleRow
            title={t('Защита WebRTC (блокировка STUN)')}
            desc={t('Снижает риск раскрытия IP-адреса через WebRTC')}
            checked={form.block_webrtc}
            onChange={(v) => setForm({ ...form, block_webrtc: v })}
          />
          <ToggleRow
            title={t('Фрагментация TLS')}
            desc={t('Включите при фильтрации TLS ClientHello')}
            checked={form.tls_tricks}
            onChange={(v) => setForm({ ...form, tls_tricks: v })}
          />
          <ToggleRow
            title={t('Прямой доступ к локальной сети')}
            desc={t('Подключаться к локальным устройствам и роутеру без VPN')}
            checked={form.bypass_lan}
            onChange={(v) => setForm({ ...form, bypass_lan: v })}
          />
          <ToggleRow
            title={t('Проверка конфигурации (Dry Run)')}
            desc={t('Выполнить sing-box check без запуска TUN')}
            checked={form.dry_run_mode}
            onChange={(v) => setForm({ ...form, dry_run_mode: v })}
          />
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 2 }}>
          <button className="btn btn-primary" disabled={saving} onClick={handleSave}>
            {saving ? t('Сохранение…') : t('Сохранить настройки')}
          </button>
        </div>
      </div>
    </div>
  );
};

const ToggleRow: React.FC<{
  title: string;
  desc: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}> = ({ title, desc, checked, onChange }) => (
  <div className="panel-subtle between">
    <div>
      <div style={{ fontSize: 12.5, fontWeight: 500 }}>{title}</div>
      <div className="text-muted">{desc}</div>
    </div>
    <label className="switch">
      <input type="checkbox" aria-label={title} checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="switch-track" />
    </label>
  </div>
);
