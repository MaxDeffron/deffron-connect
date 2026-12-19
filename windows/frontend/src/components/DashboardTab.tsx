import React, { useEffect, useRef, useState } from 'react';
import { localizeError, useI18n } from '../i18n';
import { api, formatBytes, formatSpeed, maskAddress, type SettingsPatch } from '../api/client';
import { connectionView, failoverModes } from '../connection';
import { BrandStatusEmblem } from '../brand/BrandVisuals';
import { AppSettings, ExternalIPInfo, Profile, RuntimeStatus, TunnelMode } from '../types/api';
import { IconEye, IconEyeOff, IconGlobe, IconPlus, IconPower, IconRefresh } from './Icons';

interface Props {
  theme?: 'dark' | 'light';
  status: RuntimeStatus;
  settings: AppSettings;
  profiles: Profile[];
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoProfiles: () => void;
  onGoApps: () => void;
  onGoDPI: () => void;
}

type IPCheck = 'idle' | 'checking' | 'failed' | ExternalIPInfo;

function ExternalIPControl({ via }: { via: 'vpn' | 'direct' | null }) {
  const { t } = useI18n();
  const [check, setCheck] = useState<IPCheck>('idle');
  const [revealed, setRevealed] = useState(false);
  const checking = check === 'checking';
  const info = typeof check === 'object' ? check : null;

  useEffect(() => {
    if (!via || !checking) return;
    const controller = new AbortController();
    const request = async () => {
      try {
        const result = await api.getExternalIP(via, controller.signal);
        if (controller.signal.aborted) return;
        setCheck(result.ip?.trim() && result.via_vpn === (via === 'vpn') ? result : 'failed');
      } catch {
        if (!controller.signal.aborted) setCheck('failed');
      }
    };
    void request();
    return () => controller.abort();
  }, [via, checking]);

  const refresh = () => {
    setRevealed(false);
    setCheck('checking');
  };

  const hint = via === 'vpn'
    ? t('Проверка через VPN. У приложений с прямым доступом IP может отличаться.')
    : via === 'direct'
    ? t('Внешний IP текущей сети. На него могут влиять другие VPN и прокси.')
    : undefined;

  return (
    <div className="row">
      <button
        className="btn btn-sm"
        style={{ whiteSpace: 'normal', minHeight: 24, height: 'auto' }}
        disabled={!via || checking}
        aria-pressed={info ? revealed : undefined}
        title={info ? `${revealed ? t('Скрыть IP.') : t('Показать IP.')} ${hint}` : hint}
        onClick={info ? () => setRevealed(!revealed) : refresh}
      >
        <IconGlobe size={13} />
        {!via ? t('Проверка IP недоступна') : check === 'idle'
          ? via === 'vpn' ? t('Проверить выходной IP VPN') : t('Проверить IP сети') : (
          <>
            <span>{via === 'vpn' ? t('Выходной IP VPN') : t('IP сети')}</span>
            {info ? (
              <span className="mono" style={{ overflowWrap: 'anywhere' }}>
                {maskAddress(info.ip, revealed)}{info.country ? ` · ${info.country}` : ''}
              </span>
            ) : (
              <span>{checking ? t('проверка…') : t('Ошибка проверки. Повторить')}</span>
            )}
          </>
        )}
        {info && (revealed ? <IconEyeOff size={12} /> : <IconEye size={12} />)}
      </button>
      <button
        className="btn btn-sm btn-ghost"
        disabled={!via || checking}
        onClick={refresh}
        title={t('Обновить внешний IP')}
      >
        <IconRefresh size={12} />
      </button>
    </div>
  );
}

export const DashboardTab: React.FC<Props> = ({
  theme = 'dark',
  status,
  settings,
  profiles,
  onRefreshAll,
  onNotify,
  onGoProfiles,
  onGoApps,
  onGoDPI,
}) => {
  const { t } = useI18n();
  const [pendingChanges, setPendingChanges] = useState(0);
  const busy = pendingChanges > 0;
  const [pinging, setPinging] = useState(false);
  const [pingingTag, setPingingTag] = useState<string | null>(null);
  const [revealedNodes, setRevealedNodes] = useState<Record<string, boolean>>({});

  const activeProfile =
    profiles.find((p) => p.id === status.active_profile_id) || profiles[0] || null;

  const {
    connected: isConnected, warning, detail, needsUnlock, uncertain, dotClass, unconfirmed,
    preferred, active, switched,
  } = connectionView(status);
  const server = (active || preferred) === 'auto' ? t('Автовыбор') : active || preferred;
  const appCount = (settings.per_app.targets || []).filter((target) => target.enabled).length;
  const isTransition = status.state === 'connecting' || status.state === 'stopping';
  const ipVia = busy || settings.dry_run_mode || needsUnlock || unconfirmed ? null
    : isConnected ? 'vpn' : status.state === 'disconnected' ? 'direct' : null;
  // Remount on route changes so even the first render cannot show the previous address.
  const ipKey = JSON.stringify([
    ipVia, status.started_at, status.active_profile_id, activeProfile?.updated_at,
    preferred, active, status.failover?.sequence,
  ]);

  const selectNode = async (profileId: string, nodeTag: string) => {
    if (profileId === status.active_profile_id && nodeTag === preferred
      && !status.failover?.to && !['waiting', 'checking'].includes(status.failover?.state)) return true;
    setPendingChanges(n => n + 1);
    try {
      await api.selectNode(profileId, nodeTag);
      await onRefreshAll();
      if (isConnected) {
        onNotify(t('Переключено на «{node}»', { node: nodeTag === 'auto' ? t('Автовыбор') : nodeTag }));
      }
      return true;
    } catch (e: any) {
      onNotify(t('Ошибка переключения: {error}', { error: e.message }));
      return false;
    } finally {
      setPendingChanges(n => n - 1);
    }
  };

  // A double-click emits two clicks. Reuse the first request even if it has already finished.
  const lastSelection = useRef<{ profile: string; tag: string; done: Promise<boolean> }>();
  const handleNodeClick = async (tag: string, clicks: number) => {
    if (!activeProfile || isTransition || status.core_warning) return;
    if (clicks <= 1) {
      lastSelection.current = busy ? undefined : {
        profile: activeProfile.id, tag, done: selectNode(activeProfile.id, tag),
      };
      return;
    }
    const selection = lastSelection.current;
    if (clicks !== 2 || isConnected || selection?.profile !== activeProfile.id || selection.tag !== tag) return;
    if (await selection.done && lastSelection.current === selection) await handleToggleVPN();
  };

  const handlePingOne = async (e: React.MouseEvent, nodeTag: string) => {
    e.stopPropagation();
    if (!activeProfile || pingingTag) return;
    setPingingTag(nodeTag);
    try {
      await api.pingNodes(activeProfile.id, nodeTag);
      await onRefreshAll();
    } catch {
      // ignore single node ping error
    } finally {
      setPingingTag(null);
    }
  };

  const handleToggleVPN = async (disconnect = isConnected) => {
    setPendingChanges(n => n + 1);
    try {
      if (disconnect) {
        const result = await api.disconnect();
        if (result.kill_switch_unknown) onNotify(t('Состояние Kill Switch неизвестно'));
        else if (result.kill_switch_active) onNotify(t('Не удалось снять блокировку Kill Switch'));
        else if (needsUnlock || uncertain) onNotify(t('Блокировка снята'));
        else onNotify(settings.mode === 'system_proxy' ? t('Системный прокси отключён') : t('Туннель отключён, настройки сети восстановлены'));
      } else {
        const connected = await api.connect();
        if (settings.dry_run_mode) onNotify(t('Проверка конфигурации sing-box пройдена'));
        else if (connected.state === 'connected' && !connectionView(connected).warning) {
          onNotify(settings.mode === 'system_proxy' ? t('Системный прокси включён') : t('Туннель запущен'));
        }
      }
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Ошибка: {error}', { error: e.message }));
      await onRefreshAll().catch(() => {});
    } finally {
      setPendingChanges(n => n - 1);
    }
  };

  const handleQuickSetting = async (patch: SettingsPatch) => {
    setPendingChanges(n => n + 1);
    try {
      await api.saveSettings(patch);
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Не удалось сохранить настройки: {error}', { error: e.message }));
    } finally {
      setPendingChanges(n => n - 1);
    }
  };

  const handlePingAll = async () => {
    if (!activeProfile) return;
    setPinging(true);
    try {
      await api.pingNodes(activeProfile.id);
      await onRefreshAll();
      onNotify(t('Проверка задержки завершена'));
    } catch (e: any) {
      onNotify(t('Ошибка проверки задержки: {error}', { error: e.message }));
    } finally {
      setPinging(false);
    }
  };

  const handleRefreshSub = async () => {
    if (!activeProfile?.url) return;
    setPinging(true);
    try {
      const p = await api.refreshProfile(activeProfile.id);
      await onRefreshAll();
      const via = p.resolved_client ? ` (${p.resolved_client.toUpperCase()})` : '';
      onNotify(t('Подписка «{name}» обновлена. Узлов: {count}{via}', { name: p.name, count: p.nodes.length, via }));
    } catch (e: any) {
      onNotify(t('Ошибка обновления подписки: {error}', { error: e.message }));
    } finally {
      setPinging(false);
    }
  };

  const pingBadge = (ms: number) => {
    if (ms < 0) return <span className="badge badge-danger mono">{t('таймаут')}</span>;
    if (ms === 0) return <span className="badge mono">—</span>;
    if (ms < 160) return <span className="badge badge-success mono">{ms} {t('мс')}</span>;
    return <span className="badge badge-warning mono">{ms} {t('мс')}</span>;
  };

  return (
    <>
      <div className="panel tunnel-panel" data-state={warning ? 'warning' : status.state} data-blocked={!!needsUnlock}>
        <div className="between tunnel-overview">
          <div className="row" style={{ gap: 12, alignItems: 'center' }}>
            <BrandStatusEmblem theme={theme} state={warning ? 'disconnected' : status.state} />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
              <div className="row tunnel-summary">
                <span className={dotClass} />
                <span style={{ fontSize: 15, fontWeight: 600 }}>
                  {detail
                    ? t(detail)
                    : isConnected && status.proxy_warning
                    ? t('Системный прокси недоступен')
                    : isConnected && settings.mode === 'system_proxy'
                    ? t('Системный прокси включён')
                    : isConnected
                    ? t('Соединение установлено')
                    : status.state === 'connecting'
                    ? t('Подключение…')
                    : status.state === 'stopping'
                    ? t('Отключение…')
                    : status.state === 'error'
                    ? t('Ошибка подключения')
                    : t('Туннель отключён')}
                </span>
                <span className="badge server-tag" title={server && [active ? t('Активный сервер') : t('Выбранный сервер'), server].join(' · ')}>
                  {server || t('нет узла')}
                </span>
                {switched && (
                  <span className="text-sub preferred-server" title={preferred}>
                    {t('Выбран «{server}»', { server: preferred === 'auto' ? t('Автовыбор') : preferred })}
                  </span>
                )}
                {status.kill_switch_active && isConnected && !uncertain && (
                  <span className="badge badge-info">{t('Kill Switch')}</span>
                )}
                <div className="row">
                  <button
                    className="btn btn-sm"
                    title={t('Настроить раздельное туннелирование приложений')}
                    onClick={onGoApps}
                  >
                    <span>
                      {settings.per_app.mode === 'global'
                        ? t('Приложения: без списка')
                        : settings.per_app.mode === 'whitelist'
                        ? t('Через VPN ({count})', { count: appCount })
                        : t('Мимо VPN ({count})', { count: appCount })}
                    </span>
                  </button>
                  <button
                    className="btn btn-sm"
                    title={t('Открыть настройки обхода DPI')}
                    onClick={onGoDPI}
                  >
                    <span className={status.dpi?.running ? 'status-dot online' : 'status-dot'} />
                    <span>{status.dpi?.running ? t('DPI: вкл.') : t('DPI: выкл.')}</span>
                  </button>
                </div>
              </div>

              <ExternalIPControl key={ipKey} via={ipVia} />
            </div>
          </div>

          <div className="row" style={{ gap: 16 }}>
            {needsUnlock ? (
              <button className="btn btn-danger" disabled={busy} onClick={() => handleToggleVPN(true)}>
                {t('Отключить и снять блокировку')}
              </button>
            ) : !uncertain && (
              <div style={{ textAlign: 'right' }} className="metric">
                <div className="row" style={{ justifyContent: 'flex-end', gap: 12 }}>
                  <span className="text-sub mono">↑ {formatSpeed(status.traffic.up_bps)}</span>
                  <span style={{ fontWeight: 600 }} className="mono">
                    ↓ {formatSpeed(status.traffic.down_bps)}
                  </span>
                </div>
                <div className="text-muted mono" style={{ marginTop: 2 }}>
                  {t('Сессия')}: ↑ {formatBytes(status.traffic.up_total)} · ↓ {formatBytes(status.traffic.down_total)}
                </div>
              </div>
            )}

            <button
              className={`btn ${isConnected ? 'btn-danger' : 'btn-primary'}`}
              style={{ height: 34, padding: '0 16px' }}
              disabled={busy || isTransition}
              onClick={() => handleToggleVPN()}
            >
              <IconPower size={14} />
              <span>
                {busy || isTransition
                  ? t('Выполнение…')
                  : needsUnlock
                  ? t('Повторить подключение')
                  : isConnected && uncertain
                  ? t('Отключить и снять блокировку')
                  : isConnected
                  ? t('Отключить')
                  : settings.dry_run_mode
                  ? t('Проверить конфигурацию')
                  : t('Подключить')}
              </span>
            </button>
          </div>
        </div>

        {status.last_error && (
          <div className="notice-bar" style={{ marginTop: 10 }}>
            <span>{localizeError(status.last_error)}</span>
          </div>
        )}

        <div className="grid-3 quick-settings" style={{ marginTop: 12 }}>
          <div className="panel-subtle between">
            <div>
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>{t('Режим сети')}</div>
              <div className="text-muted">{settings.mode === 'system_proxy' ? t('Прокси Windows') : 'TUN'}</div>
            </div>
            <select
              className="select"
              aria-label={t('Режим сети')}
              value={settings.mode}
              onChange={(e) => handleQuickSetting({ mode: e.target.value as TunnelMode })}
            >
              <option value="tun">TUN</option>
              <option value="system_proxy">{t('Системный прокси')}</option>
              <option value="tun_and_proxy">{t('TUN + прокси')}</option>
            </select>
          </div>

          <div className="panel-subtle between">
            <div>
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>{t('Прямой доступ к .ru / РФ')}</div>
              <div className="text-muted">{settings.direct_ru ? t('Напрямую, без VPN') : t('Через туннель VPN')}</div>
            </div>
            <label className="switch">
              <input
                type="checkbox"
                aria-label={t('Прямой доступ к .ru / РФ')}
                checked={settings.direct_ru}
                onChange={(e) => handleQuickSetting({ direct_ru: e.target.checked })}
              />
              <span className="switch-track" />
            </label>
          </div>

          <div className="panel-subtle between">
            <div>
              <div style={{ fontSize: 12.5, fontWeight: 500 }}>{t('Совместимость с OpenVPN')}</div>
              <div className="text-muted">
                {!settings.openvpn.enabled
                  ? t('Выключена')
                  : status.openvpn.adapter_up
                  ? `${status.openvpn.interface_name || 'OpenVPN'} (${status.openvpn.routes_count})`
                  : t('Ожидание OpenVPN…')}
              </div>
            </div>
            <label className="switch">
              <input
                type="checkbox"
                aria-label={t('Совместимость с OpenVPN')}
                checked={settings.openvpn.enabled}
                onChange={(e) =>
                  handleQuickSetting({
                    openvpn: { enabled: e.target.checked },
                  })
                }
              />
              <span className="switch-track" />
            </label>
          </div>
        </div>
      </div>

      <div className="panel node-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', minHeight: 185 }}>
        <div className="panel-header" style={{ flexWrap: 'wrap' }}>
          <div className="row">
            <span className="panel-title">{t('Узлы подключения')}</span>
            {profiles.length > 0 && (
              <select
                className="select"
                style={{ width: 210 }}
                value={activeProfile?.id || ''}
                disabled={busy || isTransition || !!status.core_warning}
                onChange={(e) => selectNode(e.target.value, 'auto')}
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.nodes.length})
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="row">
            {activeProfile?.url && (
              <button
                className="btn"
                disabled={pinging}
                title={t('Обновить узлы подписки')}
                onClick={handleRefreshSub}
              >
                <IconRefresh size={13} />
                <span>{t('Обновить')}</span>
              </button>
            )}
            {activeProfile && (
              <button className="btn" title={t('Проверить задержку всех серверов вручную')} disabled={pinging} onClick={handlePingAll}>
                <IconRefresh size={13} />
                <span>{pinging ? t('Проверка…') : t('Пинг')}</span>
              </button>
            )}
            <button className="btn btn-primary" onClick={onGoProfiles}>
              <IconPlus size={13} />
              <span>{t('Добавить подписку')}</span>
            </button>
          </div>
        </div>

        {!activeProfile || activeProfile.nodes.length === 0 ? (
          <div style={{ padding: '28px 0', textAlign: 'center' }} className="text-sub">
            {t('В профиле нет узлов. Добавьте подписку или импортируйте ссылки в разделе «Подписки».')}
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th className="node-indicator"></th>
                  <th>{t('Название узла')}</th>
                  <th className="node-protocol">{t('Протокол')}</th>
                  <th className="node-address">{t('Адрес (нажмите, чтобы показать)')}</th>
                  <th className="node-latency">{t('Задержка')}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  className={status.selected_node_tag === 'auto' ? 'row-selected' : ''}
                  style={{ cursor: 'pointer' }}
                  title={t('Нажмите, чтобы выбрать узел. Двойное нажатие подключает к нему.')}
                  onClick={(e) => handleNodeClick('auto', e.detail)}
                >
                  <td>
                    <span className={active === 'auto' ? 'status-dot online' : 'status-dot'} />
                  </td>
                  <td colSpan={2} style={{ fontWeight: 600 }}>
                    <div className="row">
                      <span>{t('Автовыбор сервера')}</span>
                      <span className="badge badge-info">{t(failoverModes[settings.failover?.mode ?? 'smart'])}</span>
                      {switched && preferred === 'auto' && <span className="badge">{t('Выбранный')}</span>}
                    </div>
                  </td>
                  <td className="text-muted">{t('Двойной клик для подключения')}</td>
                  <td>
                    <span className="badge mono">{t('авто')}</span>
                  </td>
                </tr>

                {activeProfile.nodes.map((node) => {
                  const selected = status.selected_node_tag === node.tag;
                  const isRevealed = !!revealedNodes[node.id];
                  return (
                    <tr
                      key={node.id}
                      className={selected ? 'row-selected' : ''}
                      style={{ cursor: 'pointer' }}
                      title={t('Нажмите, чтобы выбрать узел или переключиться на него. Двойное нажатие подключает к узлу.')}
                      onClick={(e) => handleNodeClick(node.tag, e.detail)}
                    >
                      <td>
                        <span className={active === node.tag ? 'status-dot online' : 'status-dot'} />
                      </td>
                      <td style={{ fontWeight: selected ? 600 : 400 }}>
                        <div className="between">
                          <span className="node-name" title={node.name}>{node.name}</span>
                          {switched && selected && <span className="badge">{t('Выбранный')}</span>}
                          {active === node.tag && !selected && <span className="badge badge-success">{t('Активный')}</span>}
                          {!isConnected && selected && (
                            <button
                              className="btn btn-sm btn-primary"
                              style={{ height: 22, padding: '0 8px', fontSize: 11 }}
                              disabled={busy || isTransition || !!status.core_warning}
                              onClick={(e) => {
                                e.stopPropagation();
                                if (e.detail <= 1) handleToggleVPN();
                              }}
                            >
                              {t('Старт')}
                            </button>
                          )}
                        </div>
                      </td>
                      <td>
                        <span className="badge mono" style={{ textTransform: 'uppercase' }}>
                          {node.protocol}
                        </span>
                      </td>
                      <td>
                        <button
                          className="btn btn-sm btn-ghost mono"
                          title={t('Показать или скрыть полный адрес узла')}
                          onClick={(e) => {
                            e.stopPropagation();
                            setRevealedNodes((prev) => ({ ...prev, [node.id]: !isRevealed }));
                          }}
                        >
                          <span>
                            {maskAddress(node.server, isRevealed)}:{node.port}
                          </span>
                          {isRevealed ? <IconEyeOff size={12} /> : <IconEye size={12} />}
                        </button>
                      </td>
                      <td
                        title={t('Нажмите, чтобы измерить задержку')}
                        onClick={(e) => handlePingOne(e, node.tag)}
                      >
                        {pingingTag === node.tag ? (
                          <span className="badge mono">...</span>
                        ) : (
                          pingBadge(node.last_ping_ms)
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
};
