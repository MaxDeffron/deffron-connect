import type { AppSettings, RuntimeStatus } from './types/api';

const openVPNWarnings = {
  unsupported: 'Kill Switch не смог выбрать совместимый адаптер OpenVPN. Проверьте тип и число активных адаптеров.',
  no_routes: 'Kill Switch не подтвердил рабочие подсети OpenVPN. Проверьте маршруты рабочего VPN.',
  no_dns: 'Kill Switch не подтвердил DNS-серверы OpenVPN для Windows. Внутренние сайты могут не открываться.',
  unknown: 'Служба не подтвердила правила Kill Switch для OpenVPN. Доступ к рабочей сети может быть ограничен.',
} as const;

// Guard status describes installed filters, never a connectivity or DNS probe.
export function openVPNGuard(settings: AppSettings, status: RuntimeStatus) {
  const { adapter_up, guard_state: state } = status.openvpn;
  if (!settings.openvpn.enabled || !state || state === 'waiting' || (!adapter_up && state !== 'unsupported')
    || status.state !== 'connected' || settings.mode === 'system_proxy' || status.mode === 'system_proxy'
    || settings.kill_switch === false) return;
  if (state === 'ready' || state === 'updating') return { state };
  return { state, warning: openVPNWarnings[state] };
}

export const failoverModes = {
  smart: 'Умный выбор',
  same_country: 'В той же стране',
  priority: 'По приоритету',
  manual: 'Вручную',
} as const;

// An armed Kill Switch covers a healthy session too. Only a lost core means traffic is blocked.
export function connectionView(status: RuntimeStatus) {
  const connected = status.state === 'connected';
  const uncertain = !!status.kill_switch_unknown;
  const offline = status.state === 'error' || status.state === 'disconnected';
  const blocked = !uncertain && status.kill_switch_active && offline;
  const needsUnlock = blocked || (uncertain && offline);
  const phase = status.failover?.state;
  const waiting = phase === 'waiting';
  const switching = phase === 'switching';
  const unconfirmed = Boolean(uncertain || status.core_warning || waiting || switching);
  const warning = Boolean(unconfirmed || status.proxy_warning);
  const detail = blocked ? 'Трафик VPN заблокирован'
    : uncertain ? 'Состояние Kill Switch неизвестно'
    : status.core_warning ? 'Состояние VPN неизвестно'
    : waiting ? 'Ожидание доступного сервера'
    : switching ? 'Смена сервера…'
    : connected && phase === 'checking' ? 'Проверка сервера…' : null;
  const preferred = status.selected_node_tag;
  // The controller reports managed selection as "auto (tag)".
  const resolved = status.current_resolved;
  const tag = preferred === 'auto' && resolved?.startsWith('auto (') && resolved.endsWith(')')
    ? resolved.slice(6, -1) : resolved;
  const active = connected && !unconfirmed ? tag || status.failover?.to || preferred : '';
  const switched = !!active && active !== preferred && (preferred !== 'auto' || !!status.failover?.to);
  const dotClass = blocked ? 'status-dot error'
    : warning || !connected && !offline ? 'status-dot pending'
    : connected ? 'status-dot online'
    : status.state === 'error' ? 'status-dot error' : 'status-dot';
  return { connected, blocked, uncertain, needsUnlock, detail, unconfirmed, warning, preferred, active, switched, dotClass } as const;
}
