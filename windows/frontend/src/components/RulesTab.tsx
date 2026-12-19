import React, { useEffect, useMemo, useState } from 'react';
import { localizeGroup } from '../locales/routing';
import { useI18n } from '../i18n';
import { api, type SettingsPatch } from '../api/client';
import { AppSettings, CustomRule, RuleCatalogGroup, RuleCatalogItem, RuntimeStatus } from '../types/api';
import { IconChevronDown, IconPlus, IconRefresh, IconSearch, IconSliders, IconTrash } from './Icons';

export type RulesLayerFilter = 'all' | 'dpi' | 'direct' | 'vpn' | 'block';

export interface RulesTabProps {
  status: RuntimeStatus;
  settings: AppSettings;
  initialFilter?: RulesLayerFilter;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoApps?: () => void;
}

const ROUTE_BADGE: Record<RuleCatalogGroup['effective_route'], string> = {
  direct_dpi: 'badge badge-success', direct: 'badge badge-warning', vpn: 'badge badge-info', block: 'badge badge-danger', inactive: 'badge',
};

function applyGroupToggle(settings: AppSettings, key: string, v: boolean): SettingsPatch | null {
  if (key === 'dpi.enable_discord') return { dpi: { enable_discord: v } };
  if (key === 'dpi.enable_youtube') return { dpi: { enable_youtube: v } };
  if (key === 'dpi.enable_web') return { dpi: { enable_web: v } };
  if (key === 'dpi.enable_games') {
    return { dpi: { enable_games: v, ...(v && settings.dpi.game_filter === 'off' ? { game_filter: 'all' } : {}) } };
  }
  if (key === 'direct_ru') return { direct_ru: v };
  if (key === 'block_foreign_ru_mirrors') {
    return { block_foreign_ru_mirrors: v, ...(v && !settings.direct_ru ? { direct_ru: true } : {}) };
  }
  return null;
}

export const RulesTab: React.FC<RulesTabProps> = ({
  status,
  settings,
  initialFilter,
  onRefreshAll,
  onNotify,
  onGoApps,
}) => {
  const { t } = useI18n();
  const LAYER_FILTERS: { id: RulesLayerFilter; label: string }[] = [
    { id: 'all', label: t('Все списки') }, { id: 'dpi', label: t('Напрямую + DPI') },
    { id: 'direct', label: t('Напрямую') }, { id: 'vpn', label: t('Через VPN') }, { id: 'block', label: t('Блокировка') },
  ];
  const PER_APP_LABEL: Record<string, string> = {
    global: t('Без списка приложений'), whitelist: t('Только выбранные в VPN'), blacklist: t('Выбранные мимо VPN'),
  };
  const MATCH_LABEL: Record<CustomRule['match'], string> = { domain_suffix: t('Суффикс'), domain: t('Домен'), ip_cidr: 'IP/CIDR' };
  const OUTBOUND_META: Record<CustomRule['outbound'], { label: string; cls: string }> = {
    direct: { label: t('Напрямую'), cls: 'badge badge-warning' },
    proxy: { label: t('Через VPN'), cls: 'badge badge-info' },
    block: { label: t('Блок'), cls: 'badge badge-danger' },
  };
  const [groups, setGroups] = useState<RuleCatalogGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [layerFilter, setLayerFilter] = useState<RulesLayerFilter>(initialFilter || 'all');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [crMatch, setCrMatch] = useState<CustomRule['match']>('domain_suffix');
  const [crValue, setCrValue] = useState('');
  const [crOutbound, setCrOutbound] = useState<CustomRule['outbound']>('direct');

  useEffect(() => {
    if (initialFilter) setLayerFilter(initialFilter);
  }, [initialFilter]);

  useEffect(() => {
    let cancelled = false;
    api.getRulesCatalog().then(
      (res) => { if (!cancelled) { setGroups(res.groups || []); setLoading(false); } },
      (e: any) => { if (!cancelled) { setLoading(false); onNotify(t('Ошибка загрузки правил: {error}', { error: e.message })); } }
    );
    return () => { cancelled = true; };
  }, [settings, status.dpi?.running]);

  const localizedGroups = useMemo(() => groups.map(group => localizeGroup(group, t)), [groups, t]);
  const normQ = query.trim().toLowerCase();

  const visibleGroups = useMemo(() => {
    return localizedGroups
      .filter((g) => layerFilter === 'all' || g.layer === layerFilter)
      .map((g) => {
        if (!normQ) return { group: g, items: g.items, autoOpen: false };
        const matched = g.items.filter(
          (it) => it.value.toLowerCase().includes(normQ) || (it.note || '').toLowerCase().includes(normQ)
        );
        if (matched.length > 0) return { group: g, items: matched, autoOpen: true };
        const metaMatch =
          g.title.toLowerCase().includes(normQ) ||
          g.description.toLowerCase().includes(normQ) ||
          (g.extra_notes || []).some((n) => n.toLowerCase().includes(normQ));
        return metaMatch ? { group: g, items: g.items, autoOpen: true } : null;
      })
      .filter(Boolean) as { group: RuleCatalogGroup; items: RuleCatalogItem[]; autoOpen: boolean }[];
  }, [localizedGroups, layerFilter, normQ]);

  const runMutation = async (key: string, payload: Parameters<typeof api.mutateRuleOverride>[0], msg?: string): Promise<boolean> => {
    setBusyKey(key);
    try {
      const res = await api.mutateRuleOverride(payload);
      setGroups(res.groups || []);
      await onRefreshAll();
      if (msg) onNotify(msg);
      return true;
    } catch (e: any) {
      onNotify(t('Ошибка изменения правила: {error}', { error: e.message }));
      return false;
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleGroup = async (g: RuleCatalogGroup, nextVal: boolean) => {
    const next = applyGroupToggle(settings, g.toggle_setting, nextVal);
    if (!next) return;
    setBusyKey(`toggle:${g.id}`);
    try {
      await api.saveSettings(next);
      await onRefreshAll();
      onNotify(`${g.title}: ${nextVal ? t('включено') : t('отключено')}`);
    } catch (e: any) {
      onNotify(t('Ошибка переключения группы: {error}', { error: e.message }));
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddGroupItem = async (g: RuleCatalogGroup) => {
    const val = (drafts[g.id] || '').trim();
    if (!val) return;
    const ok = await runMutation(`add:${g.id}`, { action: 'add_item', group_id: g.id, value: val }, t('Добавлено в «{name}»: {value}', { name: g.title, value: val }));
    if (ok) {
      setDrafts((prev) => ({ ...prev, [g.id]: '' }));
    }
  };

  const saveCustomRules = async (key: string, nextRules: CustomRule[], msg: string): Promise<boolean> => {
    setBusyKey(key);
    try {
      await api.saveSettings({ custom_rules: nextRules });
      await onRefreshAll();
      onNotify(msg);
      return true;
    } catch (e: any) {
      onNotify(t('Ошибка сохранения правил: {error}', { error: e.message }));
      return false;
    } finally {
      setBusyKey(null);
    }
  };

  const handleAddCustomRule = async () => {
    const val = crValue.trim();
    if (!val) return;
    const rule: CustomRule = { id: Math.random().toString(36).slice(2, 10), enabled: true, match: crMatch, value: val, outbound: crOutbound };
    const ok = await saveCustomRules('custom:add', [...(settings.custom_rules || []), rule], t('Правило добавлено: {value}', { value: val }));
    if (ok) {
      setCrValue('');
    }
  };

  const perAppCount = (settings.per_app?.targets || []).filter(target => target.enabled).length;
  const customRules = settings.custom_rules || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between" style={{ flexWrap: 'wrap' }}>
          <div style={{ position: 'relative', flex: '1 1 280px', minWidth: 220 }}>
            <span style={{ position: 'absolute', left: 9, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)', display: 'inline-flex', pointerEvents: 'none' }}>
              <IconSearch size={14} />
            </span>
            <input
              className="input"
              style={{ paddingLeft: 30 }}
              placeholder={t('Поиск по домену, подсети или зоне')}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="row" style={{ flexWrap: 'wrap', gap: 4 }}>
            {LAYER_FILTERS.map((f) => (
              <button key={f.id} type="button" className={`btn btn-sm ${layerFilter === f.id ? 'btn-primary' : ''}`} onClick={() => setLayerFilter(f.id)}>
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="panel-subtle" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div className="between" style={{ flexWrap: 'wrap', gap: 8 }}>
            <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
              <span className="badge">
                <IconSliders size={11} />
                <span>{t('Приложения')}: {PER_APP_LABEL[settings.per_app?.mode || 'global'] || settings.per_app?.mode}{settings.per_app.mode !== 'global' && ` (${perAppCount})`}</span>
              </span>
              {settings.openvpn?.enabled && (
                <span className={status.openvpn?.adapter_up ? 'badge badge-success' : 'badge badge-warning'}>
                  OpenVPN: {status.openvpn?.adapter_up ? `${status.openvpn.interface_name || t('активен')} (${t('маршрутов: {count}', { count: status.openvpn.routes_count })})` : t('ожидание адаптера')}
                </span>
              )}
              <span className="badge">{t('Свои правила')}: {customRules.length}</span>
            </div>
            {onGoApps && <button type="button" className="btn btn-sm" onClick={onGoApps}>{t('Настроить приложения')}</button>}
          </div>

          <div className="text-muted">{t('Сначала действуют ваши блокировки, затем остальные пользовательские правила, правила приложений и исключения DPI.')}</div>
          <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
            <select className="select" style={{ width: 154, flexShrink: 0 }} value={crMatch} onChange={(e) => setCrMatch(e.target.value as CustomRule['match'])}>
              <option value="domain_suffix">{t('Суффикс домена')}</option>
              <option value="domain">{t('Точный домен')}</option>
              <option value="ip_cidr">{t('Подсеть CIDR')}</option>
            </select>
            <input
              className="input mono"
              style={{ flex: '1 1 180px', minWidth: 160 }}
              placeholder={t('example.com или 192.0.2.0/24')}
              value={crValue}
              onChange={(e) => setCrValue(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleAddCustomRule()}
            />
            <select className="select" style={{ width: 120, flexShrink: 0 }} value={crOutbound} onChange={(e) => setCrOutbound(e.target.value as CustomRule['outbound'])}>
              <option value="direct">{t('Напрямую')}</option>
              <option value="proxy">{t('Через VPN')}</option>
              <option value="block">{t('Блокировка')}</option>
            </select>
            <button type="button" className="btn btn-primary" disabled={!crValue.trim() || busyKey === 'custom:add'} onClick={handleAddCustomRule}>
              <IconPlus size={13} />
              <span>{t('Добавить правило')}</span>
            </button>
          </div>

          {customRules.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {customRules.map((r) => {
                const out = OUTBOUND_META[r.outbound] || OUTBOUND_META.direct;
                return (
                  <div key={r.id} className="row" style={{ gap: 6, padding: '3px 6px 3px 8px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-subtle)', background: 'var(--bg-surface)' }}>
                    <span className="text-muted">{MATCH_LABEL[r.match]}</span>
                    <span className="mono selectable" style={{ fontSize: 11.5 }}>{r.value}</span>
                    <span className={out.cls}>{out.label}</span>
                    <button type="button" className="btn btn-sm btn-ghost" style={{ height: 20, padding: '0 4px' }} title={t('Удалить правило')} disabled={busyKey === `custom:del:${r.id}`} onClick={() => saveCustomRules(`custom:del:${r.id}`, customRules.filter((x) => x.id !== r.id), t('Правило удалено'))}>
                      <IconTrash size={11} />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {loading ? (
        <div className="panel text-sub" style={{ textAlign: 'center', padding: 24 }}>{t('Загрузка правил…')}</div>
      ) : visibleGroups.length === 0 ? (
        <div className="panel text-sub" style={{ textAlign: 'center', padding: 24 }}>{query ? t('Нет совпадений по запросу «{query}».', { query }) : t('Список пуст')}</div>
      ) : (
        visibleGroups.map(({ group, items, autoOpen }) => {
          const isOpen = autoOpen || Boolean(expanded[group.id]);
          const draft = drafts[group.id] || '';
          const toggleOpen = () => setExpanded((prev) => ({ ...prev, [group.id]: !isOpen }));
          return (
            <div key={group.id} className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="between" style={{ gap: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8, minWidth: 0, flex: 1, cursor: 'pointer' }} onClick={toggleOpen}>
                  <span className="panel-title">{group.title}</span>
                  <span className={ROUTE_BADGE[group.effective_route] || 'badge'}>{group.route_label}</span>
                  <span className="badge mono">{group.active_count} / {group.total_count}</span>
                  {group.modified_count > 0 && <span className="badge badge-warning">{t('Изменено')}: {group.modified_count}</span>}
                </div>
                <div className="row" style={{ flexShrink: 0, gap: 8 }}>
                  <label className="switch" title={t('Включить или отключить группу')}>
                    <input type="checkbox" checked={group.group_enabled} disabled={busyKey === `toggle:${group.id}`} onChange={(e) => handleToggleGroup(group, e.target.checked)} />
                    <span className="switch-track" />
                  </label>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={toggleOpen}>
                    <span style={{ display: 'inline-flex', transform: isOpen ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform 0.15s' }}>
                      <IconChevronDown size={13} />
                    </span>
                    <span>{isOpen ? t('Свернуть') : t('Раскрыть')}</span>
                  </button>
                </div>
              </div>

              {isOpen && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
                  <div className="text-sub">{group.description}</div>
                  {group.extra_notes && group.extra_notes.length > 0 && (
                    <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                      {group.extra_notes.map((note, idx) => (
                        <span key={idx} className="badge" style={{ height: 'auto', padding: '2px 7px', whiteSpace: 'normal' }}>{note}</span>
                      ))}
                    </div>
                  )}

                  <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                    <input
                      className="input mono"
                      style={{ flex: '1 1 220px' }}
                      placeholder={group.item_kind === 'cidr' ? t('Подсеть CIDR, например 192.0.2.0/24') : t('Домен или суффикс, например example.com')}
                      value={draft}
                      onChange={(e) => setDrafts((prev) => ({ ...prev, [group.id]: e.target.value }))}
                      onKeyDown={(e) => e.key === 'Enter' && handleAddGroupItem(group)}
                    />
                    <button type="button" className="btn btn-primary" disabled={!draft.trim() || busyKey === `add:${group.id}`} onClick={() => handleAddGroupItem(group)}>
                      <IconPlus size={13} />
                      <span>{t('Добавить')}</span>
                    </button>
                    {group.modified_count > 0 && (
                      <button type="button" className="btn" disabled={busyKey === `reset:${group.id}`} onClick={() => runMutation(`reset:${group.id}`, { action: 'reset_group', group_id: group.id }, t('Стандартные правила «{name}» восстановлены', { name: group.title }))}>
                        <IconRefresh size={12} />
                        <span>{t('Восстановить исходные')}</span>
                      </button>
                    )}
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(230px, 1fr))', gap: 6, maxHeight: 260, overflowY: 'auto', paddingRight: 2 }}>
                    {items.map((item) => {
                      const k = `${group.id}:${item.value}`;
                      return (
                        <div key={k} className="between" style={{ gap: 6, padding: '5px 8px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-subtle)', background: 'var(--bg-surface-2)', opacity: item.enabled ? 1 : 0.55 }}>
                          <label className="row" style={{ gap: 6, minWidth: 0, flex: 1, cursor: item.builtin ? 'pointer' : 'default' }}>
                            {item.builtin && (
                              <input
                                type="checkbox"
                                checked={item.enabled}
                                disabled={busyKey === k}
                                onChange={() => runMutation(k, { action: 'toggle_builtin', group_id: group.id, value: item.value, enabled: !item.enabled })}
                                style={{ accentColor: 'var(--accent-brand)', flexShrink: 0, cursor: 'pointer' }}
                              />
                            )}
                            <span className="mono selectable" title={item.value} style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', textDecoration: item.enabled ? 'none' : 'line-through' }}>
                              {item.value}
                            </span>
                            {item.note && <span className="text-muted" style={{ flexShrink: 0 }}>{item.note}</span>}
                          </label>
                          {!item.builtin && (
                            <div className="row" style={{ gap: 4, flexShrink: 0 }}>
                              <span className="badge badge-info" style={{ height: 18, fontSize: 10 }}>{t('Свой')}</span>
                              <button type="button" className="btn btn-sm btn-ghost" style={{ height: 20, padding: '0 4px' }} title={t('Удалить элемент')} disabled={busyKey === k} onClick={() => runMutation(k, { action: 'remove_item', group_id: group.id, value: item.value }, t('Удалено из «{name}»: {value}', { name: group.title, value: item.value }))}>
                                <IconTrash size={11} />
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          );
        })
      )}
    </div>
  );
};
