import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { getTranslator, useI18n } from '../i18n';
import { localizeGroup } from '../locales/rules';
import { api } from '../api/client';
import { AppSettings, CustomRule, RuleCatalogGroup, RuntimeStatus } from '../types/api';
import {
  IconChevronDown,
  IconChevronRight,
  IconPlus,
  IconRefresh,
  IconRotateCcw,
  IconTrash,
  IconX,
} from './Icons';

interface Props {
  settings: AppSettings;
  status: RuntimeStatus;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
  onGoApps: () => void;
  onGoSettings: () => void;
}

type RouteFilter = 'all' | 'direct' | 'vpn' | 'block';

export const RulesTab: React.FC<Props> = ({
  settings,
  status,
  onRefreshAll,
  onNotify,
  onGoApps,
  onGoSettings,
}) => {
  const { t } = useI18n();
  const [groups, setGroups] = useState<RuleCatalogGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyGroup, setBusyGroup] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<RouteFilter>('all');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    ru_direct_domains: true,
  });
  const [draftInputs, setDraftInputs] = useState<Record<string, string>>({});

  // Секция пользовательских правил (CustomRules)
  const [showCustomRules, setShowCustomRules] = useState(false);
  const [customMatch, setCustomMatch] = useState<CustomRule['match']>('domain_suffix');
  const [customValue, setCustomValue] = useState('');
  const [customOutbound, setCustomOutbound] = useState<CustomRule['outbound']>('direct');

  const loadCatalog = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getRulesCatalog();
      setGroups(res.groups || []);
    } catch (e: any) {
      onNotify(getTranslator()('Ошибка загрузки правил: {error}', { error: e.message }));
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    loadCatalog();
  }, [loadCatalog, settings.direct_ru, settings.block_foreign_ru_mirrors, settings.rule_overrides]);

  const toggleExpand = (id: string) => {
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleToggleGroupSetting = async (group: RuleCatalogGroup, checked: boolean) => {
    setBusyGroup(group.id);
    try {
      if (group.toggle_setting === 'direct_ru') {
        await api.saveSettings({ ...settings, direct_ru: checked });
      } else if (group.toggle_setting === 'block_foreign_ru_mirrors') {
        const next: AppSettings = {
          ...settings,
          block_foreign_ru_mirrors: checked,
          ...(checked && !settings.direct_ru ? { direct_ru: true } : {}),
        };
        await api.saveSettings(next);
      }
      await onRefreshAll();
      await loadCatalog();
    } catch (e: any) {
      onNotify(t('Ошибка переключения группы: {error}', { error: e.message }));
    } finally {
      setBusyGroup(null);
    }
  };

  const handleMutate = async (
    groupId: string,
    payload: {
      action: 'toggle_builtin' | 'add_item' | 'remove_item' | 'reset_group';
      value?: string;
      enabled?: boolean;
    },
    successMsg?: string
  ) => {
    setBusyGroup(groupId);
    try {
      const res = await api.mutateRuleOverride({ group_id: groupId, ...payload });
      setGroups(res.groups || []);
      await onRefreshAll();
      if (successMsg) onNotify(successMsg);
      return true;
    } catch (e: any) {
      onNotify(t('Ошибка изменения правила: {error}', { error: e.message }));
      return false;
    } finally {
      setBusyGroup(null);
    }
  };

  const handleAddItem = async (group: RuleCatalogGroup) => {
    const raw = (draftInputs[group.id] || '').trim();
    if (!raw) return;
    const ok = await handleMutate(
      group.id,
      { action: 'add_item', value: raw },
      t('Добавлено в «{name}»: {value}', { name: group.title, value: raw })
    );
    if (ok) {
      setDraftInputs((prev) => ({ ...prev, [group.id]: '' }));
    }
  };

  const handleAddCustomRule = async () => {
    const val = customValue.trim().toLowerCase();
    if (!val) return;
    const nextRule: CustomRule = {
      id: 'cr-' + Math.random().toString(36).slice(2, 9),
      enabled: true,
      match: customMatch,
      value: val,
      outbound: customOutbound,
    };
    try {
      await api.saveSettings({
        ...settings,
        custom_rules: [...(settings.custom_rules || []), nextRule],
      });
      setCustomValue('');
      await onRefreshAll();
      onNotify(t('Правило добавлено: {value}', { value: val }));
    } catch (e: any) {
      onNotify(t('Ошибка сохранения правила: {error}', { error: e.message }));
    }
  };

  const handleToggleCustomRule = async (id: string, enabled: boolean) => {
    const next = (settings.custom_rules || []).map((r) =>
      r.id === id ? { ...r, enabled } : r
    );
    try {
      await api.saveSettings({ ...settings, custom_rules: next });
      await onRefreshAll();
    } catch (e: any) {
      onNotify(t('Ошибка изменения правила: {error}', { error: e.message }));
    }
  };

  const handleDeleteCustomRule = async (id: string) => {
    const next = (settings.custom_rules || []).filter((r) => r.id !== id);
    try {
      await api.saveSettings({ ...settings, custom_rules: next });
      await onRefreshAll();
      onNotify(t('Правило удалено'));
    } catch (e: any) {
      onNotify(t('Ошибка удаления правила: {error}', { error: e.message }));
    }
  };

  const localizedGroups = useMemo(() => groups.map(group => localizeGroup(group, t)), [groups, t]);
  const q = search.trim().toLowerCase();

  const filteredGroups = useMemo(() => {
    return localizedGroups
      .filter((g) => {
        if (filter === 'all') return true;
        if (filter === 'direct') return g.layer === 'direct' || g.effective_route === 'direct';
        if (filter === 'vpn') return g.layer === 'vpn' || g.effective_route === 'vpn';
        if (filter === 'block') return g.layer === 'block' || g.effective_route === 'block';
        return true;
      })
      .map((g) => {
        if (!q) return { group: g, items: g.items, matched: true };
        const headerMatch =
          g.title.toLowerCase().includes(q) ||
          g.description.toLowerCase().includes(q) ||
          g.route_label.toLowerCase().includes(q);
        const matchedItems = g.items.filter(
          (it) =>
            it.value.toLowerCase().includes(q) ||
            (it.note && it.note.toLowerCase().includes(q))
        );
        return {
          group: g,
          items: headerMatch && matchedItems.length === 0 ? g.items : matchedItems,
          matched: headerMatch || matchedItems.length > 0,
        };
      })
      .filter((entry) => entry.matched);
  }, [localizedGroups, filter, q]);

  const routeBadgeClass = (route: RuleCatalogGroup['effective_route']) => {
    if (route === 'direct') return 'badge badge-success';
    if (route === 'vpn') return 'badge badge-info';
    if (route === 'block') return 'badge badge-danger';
    return 'badge';
  };

  const routeShortLabel = (route: RuleCatalogGroup['effective_route']) => {
    if (route === 'direct') return t('Напрямую');
    if (route === 'vpn') return t('Через VPN');
    if (route === 'block') return t('Блок');
    return t('Неактивно');
  };

  const matchLabels: Record<CustomRule['match'], string> = {
    domain_suffix: t('Суффикс домена'),
    domain: t('Точный домен'),
    ip_cidr: t('Подсеть CIDR'),
  };

  const activeAppsCount = (settings.per_app.targets || []).filter((app) => app.enabled).length;
  const ovpnCustomCount =
    (settings.openvpn.custom_domains?.length || 0) + (settings.openvpn.custom_cidrs?.length || 0);
  const customRules = settings.custom_rules || [];
  const activeCustomCount = customRules.filter((r) => r.enabled).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div className="grid-3">
        <div className="panel-subtle between" style={{ flexWrap: 'wrap' }}>
          <div style={{ minWidth: 0 }}>
            <div className="text-muted">{t('По приложениям')}</div>
            <div style={{ fontWeight: 600, marginTop: 2 }}>
              {settings.per_app.mode === 'global'
                ? t('Весь трафик Mac')
                : settings.per_app.mode === 'whitelist'
                ? t('Через VPN ({count})', { count: activeAppsCount })
                : t('Мимо VPN ({count})', { count: activeAppsCount })}
            </div>
          </div>
          <button className="btn btn-sm" onClick={onGoApps}>
            {t('Приложения')}
          </button>
        </div>

        <div className="panel-subtle between" style={{ flexWrap: 'wrap' }}>
          <div style={{ minWidth: 0 }}>
            <div className="text-muted">{t('Рабочий OpenVPN')}</div>
            <div style={{ fontWeight: 600, marginTop: 2 }}>
              {!settings.openvpn.enabled
                ? t('Выключен')
                : status.openvpn.adapter_up
                ? t('{adapter} · доп. {count}', { adapter: status.openvpn.interface_name || 'OpenVPN', count: ovpnCustomCount })
                : t('Ожидание · доп. {count}', { count: ovpnCustomCount })}
            </div>
          </div>
          <button className="btn btn-sm" onClick={onGoSettings}>
            {t('Настройки')}
          </button>
        </div>

        <div className="panel-subtle between" style={{ flexWrap: 'wrap' }}>
          <div style={{ minWidth: 0 }}>
            <div className="text-muted">{t('Свои правила')}</div>
            <div style={{ fontWeight: 600, marginTop: 2 }}>
              {t('Активно {active} из {total}', { active: activeCustomCount, total: customRules.length })}
            </div>
          </div>
          <button
            className={`btn btn-sm ${showCustomRules ? 'btn-primary' : ''}`}
            onClick={() => setShowCustomRules((v) => !v)}
          >
            {showCustomRules ? t('Скрыть') : t('Управлять')}
          </button>
        </div>
      </div>

      {showCustomRules && (
        <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="between">
            <div>
              <div className="panel-title">{t('Правила доменов и подсетей')}</div>
              <div className="text-muted">
                {t('Эти правила имеют приоритет над встроенными списками .ru и защитой ИИ.')}
              </div>
            </div>
          </div>

          <div className="row" style={{ flexWrap: 'wrap' }}>
            <select
              className="select"
              style={{ width: 155 }}
              value={customMatch}
              onChange={(e) => setCustomMatch(e.target.value as CustomRule['match'])}
            >
              <option value="domain_suffix">{matchLabels.domain_suffix}</option>
              <option value="domain">{matchLabels.domain}</option>
              <option value="ip_cidr">{matchLabels.ip_cidr}</option>
            </select>
            <input
              className="input mono"
              style={{ flex: 1, minWidth: 180 }}
              placeholder={
                customMatch === 'ip_cidr' ? '192.0.2.0/24' : 'example.com'
              }
              value={customValue}
              onChange={(e) => setCustomValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleAddCustomRule();
              }}
            />
            <select
              className="select"
              style={{ width: 145 }}
              value={customOutbound}
              onChange={(e) => setCustomOutbound(e.target.value as CustomRule['outbound'])}
            >
              <option value="direct">{t('Напрямую')}</option>
              <option value="proxy">{t('Через VPN')}</option>
              <option value="block">{t('Блокировать')}</option>
            </select>
            <button className="btn btn-primary" onClick={handleAddCustomRule}>
              <IconPlus size={13} />
              <span>{t('Добавить')}</span>
            </button>
          </div>

          {customRules.length === 0 ? (
            <div className="text-muted">{t('Своих правил пока нет.')}</div>
          ) : (
            <div className="table-container" style={{ maxHeight: 220 }}>
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 52 }}>{t('Вкл')}</th>
                    <th style={{ width: 135 }}>{t('Тип')}</th>
                    <th>{t('Значение')}</th>
                    <th style={{ width: 120 }}>{t('Маршрут')}</th>
                    <th style={{ width: 46 }}></th>
                  </tr>
                </thead>
                <tbody>
                  {customRules.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <label className="switch">
                          <input
                            type="checkbox"
                            aria-label={r.value}
                            checked={r.enabled}
                            onChange={(e) => handleToggleCustomRule(r.id, e.target.checked)}
                          />
                          <span className="switch-track" />
                        </label>
                      </td>
                      <td className="text-sub">{matchLabels[r.match] ?? r.match}</td>
                      <td className="mono selectable">{r.value}</td>
                      <td>
                        <span
                          className={
                            r.outbound === 'direct'
                              ? 'badge badge-success'
                              : r.outbound === 'block'
                              ? 'badge badge-danger'
                              : 'badge badge-info'
                          }
                        >
                          {r.outbound === 'direct'
                            ? t('Напрямую')
                            : r.outbound === 'block'
                            ? t('Блок')
                            : t('Через VPN')}
                        </span>
                      </td>
                      <td>
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={() => handleDeleteCustomRule(r.id)}
                          title={t('Удалить правило')}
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
      )}

      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between" style={{ flexWrap: 'wrap' }}>
          <div className="row" role="tablist">
            {(
              [
                ['all', t('Все')],
                ['direct', t('Напрямую')],
                ['vpn', t('Через VPN')],
                ['block', t('Блок')],
              ] as [RouteFilter, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                className={`btn btn-sm ${filter === key ? 'btn-primary' : ''}`}
                onClick={() => setFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="row">
            <input
              className="input"
              style={{ width: 260 }}
              placeholder={t('Поиск домена, подсети или группы')}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <button
              className="btn btn-sm"
              disabled={loading}
              onClick={loadCatalog}
              title={t('Обновить список правил')}
            >
              <IconRefresh size={12} />
            </button>
          </div>
        </div>

        {loading && groups.length === 0 ? (
          <div className="text-muted" style={{ padding: '20px 0', textAlign: 'center' }}>
            {t('Загрузка правил…')}
          </div>
        ) : filteredGroups.length === 0 ? (
          <div className="text-muted" style={{ padding: '20px 0', textAlign: 'center' }}>
            {t('Нет правил, подходящих под фильтр или запрос.')}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {filteredGroups.map(({ group, items }) => {
              const isOpen = !!q || !!expanded[group.id];
              const isBusy = busyGroup === group.id;
              const draft = draftInputs[group.id] || '';
              return (
                <div key={group.id} className="rule-group-card">
                  <div className="rule-group-head" onClick={() => toggleExpand(group.id)}>
                    <div className="row" style={{ minWidth: 0, flex: 1 }}>
                      {isOpen ? <IconChevronDown size={15} /> : <IconChevronRight size={15} />}
                      <div style={{ minWidth: 0 }}>
                        <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                          <span style={{ fontWeight: 600 }}>{group.title}</span>
                          <span className={routeBadgeClass(group.effective_route)}>
                            {routeShortLabel(group.effective_route)}
                          </span>
                          <span className="badge mono">
                            {group.active_count}/{group.total_count}
                          </span>
                          {group.modified_count > 0 && (
                            <span className="badge badge-selected mono">
                              {t('Изменено: {count}', { count: group.modified_count })}
                            </span>
                          )}
                        </div>
                        <div className="text-muted" style={{ marginTop: 2 }}>
                          {group.route_label}
                        </div>
                      </div>
                    </div>

                    <div
                      className="row"
                      onClick={(e) => e.stopPropagation()}
                      title={t('Включить или отключить группу')}
                    >
                      <label className="switch">
                        <input
                          type="checkbox"
                          aria-label={group.title}
                          disabled={isBusy}
                          checked={group.group_enabled}
                          onChange={(e) => handleToggleGroupSetting(group, e.target.checked)}
                        />
                        <span className="switch-track" />
                      </label>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="rule-group-body">
                      <div className="text-sub">{group.description}</div>

                      {group.extra_notes && group.extra_notes.length > 0 && (
                        <div className="rule-notes-list">
                          {group.extra_notes.map((note, idx) => (
                            <span key={idx} className="badge">
                              {note}
                            </span>
                          ))}
                        </div>
                      )}

                      <div className="between" style={{ flexWrap: 'wrap', gap: 8 }}>
                        <div className="row" style={{ flex: 1, minWidth: 240 }}>
                          <input
                            className="input mono"
                            placeholder={
                              group.item_kind === 'cidr'
                                ? t('Подсеть, например 192.0.2.0/24')
                                : t('Домен или суффикс, например example.com')
                            }
                            value={draft}
                            disabled={isBusy}
                            onChange={(e) =>
                              setDraftInputs((prev) => ({ ...prev, [group.id]: e.target.value }))
                            }
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') handleAddItem(group);
                            }}
                          />
                          <button
                            className="btn btn-primary"
                            disabled={isBusy || !draft.trim()}
                            onClick={() => handleAddItem(group)}
                          >
                            <IconPlus size={13} />
                            <span>{t('Добавить')}</span>
                          </button>
                        </div>

                        <button
                          className="btn btn-sm"
                          disabled={isBusy || group.modified_count === 0}
                          onClick={() =>
                            handleMutate(
                              group.id,
                              { action: 'reset_group' },
                              t('Группа «{name}» восстановлена', { name: group.title })
                            )
                          }
                        >
                          <IconRotateCcw size={12} />
                          <span>{t('Вернуть исходные')}</span>
                        </button>
                      </div>

                      <div className="rule-items-grid">
                        {items.map((item) => (
                          <div
                            key={`${group.id}-${item.value}`}
                            className={`rule-item-chip ${!item.enabled ? 'disabled' : ''} ${
                              !item.builtin ? 'custom' : ''
                            }`}
                          >
                            {item.builtin ? (
                              <label className="rule-item-label" title={item.value}>
                                <input
                                  type="checkbox"
                                  className="rule-checkbox"
                                  disabled={isBusy}
                                  checked={item.enabled}
                                  onChange={(e) =>
                                    handleMutate(group.id, {
                                      action: 'toggle_builtin',
                                      value: item.value,
                                      enabled: e.target.checked,
                                    })
                                  }
                                />
                                <span className="mono rule-item-value selectable">
                                  {item.value}
                                </span>
                                {item.note && <span className="badge">{item.note}</span>}
                              </label>
                            ) : (
                              <>
                                <div className="rule-item-label" title={item.value}>
                                  <span className="badge badge-selected">{t('Свой')}</span>
                                  <span className="mono rule-item-value selectable">
                                    {item.value}
                                  </span>
                                </div>
                                <button
                                  className="btn btn-sm btn-ghost"
                                  style={{ padding: '0 4px', height: 20 }}
                                  disabled={isBusy}
                                  title={t('Удалить элемент')}
                                  onClick={() =>
                                    handleMutate(
                                      group.id,
                                      { action: 'remove_item', value: item.value },
                                      t('Удалено: {value}', { value: item.value })
                                    )
                                  }
                                >
                                  <IconX size={12} />
                                </button>
                              </>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
