import React, { useEffect, useRef, useState } from 'react';
import { presetLabel } from '../locales/routing';
import { useI18n } from '../i18n';
import { api } from '../api/client';
import { AppSettings, AppTargetRule, DiscoveredApp, PerAppMode, PerAppPreset } from '../types/api';
import { AppPickerModal } from './AppPickerModal';
import { IconFolder, IconGrid, IconPlus, IconTrash } from './Icons';

interface Props {
  settings: AppSettings;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const AppsTab: React.FC<Props> = ({ settings, onRefreshAll, onNotify }) => {
  const { t } = useI18n();
  const [pickerOpen, setPickerOpen] = useState(false);
  const [nameDraft, setNameDraft] = useState<string | null>(null);
  const [creatingNew, setCreatingNew] = useState(false);
  const [icons, setIcons] = useState<Record<string, string>>({});

  const latestSettingsRef = useRef(settings);
  useEffect(() => {
    latestSettingsRef.current = settings;
  }, [settings]);

  const perApp = settings.per_app;
  const targets = perApp.targets || [];
  const presets = perApp.presets || [];
  const activePreset = presets.find((p) => p.id === perApp.active_preset_id) || null;

  const activeLabel = activePreset ? presetLabel(activePreset, t) : '';
  const presetNameInput = nameDraft ?? (creatingNew ? '' : activeLabel);

  useEffect(() => {
    setNameDraft(null);
  }, [activePreset?.id, activePreset?.name, creatingNew]);

  useEffect(() => {
    const paths = targets.map((t) => t.value).filter((v) => v.includes('\\') || v.includes('/'));
    if (paths.length === 0) return;
    api
      .getAppIcons(paths)
      .then((res) => setIcons((prev) => ({ ...prev, ...(res.icons || {}) })))
      .catch(() => {});
  }, [targets]);

  const syncPresetsList = (
    list: PerAppPreset[],
    activeId: string | undefined,
    nextMode: PerAppMode,
    nextTargets: AppTargetRule[]
  ): PerAppPreset[] => {
    if (!activeId) return list;
    return list.map((p) =>
      p.id === activeId
        ? {
            ...p,
            mode: nextMode === 'global' ? p.mode : nextMode,
            targets: nextTargets.map((t) => ({ ...t })),
          }
        : p
    );
  };

  const savePerApp = async (nextPerApp: AppSettings['per_app'], msg?: string) => {
    try {
      const synced: AppSettings['per_app'] = {
        ...nextPerApp,
        presets: syncPresetsList(
          nextPerApp.presets || [],
          nextPerApp.active_preset_id,
          nextPerApp.mode,
          nextPerApp.targets || []
        ),
      };
      const nextSettings: AppSettings = { ...latestSettingsRef.current, per_app: synced };
      latestSettingsRef.current = nextSettings;
      await api.saveSettings(nextSettings);
      await onRefreshAll();
      if (msg) onNotify(msg);
    } catch (e: any) {
      latestSettingsRef.current = settings;
      onNotify(t('Ошибка сохранения: {error}', { error: e.message }));
    }
  };

  const handleModeChange = (mode: PerAppMode) => {
    const curPerApp = latestSettingsRef.current.per_app;
    savePerApp({ ...curPerApp, mode });
  };

  const handleAddDiscovered = (app: DiscoveredApp) => {
    const curPerApp = latestSettingsRef.current.per_app;
    const curTargets = curPerApp.targets || [];
    const exists = curTargets.some((t) => t.value.toLowerCase() === app.value.toLowerCase());
    if (exists) return;
    const rule: AppTargetRule = {
      id: Math.random().toString(36).slice(2, 10),
      enabled: true,
      kind: app.kind,
      name: app.name,
      value: app.value,
    };
    const nextMode = curPerApp.mode === 'global' ? 'blacklist' : curPerApp.mode;
    if (app.icon_data_url) {
      setIcons((prev) => ({ ...prev, [app.value]: app.icon_data_url! }));
    }
    const nextTargets = [...curTargets, rule];
    const message = curPerApp.mode === 'global'
      ? t('«{name}» добавлено в исключения VPN', { name: app.name })
      : t('Добавлено «{name}»', { name: app.name });
    savePerApp(
      { ...curPerApp, mode: nextMode, targets: nextTargets },
      activePreset ? message + ' · ' + t('Пресет «{name}» обновлён', { name: activeLabel }) : message
    );
  };

  const handlePickNativeExe = async () => {
    const res = await api.pickExeDialog();
    if (res.selected && res.app) {
      handleAddDiscovered(res.app);
    }
  };

  const handlePickNativeFolder = async () => {
    const res = await api.pickFolderDialog();
    if (res.selected && res.app) {
      handleAddDiscovered(res.app);
    }
  };

  const handleToggleRule = (id: string, enabled: boolean) => {
    const next = targets.map((t) => (t.id === id ? { ...t, enabled } : t));
    savePerApp({ ...perApp, targets: next });
  };

  const handleRemoveRule = (id: string) => {
    const next = targets.filter((t) => t.id !== id);
    savePerApp(
      { ...perApp, targets: next },
      activePreset ? t('Удалено из пресета «{name}»', { name: activeLabel }) : undefined
    );
  };

  const handleSelectPreset = (presetId: string) => {
    setCreatingNew(false);
    if (!presetId) {
      savePerApp({ ...perApp, active_preset_id: '' }, t('Выбран список без пресета'));
      return;
    }
    const found = presets.find((p) => p.id === presetId);
    if (!found) return;
    savePerApp(
      {
        ...perApp,
        mode: found.mode,
        targets: (found.targets ?? []).map((t) => ({ ...t })),
        active_preset_id: found.id,
      },
      t('Выбран пресет «{name}». Изменения сохраняются автоматически.', { name: presetLabel(found, t) })
    );
  };

  const handleRenameActivePreset = () => {
    if (!activePreset) return;
    const title = presetNameInput.trim();
    if (!title) {
      onNotify(t('Введите название пресета'));
      return;
    }
    const nextPresets = presets.map((p) => (p.id === activePreset.id ? { ...p, name: title } : p));
    savePerApp({ ...perApp, presets: nextPresets }, t('Новое название пресета — «{name}»', { name: title }));
  };

  const handleCreatePreset = (emptyList: boolean) => {
    const title = presetNameInput.trim();
    if (!title) {
      onNotify(t('Введите название нового пресета'));
      return;
    }
    const baseMode: PerAppMode = perApp.mode === 'global' ? 'blacklist' : perApp.mode;
    const nextTargets = emptyList ? [] : targets.map((t) => ({ ...t }));
    const preset: PerAppPreset = {
      id: 'preset-' + Math.random().toString(36).slice(2, 9),
      name: title,
      mode: baseMode,
      targets: nextTargets,
    };
    setCreatingNew(false);
    savePerApp(
      {
        ...perApp,
        mode: baseMode,
        targets: nextTargets,
        presets: [...presets, preset],
        active_preset_id: preset.id,
      },
      emptyList ? t('Создан пустой пресет «{name}»', { name: title }) : t('Пресет «{name}» сохранён ({count})', { name: title, count: nextTargets.length })
    );
  };

  const handleDeleteActivePreset = () => {
    if (!activePreset) return;
    const nextPresets = presets.filter((p) => p.id !== activePreset.id);
    setCreatingNew(false);
    savePerApp({ ...perApp, presets: nextPresets, active_preset_id: '' }, t('Пресет «{name}» удалён', { name: activeLabel }));
  };

  const existingSet = new Set(targets.map((t) => t.value.toLowerCase()));

  return (
    <>
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="between" style={{ flexWrap: 'wrap' }}>
          <div>
            <div className="panel-title">{t('Маршрутизация приложений')}</div>
            <div className="text-sub" style={{ marginTop: 2 }}>
              {t('Выберите, какие приложения используют VPN.')}
            </div>
          </div>
          <div className="row" style={{ flexWrap: 'wrap' }} role="tablist">
            <button
              className={`btn ${perApp.mode === 'global' ? 'btn-primary' : ''}`}
              onClick={() => handleModeChange('global')}
            >
              {t('Весь Mac')}
            </button>
            <button
              className={`btn ${perApp.mode === 'whitelist' ? 'btn-primary' : ''}`}
              onClick={() => handleModeChange('whitelist')}
            >
              {t('Только выбранные в VPN')}
            </button>
            <button
              className={`btn ${perApp.mode === 'blacklist' ? 'btn-primary' : ''}`}
              onClick={() => handleModeChange('blacklist')}
            >
              {t('Выбранные мимо VPN')}
            </button>
          </div>
        </div>

        <div className="panel-subtle between" style={{ flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <span className="text-sub">{t('Пресет')}</span>
            <select
              className="select"
              style={{ width: 255 }}
              value={perApp.active_preset_id || ''}
              onChange={(e) => handleSelectPreset(e.target.value)}
            >
              <option value="">{t('Без пресета')}</option>
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {presetLabel(p, t)} ({p.targets?.length ?? 0})
                </option>
              ))}
            </select>
            {activePreset && !creatingNew && (
              <span className="badge badge-info" title={t('Все изменения в списке сохраняются в этом пресете')}>
                {t('Автосохранение')}
              </span>
            )}
          </div>

          <div className="row" style={{ flexWrap: 'wrap' }}>
            {activePreset && !creatingNew ? (
              <>
                <input
                  className="input"
                  style={{ width: 185 }}
                  placeholder={t('Название пресета')}
                  value={presetNameInput}
                  onChange={(e) => setNameDraft(e.target.value)}
                />
                {presetNameInput.trim() !== activeLabel && (
                  <button className="btn btn-sm btn-primary" onClick={handleRenameActivePreset}>
                    {t('Переименовать')}
                  </button>
                )}
                <button
                  className="btn btn-sm"
                  onClick={() => {
                    setCreatingNew(true);
                  }}
                >
                  <IconPlus size={12} />
                  <span>{t('Новый пресет')}</span>
                </button>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={handleDeleteActivePreset}
                  title={t('Удалить выбранный пресет')}
                >
                  <IconTrash size={12} />
                </button>
              </>
            ) : (
              <>
                <input
                  className="input"
                  style={{ width: 195 }}
                  placeholder={t('Название нового пресета')}
                  value={presetNameInput}
                  onChange={(e) => setNameDraft(e.target.value)}
                />
                <button className="btn btn-sm btn-primary" onClick={() => handleCreatePreset(false)}>
                  {t('Сохранить список ({count})', { count: targets.length })}
                </button>
                <button className="btn btn-sm" onClick={() => handleCreatePreset(true)}>
                  {t('Создать пустой')}
                </button>
                {creatingNew && (
                  <button
                    className="btn btn-sm btn-ghost"
                    onClick={() => {
                      setCreatingNew(false);
                    }}
                  >
                    {t('Отмена')}
                  </button>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      <div className="panel" style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="between" style={{ flexWrap: 'wrap' }}>
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <span className="panel-title">
              {activePreset
                ? t('Пресет «{name}» ({count})', { name: activeLabel, count: targets.length })
                : t('Приложения и папки ({count})', { count: targets.length })}
            </span>
            {perApp.mode === 'global' && targets.length > 0 && (
              <span className="badge badge-warning">
                {t('В режиме «Весь Mac» список не действует')}
              </span>
            )}
          </div>

          <div className="row" style={{ flexWrap: 'wrap' }}>
            <button className="btn btn-primary" onClick={() => setPickerOpen(true)}>
              <IconGrid size={13} />
              <span>{t('Добавить приложение')}</span>
            </button>
            <button className="btn" onClick={handlePickNativeFolder}>
              <IconFolder size={13} />
              <span>{t('Папка')}</span>
            </button>
            <button className="btn" onClick={handlePickNativeExe}>
              <IconPlus size={13} />
              <span>{t('Файл .app')}</span>
            </button>
          </div>
        </div>

        {targets.length === 0 ? (
          <div style={{ padding: '32px 0', textAlign: 'center' }} className="text-sub">
            {t('Список пуст. Выберите установленное приложение, папку или файл .app.')}
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th style={{ width: 52 }}>{t('Вкл.')}</th>
                  <th>{t('Название')}</th>
                  <th style={{ width: 120 }}>{t('Тип правила')}</th>
                  <th>{t('Путь или маска процесса')}</th>
                  <th style={{ width: 50 }}></th>
                </tr>
              </thead>
              <tbody>
                {targets.map((target) => (
                  <tr key={target.id}>
                    <td>
                      <label className="switch">
                        <input
                          type="checkbox"
                          checked={target.enabled}
                          onChange={(e) => handleToggleRule(target.id, e.target.checked)}
                        />
                        <span className="switch-track" />
                      </label>
                    </td>
                    <td>
                      <div className="row" style={{ flexWrap: 'wrap' }}>
                        {icons[target.value] ? (
                          <img src={icons[target.value]} width={16} height={16} alt="" />
                        ) : target.kind === 'folder' ? (
                          <IconFolder size={14} />
                        ) : (
                          <IconGrid size={14} />
                        )}
                        <span style={{ fontWeight: 500 }}>{target.name}</span>
                      </div>
                    </td>
                    <td>
                      <span className={target.kind === 'folder' ? 'badge badge-info' : 'badge'}>
                        {target.kind === 'folder' ? t('Вся папка') : target.kind === 'app' ? t('Приложение .app') : t('Процесс')}
                      </span>
                    </td>
                    <td className="mono text-sub selectable">{target.value}</td>
                    <td>
                      <button className="btn btn-sm btn-ghost" title={t('Убрать из списка')} onClick={() => handleRemoveRule(target.id)}>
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
          onAdd={handleAddDiscovered}
          onClose={() => setPickerOpen(false)}
        />
      )}
    </>
  );
};
