import React, { useEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { api } from '../api/client';
import { DiscoveredApp } from '../types/api';
import { Dialog } from './DebugModal';
import { IconCheck, IconFolder, IconGrid, IconPlus, IconRefresh } from './Icons';

interface Props {
  existingValues: Set<string>;
  saving?: boolean;
  onAdd: (app: DiscoveredApp) => void;
  onClose: () => void;
}

type CategoryFilter = 'all' | 'game' | 'running' | 'installed';

export const AppPickerModal: React.FC<Props> = ({ existingValues, saving, onAdd, onClose }) => {
  const { t } = useI18n();
  const searchInput = useRef<HTMLInputElement>(null);
  const [error, setError] = useState('');
  const [apps, setApps] = useState<DiscoveredApp[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<CategoryFilter>('all');

  const loadApps = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.scanSystemApps();
      setApps(res.apps || []);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadApps();
  }, []);

  const q = search.trim().toLowerCase();
  const filtered = apps.filter((a) => {
    if (category !== 'all' && a.category !== category) return false;
    if (!q) return true;
    return a.name.toLowerCase().includes(q) || a.value.toLowerCase().includes(q);
  });

  const catLabel = (cat: string, kind: string) => {
    if (cat === 'game') return t('Игровая папка');
    if (cat === 'running') return t('Запущено');
    if (kind === 'folder') return t('Папка');
    return t('Установлено');
  };

  return (
    <Dialog title={t('Выбор приложений')} onClose={onClose} initialFocus={searchInput} dismissOnBackdrop>
      <div className="app-picker">
        {error && <div role="alert">{error}</div>}
        <div className="between">
          <div>
            <div className="panel-title">{t('Выбор приложений')}</div>
            <div className="text-sub" style={{ marginTop: 2 }}>
              {t('При выборе папки правило действует на все приложения в ней.')}
            </div>
          </div>
          <div className="row">
            <button className="btn btn-sm" disabled={loading} onClick={loadApps}>
              <IconRefresh size={12} />
              <span>{t('Обновить список')}</span>
            </button>
            <button className="btn btn-sm" onClick={onClose}>
              {t('Готово')}
            </button>
          </div>
        </div>

        <div className="between">
          <div className="row" role="group" aria-label={t('Источник')}>
            <button
              className={`btn btn-sm ${category === 'all' ? 'btn-primary' : ''}`}
              aria-pressed={category === 'all'}
              onClick={() => setCategory('all')}
            >
              {t('Все')} ({apps.length})
            </button>
            <button
              className={`btn btn-sm ${category === 'game' ? 'btn-primary' : ''}`}
              aria-pressed={category === 'game'}
              onClick={() => setCategory('game')}
            >
              {t('Игры')} ({apps.filter((a) => a.category === 'game').length})
            </button>
            <button
              className={`btn btn-sm ${category === 'running' ? 'btn-primary' : ''}`}
              aria-pressed={category === 'running'}
              onClick={() => setCategory('running')}
            >
              {t('Запущенные')} ({apps.filter((a) => a.category === 'running').length})
            </button>
            <button
              className={`btn btn-sm ${category === 'installed' ? 'btn-primary' : ''}`}
              aria-pressed={category === 'installed'}
              onClick={() => setCategory('installed')}
            >
              {t('Установленные')}
            </button>
          </div>

          <input
            className="input"
            style={{ width: 250 }}
            placeholder={t('Поиск по названию или пути')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            ref={searchInput}
            aria-label={t('Поиск по названию или пути')}
          />
        </div>

        <div className="table-container" style={{ maxHeight: '54vh' }}>
          <table>
            <thead>
              <tr>
                <th>{t('Приложение')}</th>
                <th style={{ width: 150 }}>{t('Источник')}</th>
                <th>{t('Путь')}</th>
                <th style={{ width: 110 }}></th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', padding: 24 }} className="text-muted">
                    {t('Поиск установленных и запущенных приложений…')}
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', padding: 24 }} className="text-muted">
                    {t('Ничего не найдено')}
                  </td>
                </tr>
              ) : (
                filtered.map((app) => {
                  const normKey = app.value.toLowerCase();
                  const added = existingValues.has(normKey);
                  return (
                    <tr key={normKey}>
                      <td>
                        <div className="row">
                          {app.icon_data_url ? (
                            <img src={app.icon_data_url} width={16} height={16} alt="" />
                          ) : app.kind === 'folder' ? (
                            <IconFolder size={15} />
                          ) : (
                            <IconGrid size={15} />
                          )}
                          <span style={{ fontWeight: 500 }}>{app.name}</span>
                        </div>
                      </td>
                      <td>
                        <span className={app.category === 'game' ? 'badge badge-info' : 'badge'}>
                          {catLabel(app.category, app.kind)}
                        </span>
                      </td>
                      <td
                        className="mono text-muted"
                        style={{ maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis' }}
                        title={app.value}
                      >
                        {app.value}
                      </td>
                      <td>
                        {added ? (
                          <span className="badge badge-success">
                            <IconCheck size={11} />
                            <span>{t('В списке')}</span>
                          </span>
                        ) : (
                          <button className="btn btn-sm btn-primary" disabled={saving} onClick={() => onAdd(app)}>
                            <IconPlus size={11} />
                            <span>{t('Добавить')}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </Dialog>
  );
};
