import React, { useState } from 'react';
import { useI18n } from '../i18n';
import { api, formatBytes } from '../api/client';
import { Profile, SubClientMode } from '../types/api';
import { IconCopy, IconPlus, IconRefresh, IconTrash } from './Icons';

interface Props {
  profiles: Profile[];
  activeProfileId: string;
  onRefreshAll: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export const ProfilesTab: React.FC<Props> = ({
  profiles,
  activeProfileId,
  onRefreshAll,
  onNotify,
}) => {
  const { t, locale } = useI18n();
  const clientModeLabels: Record<SubClientMode, string> = {
    auto: t('Авто (подбор + HWID)'),
    happ: 'Happ (Windows + HWID)',
    v2raytun: 'v2RayTun (Windows + HWID)',
    hiddify: t('Hiddify (стандарт + HWID)'),
    mihomo: 'Clash Meta / Mihomo',
  };

  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [clientMode, setClientMode] = useState<SubClientMode>('auto');
  const [rawText, setRawText] = useState('');
  const [loading, setLoading] = useState(false);

  const handleImport = async () => {
    if (!url.trim() && !rawText.trim()) {
      onNotify(t('Укажите URL подписки или вставьте ссылки'));
      return;
    }
    setLoading(true);
    try {
      const p = await api.importProfile(name, url, rawText, clientMode);
      setName('');
      setUrl('');
      setRawText('');
      await onRefreshAll();
      const via = p.resolved_client ? ` · ${p.resolved_client.toUpperCase()}` : '';
      onNotify(t('Профиль «{name}» импортирован. Узлов: {count}{via}', { name: p.name, count: p.nodes.length, via }));
    } catch (e: any) {
      onNotify(t('Ошибка импорта: {error}', { error: e.message }));
    } finally {
      setLoading(false);
    }
  };

  const handlePasteClipboard = async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (!clip) return;
      const trimmed = clip.trim();
      const lower = trimmed.toLowerCase();
      const isSubLink =
        (lower.startsWith('http://') ||
          lower.startsWith('https://') ||
          lower.startsWith('happ://add/') ||
          lower.startsWith('v2raytun://import/') ||
          lower.startsWith('hiddify://import/')) &&
        !trimmed.includes('vless://') &&
        !trimmed.includes('\n');

      if (isSubLink) {
        setUrl(trimmed);
        if (lower.startsWith('happ://add/')) {
          setClientMode('happ');
        }
        return;
      }
      setRawText(clip);
    } catch {
      onNotify(t('Нажмите Ctrl+V в текстовом поле'));
    }
  };

  const handleRefresh = async (id: string, nextMode?: SubClientMode) => {
    setLoading(true);
    try {
      const p = await api.refreshProfile(id, nextMode);
      await onRefreshAll();
      const via = p.resolved_client ? ` · ${p.resolved_client.toUpperCase()}` : '';
      onNotify(t('Подписка «{name}» обновлена. Узлов: {count}{via}', { name: p.name, count: p.nodes.length, via }));
    } catch (e: any) {
      onNotify(t('Ошибка обновления: {error}', { error: e.message }));
    } finally {
      setLoading(false);
    }
  };

  const handleDelete = async (id: string) => {
    setLoading(true);
    try {
      await api.deleteProfile(id);
      await onRefreshAll();
      onNotify(t('Профиль удалён'));
    } catch (e: any) {
      onNotify(t('Не удалось удалить профиль: {error}', { error: e.message }));
    } finally {
      setLoading(false);
    }
  };

  const handleActivateProfile = async (id: string) => {
    setLoading(true);
    try {
      await api.selectNode(id, 'auto');
      await onRefreshAll();
      onNotify(t('Активная подписка изменена'));
    } catch (e: any) {
      onNotify(t('Ошибка переключения профиля: {error}', { error: e.message }));
    } finally {
      setLoading(false);
    }
  };

  return (
    <>
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">{t('Импорт подписки или ссылок')}</span>
          <button className="btn" onClick={handlePasteClipboard}>
            <IconCopy size={13} />
            <span>{t('Вставить из буфера')}</span>
          </button>
        </div>

        <div className="grid-3" style={{ marginBottom: 8 }}>
          <input
            className="input"
            placeholder={t('Название профиля (необязательно)')}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <input
            className="input mono"
            placeholder={t('https://... или happ://add/...')}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <select
            className="select"
            title={t('Профиль клиента и HWID для подписок Happ и Remnawave')}
            value={clientMode}
            onChange={(e) => setClientMode(e.target.value as SubClientMode)}
          >
            {(Object.keys(clientModeLabels) as SubClientMode[]).map((m) => (
              <option key={m} value={m}>
                {clientModeLabels[m]}
              </option>
            ))}
          </select>
        </div>

        <textarea
          className="textarea"
          rows={4}
          placeholder={t('Ссылки vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://, Base64, JSON (Xray/sing-box) или WireGuard [Interface]…')}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
        />

        <div className="between" style={{ marginTop: 10 }}>
          <span className="text-muted">
            {t('В режиме «Авто» после ответа App not supported запрос повторяется с заголовками Happ и анонимным HWID.')}
          </span>
          <button className="btn btn-primary" disabled={loading} onClick={handleImport}>
            <IconPlus size={13} />
            <span>{loading ? t('Импорт…') : t('Сохранить профиль')}</span>
          </button>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">{t('Сохранённые профили')} ({profiles.length})</span>
        </div>

        {profiles.length === 0 ? (
          <div className="text-sub">{t('Профили ещё не добавлены.')}</div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>{t('Профиль')}</th>
                  <th>{t('Профиль клиента (HWID)')}</th>
                  <th>{t('Узлов')}</th>
                  <th>{t('Квота трафика')}</th>
                  <th>{t('Обновлено')}</th>
                  <th style={{ width: 220 }}>{t('Действия')}</th>
                </tr>
              </thead>
              <tbody>
                {profiles.map((p) => {
                  const used = p.sub_info.upload_bytes + p.sub_info.download_bytes;
                  const total = p.sub_info.total_bytes;
                  const isActive = p.id === activeProfileId;
                  const modeVal: SubClientMode = p.client_mode || 'auto';
                  return (
                    <tr key={p.id} className={isActive ? 'row-selected' : ''}>
                      <td>
                        <div className="row">
                          <span style={{ fontWeight: 600 }}>{p.name}</span>
                          {isActive && <span className="badge badge-success">{t('Активен')}</span>}
                          {p.resolved_client && (
                            <span className="badge mono" title={t('Профиль, с которым получена подписка')}>
                              {p.resolved_client}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        {p.url ? (
                          <select
                            className="select"
                            style={{ height: 26, fontSize: 12, width: 195 }}
                            disabled={loading}
                            value={modeVal}
                            onChange={(e) => handleRefresh(p.id, e.target.value as SubClientMode)}
                          >
                            {(Object.keys(clientModeLabels) as SubClientMode[]).map((m) => (
                              <option key={m} value={m}>
                                {clientModeLabels[m]}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <span className="text-muted">{t('Локальный')}</span>
                        )}
                      </td>
                      <td className="mono">{p.nodes.length}</td>
                      <td className="mono text-sub">
                        {total > 0 ? `${formatBytes(used)} / ${formatBytes(total)}` : '—'}
                      </td>
                      <td className="mono text-muted">
                        {new Date(p.updated_at).toLocaleString(locale === 'ru' ? 'ru-RU' : 'en-GB')}
                      </td>
                      <td>
                        <div className="row">
                          {!isActive && (
                            <button
                              className="btn btn-sm"
                              disabled={loading}
                              onClick={() => handleActivateProfile(p.id)}
                            >
                              {t('Активировать')}
                            </button>
                          )}
                          {p.url && (
                            <button
                              className="btn btn-sm"
                              disabled={loading}
                              onClick={() => handleRefresh(p.id)}
                            >
                              <IconRefresh size={11} />
                              <span>{t('Обновить')}</span>
                            </button>
                          )}
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={loading}
                            title={t('Удалить профиль')}
                            onClick={() => handleDelete(p.id)}
                          >
                            <IconTrash size={11} />
                          </button>
                        </div>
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
