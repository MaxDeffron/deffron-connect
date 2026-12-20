import React, { useEffect, useState } from 'react';
import { useI18n } from '../i18n';
import { Dialog } from './DebugModal';

const storageKey = 'myvpn-window-close';
const preference = () => {
  const mode = localStorage.getItem(storageKey);
  return mode === 'tray' || mode === 'exit' ? mode : 'ask';
};

export function WindowCloseSetting() {
  const { t, locale } = useI18n();
  const [mode, setMode] = useState(preference);
  return (
    <label className="panel-subtle between">
      <span>
        <span className="panel-title">{t('При закрытии окна')}</span>
        <span className="text-muted" style={{ display: 'block', marginTop: 3 }}>
          {t('Значок остаётся в трее до выхода из приложения. Щелчок по значку открывает окно, правый щелчок — меню.')}
        </span>
      </span>
      <select className="select" aria-label={t('При закрытии окна')} value={mode}
        style={{ width: 'max-content', minWidth: 196, flexShrink: 0 }}
        onChange={event => {
          localStorage.setItem(storageKey, event.currentTarget.value);
          const next = preference();
          setMode(next);
          window.runtime?.EventsEmit?.('window:configure', next, locale);
        }}>
        <option value="ask">{t('Спрашивать каждый раз')}</option>
        <option value="tray">{t('Свернуть в трей')}</option>
        <option value="exit">{t('Выйти из приложения')}</option>
      </select>
    </label>
  );
}

export function WindowClosePrompt() {
  const { t, locale } = useI18n();
  const [prompt, setPrompt] = useState<'ask' | 'failed' | null>(null);
  useEffect(() => {
    const unsubscribe = window.runtime?.EventsOn?.('window:ask', (failed: boolean) => {
      setPrompt(failed ? 'failed' : 'ask');
    });
    window.runtime?.EventsEmit?.('window:configure', preference(), locale);
    return () => unsubscribe?.();
  }, [locale]);

  if (!prompt) return null;
  const title = prompt === 'ask' ? t('Закрыть окно?') : t('Не удалось добавить значок в трей');
  const choose = (action: 'tray' | 'exit') => {
    setPrompt(null);
    window.runtime?.EventsEmit?.('window:choice', action);
  };
  return (
    <Dialog title={title} compact onClose={() => setPrompt(null)}>
      <div className="panel-title">{title}</div>
      <p>{prompt === 'ask'
        ? t('При сворачивании VPN продолжит работать. При выходе соединение прервётся.')
        : t('Окно осталось открытым. Попробуйте снова или завершите работу.')}</p>
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        <button className="btn" onClick={() => setPrompt(null)}>{t('Отмена')}</button>
        <button className="btn btn-danger" onClick={() => choose('exit')}>{t('Выйти')}</button>
        <button className="btn btn-primary" onClick={() => choose('tray')}>{t('Свернуть в трей')}</button>
      </div>
    </Dialog>
  );
}
