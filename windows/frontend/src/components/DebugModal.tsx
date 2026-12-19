import React, { useLayoutEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { api, ConfigCheck } from '../api/client';
import { APP_VERSION, BRAND_CONFIG } from '../brand/brandConfig';
import { IconCheck, IconCopy, IconLifeBuoy, IconRefresh, IconTerminal } from './Icons';

export function Dialog({ title, onClose, children, compact = false, initialFocus, dismissOnBackdrop }: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  compact?: boolean;
  initialFocus?: React.RefObject<HTMLElement>;
  dismissOnBackdrop?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    if (dialog.showModal) dialog.showModal();
    else dialog.open = true;
    initialFocus?.current?.focus();
    // Close while still mounted so the browser can return focus to the opener.
    return () => dialog.close?.();
  }, [initialFocus]);

  return (
    <dialog ref={ref} aria-label={title} onCancel={onClose}
      onClick={event => {
        if (!dismissOnBackdrop || event.target !== event.currentTarget) return;
        const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
        if (event.clientX < left || event.clientX > right || event.clientY < top || event.clientY > bottom) onClose();
      }}
      className={`modal-dialog tools-dialog${compact ? ' compact' : ''}`}>
      {children}
    </dialog>
  );
}

export function ResetDialog({ onClose, onConfirm, killSwitchActive }: { killSwitchActive: boolean; onClose: () => void; onConfirm: () => void }) {
  const { t } = useI18n();
  const title = t('Сбросить сетевые настройки?');
  return (
    <Dialog title={title} onClose={onClose} compact>
      <div className="panel-title row"><IconLifeBuoy size={16} />{title}</div>
      <p>{t('Это может прервать соединения и изменить настройки системного прокси. Если работает другой VPN, отмените сброс.')}</p>
      {killSwitchActive && <p>{t('Сброс также снимает блокировку Kill Switch. Приложения смогут подключаться напрямую.')}</p>}
      <div className="row" style={{ justifyContent: 'flex-end' }}>
        <button className="btn" onClick={onClose}>{t('Отмена')}</button>
        <button className="btn btn-danger" onClick={onConfirm}>{t('Сбросить сеть')}</button>
      </div>
    </Dialog>
  );
}

const resultLabels = {
  ok: 'Конфигурация прошла проверку',
  empty: 'Добавьте сервер во вкладке «Подписки».',
  missing: 'Ядро sing-box не найдено. Проверьте файлы приложения.',
  dns: 'Проверьте адрес и порт DNS-сервера',
  ports: 'Порты локального прокси и API должны отличаться',
  generation: 'Не удалось создать конфигурацию. Проверьте выбранный профиль и правила.',
  checker: 'Проверка sing-box не прошла. Проверьте параметры профиля и версию ядра.',
} as const;

export function DebugModal({ bundle, onClose }: { bundle: string; onClose: () => void }) {
  const { t } = useI18n();
  const [checking, setChecking] = useState(false);
  const [check, setCheck] = useState<ConfigCheck | null>(null);
  const [copy, setCopy] = useState<'idle' | 'done' | 'failed'>('idle');
  const [failed, setFailed] = useState(false);
  const title = t('Диагностический отчёт');
  const summary = check ? `check=${check.result} routes=${check.routes} dns=${check.dns}\n` : '';
  const report = `${BRAND_CONFIG.name} ${APP_VERSION}\n${summary}\n${bundle}`;

  const runCheck = async () => {
    setChecking(true);
    setCheck(null);
    setFailed(false);
    setCopy('idle');
    try {
      setCheck(await api.checkConfig());
    } catch {
      setFailed(true);
    } finally {
      setChecking(false);
    }
  };

  const copyReport = async () => {
    try {
      if (window.runtime?.ClipboardSetText) {
        if ((await window.runtime.ClipboardSetText(report)) === false) throw Error();
      } else {
        await navigator.clipboard.writeText(report);
      }
      setCopy('done');
    } catch {
      setCopy('failed');
    }
  };

  return (
    <Dialog title={title} onClose={onClose}>
      <div className="between">
        <div className="panel-title row"><IconTerminal size={16} />{title}</div>
        <button className="btn btn-sm" onClick={onClose}>{t('Закрыть')}</button>
      </div>
      <div className="panel-subtle between check-panel">
        <div role="status" aria-live="polite">
          <div className="row" style={{ color: failed || (check && check.result !== 'ok') ? 'var(--danger)' : check ? 'var(--success)' : undefined }}>
            {check?.result === 'ok' && <IconCheck size={15} />}
            <strong>{checking ? t('Проверяем…') : failed ? t('Ошибка диагностики')
              : check ? t(resultLabels[check.result]) : t('Проверка настроек')}</strong>
          </div>
          <div className="text-sub">
            {check?.result === 'ok'
              ? t('Правил маршрутизации — {routes}, правил DNS — {dns}. Доступность серверов не проверялась.', { routes: check.routes, dns: check.dns })
              : t('sing-box проверит сохранённые настройки без подключения к VPN.')}
          </div>
        </div>
        <button className="btn btn-primary" onClick={runCheck} disabled={checking}>
          <IconRefresh size={13} />{t('Проверить конфигурацию')}
        </button>
      </div>
      <textarea className="textarea" aria-label={title} readOnly spellCheck={false} value={report} />
      <div className="between">
        <span className="text-sub" role="status">
          {copy === 'done' ? t('Диагностика скопирована в буфер обмена')
            : copy === 'failed' ? t('Не удалось скопировать. Выделите текст отчёта вручную.')
              : t('Секреты и пути скрыты. Перед отправкой просмотрите отчёт.')}
        </span>
        <button className="btn" onClick={copyReport} disabled={checking}>
          <IconCopy size={13} />{t('Скопировать')}
        </button>
      </div>
    </Dialog>
  );
}
