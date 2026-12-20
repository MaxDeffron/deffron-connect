import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import { api, ComponentCheck, ConfigCheck } from '../api/client';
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

const groups = { core: 'Ядро VPN', tun: 'Библиотека TUN', service: 'Файл службы', dpi: 'Модуль DPI' } as const;
const states = {
  verified: 'Проверено',
  missing: 'Нет файла',
  changed: 'Хеш не совпал',
  locked: 'Файл занят',
  unreadable: 'Ошибка чтения',
  unsafe: 'Недопустимый путь',
  unverified: 'Нет эталонного хеша',
  optional: 'Не установлен',
} as const;

const resultLabels = {
  integrity: 'Сначала проверьте файлы ядра VPN.',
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
  const [components, setComponents] = useState<ComponentCheck[] | null>(null);
  const [scan, setScan] = useState(0);
  useEffect(() => {
    let current = true;
    api.checkComponents().then(result => {
      if (current) setComponents(result);
    }).catch(() => {
      if (current) setComponents([]);
    });
    return () => { current = false; };
  }, [scan]);

  const title = t('Диагностический отчёт');
  const summary = check ? `check=${check.result} routes=${check.routes} dns=${check.dns}\n` : '';
  const files = components?.map(({ group, state, file }) =>
    `${group}=${state}${file ? ' ' + file : ''}`).join('\n');
  const report = `${BRAND_CONFIG.name} ${APP_VERSION}\n${summary}${files || 'components=unavailable'}\n\n${bundle}`;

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
      <section className="panel-subtle kit-check" aria-label={t('Файлы приложения')}>
        <div className="between">
          <strong>{t('Файлы приложения')} <span className="text-sub">· SHA-256</span></strong>
          <button className="btn btn-sm" disabled={!components || checking} onClick={() => {
            setComponents(null);
            setCopy('idle');
            setCheck(null);
            setFailed(false);
            setScan(n => n + 1);
          }}><IconRefresh size={13} />{t('Проверить заново')}</button>
        </div>
        <div className="kit-results" role="status" aria-busy={!components}>
          {!components ? t('Проверяем…') : !components.length ? t('Ошибка диагностики')
            : components.map(({ group, state, file }) => (
              <div className="kit-item" key={group} data-state={state}>
                <span>{t(groups[group])}</span>
                <strong>{t(states[state])}</strong>
                {file && <code title={file}>{file}</code>}
              </div>
            ))}
        </div>
      </section>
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
        <button className="btn btn-primary" onClick={runCheck} disabled={checking || !components}>
          <IconRefresh size={13} />{t('Проверить конфигурацию')}
        </button>
      </div>
      <textarea className="textarea" aria-label={title} readOnly spellCheck={false} value={report} />
      <div className="between">
        <span className="text-sub" role="status">
          {copy === 'done' ? t('Диагностика скопирована в буфер обмена')
            : copy === 'failed' ? t('Не удалось скопировать. Выделите текст отчёта вручную.')
              : t('Секреты и личные пути скрыты. Перед отправкой просмотрите отчёт.')}
        </span>
        <button className="btn" onClick={copyReport} disabled={checking || !components}>
          <IconCopy size={13} />{t('Скопировать')}
        </button>
      </div>
    </Dialog>
  );
}
