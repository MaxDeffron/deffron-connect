import { useSyncExternalStore } from 'react';
import { network } from './locales/network';
import { routing } from './locales/routing';
import { shell } from './locales/shell';

const messages = { ...network, ...routing, ...shell };
export type MessageKey = keyof typeof messages;
type Locale = 'ru' | 'en';
type Values = Record<string, string | number>;

function translator(language: Locale) {
  return (key: MessageKey, values?: Values) => {
    const text = language === 'en' ? messages[key] : key;
    if (!values) return text;
    return text.replace(/\{(\w+)\}/g, (match, name) =>
      values[name] == null ? match : String(values[name])
    );
  };
}

const translate = { ru: translator('ru'), en: translator('en') };
const storageKey = 'myvpn-locale';
let locale: Locale = localStorage.getItem(storageKey) === 'en' ? 'en' : 'ru';
document.documentElement.lang = locale;

const listeners = new Set<() => void>();
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

function setLocale(next: Locale) {
  if (locale === next) return;
  locale = next;
  document.documentElement.lang = next;
  localStorage.setItem(storageKey, next);
  listeners.forEach(listener => listener());
}

export const getLocale = () => locale;
export const getTranslator = () => translate[locale];

// Translate known messages and wrappers, retaining server, OS and core details.
export function localizeError(message: string): string {
  if (locale === 'ru') return message;
  if (Object.prototype.hasOwnProperty.call(messages, message)) return translate.en(message as MessageKey);
  if (message.includes('\n')) return message.split('\n').map(localizeError).join('\n');

  const component = 'Не пройдена проверка компонентов. Откройте диагностику.';
  if (message.startsWith(component)) return translate.en(component) + message.slice(component.length);
  const http = message.match(/^сервер подписки вернул HTTP (\d+) \(профиль (.+)\)$/);
  if (http) return translate.en('сервер подписки вернул HTTP {code} (профиль {profile})', { code: http[1], profile: http[2] });
  const parse = message.match(/^не удалось распознать ни одного сервера \(последняя ошибка: (.+)\)$/);
  if (parse) return translate.en('не удалось распознать ни одного сервера (последняя ошибка: {error})', { error: localizeError(parse[1]) });
  const protocol = message.match(/^некорректный ([\w-]+) URI$/);
  if (protocol) return translate.en('некорректный {protocol} URI', { protocol: protocol[1] });
  const clash = message.match(/^Clash API вернул (\d+)$/);
  if (clash) return translate.en('Clash API вернул {code}', { code: clash[1] });
  const service = message.match(/^ошибка службы \((\d+)\)$/);
  if (service) return translate.en('ошибка службы ({code})', { code: service[1] });

  const startup = message.match(/^служба не запустилась \(код (\d+)\)$/);
  if (startup) return translate.en('служба не запустилась (код {code})', { code: startup[1] });
  const exit = message.match(/^команда службы завершилась с кодом (\d+)$/);
  if (exit) return translate.en('команда службы завершилась с кодом {code}', { code: exit[1] });
  const winws = message.match(/^бинарник winws\.exe не найден в (.+)$/);
  if (winws) return translate.en('бинарник winws.exe не найден в {directory}', { directory: winws[1] });

  const separator = message.indexOf(': ');
  if (separator < 0) return message;
  const prefix = message.slice(0, separator);
  const translated = localizeError(prefix);
  return translated === prefix ? message : translated + ': ' + localizeError(message.slice(separator + 2));
}

export function useI18n() {
  const current = useSyncExternalStore(subscribe, getLocale);
  return { locale: current, setLocale, t: translate[current] };
}
