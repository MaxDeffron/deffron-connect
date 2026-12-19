import { rules } from './locales/rules';
import { useSyncExternalStore } from 'react';
import { network } from './locales/network';
import { routing } from './locales/routing';
import { shell } from './locales/shell';

const messages = { ...rules, ...network, ...routing, ...shell };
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

// Preserve unrecognized details from the core and the OS verbatim.
export function localizeError(message: string) {
  return Object.prototype.hasOwnProperty.call(messages, message)
    ? translate[locale](message as MessageKey)
    : message;
}

export function useI18n() {
  const current = useSyncExternalStore(subscribe, getLocale);
  return { locale: current, setLocale, t: translate[current] };
}
