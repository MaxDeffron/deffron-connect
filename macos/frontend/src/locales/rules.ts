import type { MessageKey, useI18n } from '../i18n';
import type { RuleCatalogGroup } from '../types/api';

export const rules = {
  'Ошибка загрузки правил: {error}': 'Could not load rules: {error}',
  'Ошибка переключения группы: {error}': 'Could not toggle group: {error}',
  'Ошибка изменения правила: {error}': 'Could not update rule: {error}',
  'Добавлено в «{name}»: {value}': 'Added to “{name}”: {value}',
  'Правило добавлено: {value}': 'Rule added: {value}',
  'Ошибка сохранения правила: {error}': 'Could not save rule: {error}',
  'Правило удалено': 'Rule deleted',
  'Ошибка удаления правила: {error}': 'Could not delete rule: {error}',
  'Напрямую': 'Direct',
  'Через VPN': 'Via VPN',
  'Блок': 'Block',
  'Неактивно': 'Inactive',
  'По приложениям': 'App routing',
  'Весь трафик Mac': 'All Mac traffic',
  'Рабочий OpenVPN': 'Work OpenVPN',
  'Выключен': 'Off',
  '{adapter} · доп. {count}': '{adapter} · {count} extra',
  'Ожидание · доп. {count}': 'Waiting · {count} extra',
  'Свои правила': 'Custom rules',
  'Активно {active} из {total}': '{active} of {total} active',
  'Скрыть': 'Hide',
  'Управлять': 'Manage',
  'Правила доменов и подсетей': 'Domain and subnet rules',
  'Эти правила имеют приоритет над встроенными списками .ru и защитой ИИ.': 'These rules take priority over built-in .ru lists and AI protection.',
  'Суффикс домена': 'Domain suffix',
  'Точный домен': 'Exact domain',
  'Подсеть CIDR': 'CIDR subnet',
  'Блокировать': 'Block',
  'Своих правил пока нет.': 'No custom rules yet.',
  'Значение': 'Value',
  'Удалить правило': 'Delete rule',
  'Поиск домена, подсети или группы': 'Search domains, subnets or groups',
  'Обновить список правил': 'Refresh rules',
  'Загрузка правил…': 'Loading rules…',
  'Нет правил, подходящих под фильтр или запрос.': 'No rules match your filter or search.',
  'Изменено: {count}': 'Modified: {count}',
  'Включить или отключить группу': 'Toggle group',
  'Подсеть, например 192.0.2.0/24': 'Subnet, e.g. 192.0.2.0/24',
  'Домен или суффикс, например example.com': 'Domain or suffix, e.g. example.com',
  'Группа «{name}» восстановлена': 'Restored defaults for “{name}”',
  'Вернуть исходные': 'Restore defaults',
  'Свой': 'Custom',
  'Удалить элемент': 'Remove item',
  'Удалено: {value}': 'Removed: {value}',
  'Домены .ru, .рф, Яндекса и VK': '.ru, .рф, Yandex and VK domains',
  'Зоны .ru, .рф, .su и другие домены Яндекса, Почты, Кинопоиска, VK и маркетплейсов.': 'The .ru, .рф and .su zones and other domains used by Yandex, Mail, Kinopoisk, VK and marketplaces.',
  'Подсети Яндекса и Yandex Cloud': 'Yandex and Yandex Cloud subnets',
  'Маршрутизация по IP для QUIC, HTTP/3 и потокового видео без ожидания SNI.': 'IP routing for QUIC, HTTP/3 and streaming video without waiting for SNI.',
  'Зеркала ИИ-сервисов в .ru': 'AI service mirrors in .ru',
  'При прямом доступе к .ru блокирует запросы к неофициальным зеркалам ИИ-сервисов.': 'Blocks requests to unofficial AI service mirrors when .ru traffic bypasses the VPN.',
  'Региональные домены Google': 'Regional Google domains',
  'Направляет google.ru и youtube.ru через VPN даже при прямом доступе к .ru.': 'Routes google.ru and youtube.ru through the VPN even when .ru traffic bypasses it.',
  'Выкл. · Через VPN': 'Off · Via VPN',
  'Напрямую · DNS 77.88.8.8': 'Direct · DNS 77.88.8.8',
  'Требуется прямой доступ к .ru и защита ИИ': 'Requires direct .ru access and AI protection',
  'Через VPN по умолчанию': 'Via VPN by default',
  'Блокировка DNS и соединений': 'DNS and connections blocked',
  'Всегда через VPN': 'Always via VPN',
  'DNS для РФ: 77.88.8.8': 'DNS for Russia: 77.88.8.8',
} as const;

const groupCopy = new Map<string, [MessageKey, MessageKey]>([
  ['ru_direct_domains', [
    'Домены .ru, .рф, Яндекса и VK',
    'Зоны .ru, .рф, .su и другие домены Яндекса, Почты, Кинопоиска, VK и маркетплейсов.',
  ]],
  ['ru_direct_cidrs', [
    'Подсети Яндекса и Yandex Cloud',
    'Маршрутизация по IP для QUIC, HTTP/3 и потокового видео без ожидания SNI.',
  ]],
  ['ai_ru_block', [
    'Зеркала ИИ-сервисов в .ru',
    'При прямом доступе к .ru блокирует запросы к неофициальным зеркалам ИИ-сервисов.',
  ]],
  ['tech_ru_vpn', [
    'Региональные домены Google',
    'Направляет google.ru и youtube.ru через VPN даже при прямом доступе к .ru.',
  ]],
]);

// The catalog API provides descriptions by group ID but sends route states as display text.
const catalogLabels = new Map<string, MessageKey>([
  ['Выключено · Идёт в туннель VPN', 'Выкл. · Через VPN'],
  ['Напрямую мимо VPN (с российским IP + DNS 77.88.8.8)', 'Напрямую · DNS 77.88.8.8'],
  ['Выключено (зависит от тумблера .ru + Защиты ИИ)', 'Требуется прямой доступ к .ru и защита ИИ'],
  ['В туннель VPN (по общему маршруту)', 'Через VPN по умолчанию'],
  ['Блокировка (Reject DNS и соединений)', 'Блокировка DNS и соединений'],
  ['Принудительно в VPN (скрывает РФ IP от Google)', 'Всегда через VPN'],
  ['Отдельный российский резолвер: 77.88.8.8 (строго IPv4 без зависаний AAAA)', 'DNS для РФ: 77.88.8.8'],
]);

export function localizeGroup(group: RuleCatalogGroup, t: ReturnType<typeof useI18n>['t']): RuleCatalogGroup {
  const copy = groupCopy.get(group.id);
  const label = (text: string) => {
    const key = catalogLabels.get(text);
    return key ? t(key) : text;
  };
  return {
    ...group,
    title: copy ? t(copy[0]) : group.title,
    description: copy ? t(copy[1]) : group.description,
    route_label: label(group.route_label),
    extra_notes: group.extra_notes?.map(label),
  };
}
