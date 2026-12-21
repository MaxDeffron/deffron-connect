export const BRAND_CONFIG = { id: 'deffron', name: 'Deffron Connect' } as const;
export const APP_VERSION = 'v1.3.3';
export const AUTHOR_URL = 'https://github.com/MaxDeffron';

export function applyBrandToDocument(): void {
  if (typeof document === 'undefined') return;
  document.documentElement.setAttribute('data-brand', BRAND_CONFIG.id);
  document.title = BRAND_CONFIG.name;
}
