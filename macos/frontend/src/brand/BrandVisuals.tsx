import React from 'react';
import { Wordmark } from './assets/deffron/Visuals';
import { AUTHOR_URL } from './brandConfig';
import type { ConnectionState } from '../types/api';

export { BrandStatusEmblem } from './assets/deffron/Visuals';

export interface BrandVisualProps {
  theme: 'dark' | 'light';
  state: ConnectionState;
}

export const BrandSidebarLogo: React.FC<BrandVisualProps> = props => (
  <div className="brand-logo-stack">
    <Wordmark {...props} />
    <a
      className="brand-author"
      href={AUTHOR_URL}
      target="_blank"
      rel="noopener noreferrer"
      title="MaxDeffron · GitHub"
      onClick={event => {
        if (window.runtime?.BrowserOpenURL) {
          event.preventDefault();
          window.runtime.BrowserOpenURL(AUTHOR_URL);
        }
      }}
    >
      by MaxDeffron
      <svg width="10" height="10" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.3" aria-hidden="true">
        <path d="M3 9 9 3M3 3h6v6" />
      </svg>
    </a>
  </div>
);
