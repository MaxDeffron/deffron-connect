import React from 'react';
import { BRAND_CONFIG } from '../../brandConfig';
import type { BrandVisualProps } from '../../BrandVisuals';

import wordmarkDark from './wordmark-on-dark.svg';
import wordmarkLight from './wordmark-on-light.svg';
import markDark from './offline-on-dark.svg';
import markLight from './offline-on-light.svg';
import connectedDark from './connected-on-dark.svg';
import connectedLight from './connected-on-light.svg';

export const Wordmark: React.FC<BrandVisualProps> = ({ theme }) => (
  <img
    src={theme === 'dark' ? wordmarkDark : wordmarkLight}
    alt={BRAND_CONFIG.name}
    className="brand-wordmark brand-wordmark-deffron"
    draggable={false}
  />
);

export const BrandStatusEmblem: React.FC<BrandVisualProps> = ({ theme, state }) => {
  const online = state === 'connected';
  const src = theme === 'dark'
    ? (online ? connectedDark : markDark)
    : (online ? connectedLight : markLight);
  return (
    <img
      src={src}
      alt={BRAND_CONFIG.name}
      width={40}
      height={40}
      className="brand-emblem"
      draggable={false}
    />
  );
};
