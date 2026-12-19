/// <reference types="vite/client" />

interface Window {
  runtime?: {
    BrowserOpenURL?: (url: string) => void;
    ClipboardSetText?: (text: string) => Promise<boolean | void>;
  };
}
