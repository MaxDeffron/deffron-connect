/// <reference types="vite/client" />

interface Window {
  runtime?: {
    EventsOn?: (name: string, fn: (failed: boolean) => void) => () => void;
    EventsEmit?: (name: string, ...values: string[]) => void;
    BrowserOpenURL?: (url: string) => void;
    ClipboardSetText?: (text: string) => Promise<boolean | void>;
  };
}
