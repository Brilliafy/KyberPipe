export interface ClipboardRecord {
  id: string;
  text: string;
  source: "pc" | "phone";
  timestamp: number;
}

export interface UnifiedNotification {
  id: string;
  source: string;
  title: string;
  body: string;
  appPackage: string;
  timestamp: string;
  type: "local" | "remote";
}

export type NavigationTab =
  | "dashboard"
  | "connectivity"
  | "files"
  | "clipboard"
  | "notifications"
  | "light"
  | "logs"
  | "settings";
