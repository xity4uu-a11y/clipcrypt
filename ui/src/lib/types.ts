export type ClipTag = "code" | "url" | "json" | "email" | "text" | "snippet";

export type SensitiveKind =
  | "password"
  | "api_token"
  | "payment_card"
  | "pem_key"
  | "connection_string"
  | "jwt_token";

export interface ClipEntry {
  id: string;
  contentHash: string;
  content: string;
  preview: string;
  tags: ClipTag[];
  sourceApp?: string;
  createdAt: number;
  updatedAt: number;
  copyCount: number;
  pinned: boolean;
  snippetTitle?: string;
  ephemeral: boolean;
  expiresAt?: number;
  ttlTotalSecs?: number;
  sensitiveReasons: SensitiveKind[];
  trackerStripped: boolean;
}

export interface SearchHit {
  score: number;
  entry: ClipEntry;
}

export type PluginCategory = "security" | "formatter" | "privacy" | "snippets";

export interface SnippetTemplate {
  title: string;
  content: string;
  tag: ClipTag;
}

export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  enabled: boolean;
  category: PluginCategory;
  hooks: string[];
  permissions: string[];
  config: Record<string, unknown>;
}

export interface GuardConfig {
  blockedApps: string[];
  ephemeralTtlSecs: number;
  stripUrlTrackers: boolean;
  extraTrackingParams: string[];
}

export type PushOutcome =
  | { status: "stored"; entry: ClipEntry; deduplicated: boolean }
  | { status: "blocked"; appName: string };
