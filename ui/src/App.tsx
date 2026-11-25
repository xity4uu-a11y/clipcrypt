import { useEffect, useMemo, useState } from "react";
import {
  LockIcon,
  MoonIcon,
  PlugIcon,
  PlusIcon,
  SunIcon,
} from "./components/Icons";
import { PluginsDrawer } from "./components/PluginsDrawer";
import { QuickAddModal } from "./components/QuickAddModal";
import { SpotlightPalette } from "./components/SpotlightPalette";
import {
  BUNDLED_PLUGINS,
  createInitialClips,
  deriveGuardConfig,
  pushClipEntry,
  purgeExpiredEntries,
} from "./lib/engine";
import type { ClipEntry, PluginManifest, SnippetTemplate } from "./lib/types";

interface Notice {
  tone: "pass" | "warn" | "fail";
  text: string;
}

export function App() {
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [plugins, setPlugins] = useState<PluginManifest[]>(BUNDLED_PLUGINS);
  const [entries, setEntries] = useState<ClipEntry[]>(() => createInitialClips());
  const [now, setNow] = useState<number>(() => Date.now());
  const [pluginsOpen, setPluginsOpen] = useState(false);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);

  const guard = useMemo(() => deriveGuardConfig(plugins), [plugins]);
  const jsonIndent = useMemo(() => {
    const plugin = plugins.find((p) => p.id === "json-pretty-formatter");
    const indent = plugin?.config.indent_spaces;
    return typeof indent === "number" ? indent : 2;
  }, [plugins]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  // Tick every second to update live TTL countdowns and auto-purge expired secrets.
  useEffect(() => {
    const timer = window.setInterval(() => {
      const current = Date.now();
      setNow(current);
      setEntries((prev) => {
        const next = purgeExpiredEntries(prev, current);
        return next.length === prev.length ? prev : next;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const flashNotice = (tone: Notice["tone"], text: string) => {
    setNotice({ tone, text });
  };

  const handleCopy = async (entry: ClipEntry) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(entry.content);
      }
      flashNotice(
        "pass",
        entry.ephemeral
          ? "Copied masked sensitive clip to clipboard."
          : `Copied "${entry.snippetTitle ?? entry.preview.slice(0, 48)}" to clipboard.`
      );
    } catch {
      flashNotice("pass", "Selected clip staged for paste.");
    }
  };

  const handleTogglePin = (id: string) => {
    setEntries((prev) =>
      prev.map((entry) => {
        if (entry.id !== id || entry.ephemeral) return entry;
        const nextPinned = !entry.pinned;
        const nextTags =
          nextPinned && !entry.tags.includes("snippet")
            ? [...entry.tags, "snippet" as const]
            : entry.tags;
        return {
          ...entry,
          pinned: nextPinned,
          tags: nextTags,
          updatedAt: Date.now(),
        };
      })
    );
  };

  const handleDelete = (id: string) => {
    setEntries((prev) => prev.filter((e) => e.id !== id));
    flashNotice("warn", "Clip wiped from local history.");
  };

  const handleUpdateContent = (
    id: string,
    nextContent: string,
    stripped = false
  ) => {
    setEntries((prev) =>
      prev.map((e) =>
        e.id === id
          ? {
              ...e,
              content: nextContent,
              preview: nextContent.replace(/\s+/g, " ").trim().slice(0, 140),
              trackerStripped: e.trackerStripped || stripped,
              updatedAt: Date.now(),
            }
          : e
      )
    );
    flashNotice(
      "pass",
      stripped ? "Removed URL tracking query parameters." : "Formatted JSON clip."
    );
  };

  const handleAddClip = (payload: {
    content: string;
    sourceApp: string;
    pin: boolean;
    snippetTitle: string;
  }) => {
    const res = pushClipEntry(
      entries,
      payload.content,
      {
        sourceApp: payload.sourceApp,
        pin: payload.pin,
        snippetTitle: payload.snippetTitle || undefined,
      },
      guard
    );

    setEntries(res.entries);

    if (res.outcome.status === "blocked") {
      flashNotice(
        "fail",
        `Blocked capture from protected source app: ${res.outcome.appName}.`
      );
      return;
    }

    if (res.outcome.entry.ephemeral) {
      flashNotice(
        "warn",
        `Sensitive clip shielded (${res.outcome.entry.sensitiveReasons.join(", ")}) — auto-wipe in ${guard.ephemeralTtlSecs}s.`
      );
    } else if (res.outcome.entry.trackerStripped) {
      flashNotice("pass", "Stored encrypted clip with URL trackers stripped.");
    } else {
      flashNotice(
        "pass",
        res.outcome.deduplicated
          ? "Deduplicated existing entry and bumped recency."
          : "Stored encrypted clip."
      );
    }
  };

  const handleTogglePlugin = (id: string) => {
    setPlugins((prev) =>
      prev.map((p) => (p.id === id ? { ...p, enabled: !p.enabled } : p))
    );
  };

  const handleImportTemplates = () => {
    const plugin = plugins.find((p) => p.id === "code-snippet-templates");
    const templates = (plugin?.config.templates ?? []) as SnippetTemplate[];
    let nextEntries = entries;
    for (const tpl of templates) {
      const res = pushClipEntry(
        nextEntries,
        tpl.content,
        {
          sourceApp: "Plugin",
          pin: true,
          snippetTitle: tpl.title,
        },
        guard
      );
      nextEntries = res.entries;
    }
    setEntries(nextEntries);
    setPluginsOpen(false);
    flashNotice("pass", `Pinned ${templates.length} starter snippet templates.`);
  };

  const handlePurgeExpired = () => {
    const current = Date.now();
    const before = entries.length;
    const next = purgeExpiredEntries(entries, current);
    setEntries(next);
    flashNotice(
      "warn",
      `Swept ${before - next.length} expired ephemeral entries.`
    );
  };

  return (
    <div className="app-frame">
      <main className="spotlight-shell">
        <header className="topbar">
          <div className="brand-group">
            <div className="brand-mark">
              <LockIcon />
            </div>
            <span className="brand-title">ClipCrypt</span>
            <span className="vault-pill">Vault Encrypted</span>
          </div>

          <div className="topbar-actions">
            <button
              type="button"
              className="btn"
              onClick={() => setAddModalOpen(true)}
            >
              <PlusIcon />
              Capture
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setPluginsOpen(true)}
            >
              <PlugIcon />
              Plugins ({plugins.filter((p) => p.enabled).length})
            </button>
            <button
              type="button"
              className="btn btn-icon"
              onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
              aria-label={`Switch to ${theme === "light" ? "dark" : "light"} theme`}
            >
              {theme === "light" ? <MoonIcon /> : <SunIcon />}
            </button>
          </div>
        </header>

        {notice && (
          <div className={`notice-banner ${notice.tone}`} role="status">
            <span>{notice.text}</span>
            <button
              type="button"
              className="btn"
              style={{ height: 22, padding: "0 8px", fontSize: 11 }}
              onClick={() => setNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        <SpotlightPalette
          entries={entries}
          now={now}
          jsonIndent={jsonIndent}
          onCopy={handleCopy}
          onTogglePin={handleTogglePin}
          onDelete={handleDelete}
          onUpdateContent={handleUpdateContent}
          onPurgeExpired={handlePurgeExpired}
        />

        <PluginsDrawer
          open={pluginsOpen}
          plugins={plugins}
          onClose={() => setPluginsOpen(false)}
          onTogglePlugin={handleTogglePlugin}
          onImportTemplates={handleImportTemplates}
        />

        <QuickAddModal
          open={addModalOpen}
          onClose={() => setAddModalOpen(false)}
          onSubmit={handleAddClip}
        />
      </main>
    </div>
  );
}
