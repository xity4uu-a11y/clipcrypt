import { useEffect, useMemo, useRef, useState } from "react";
import {
  formatJsonPretty,
  searchEntries,
  stripTrackingParams,
} from "../lib/engine";
import type { ClipEntry, ClipTag } from "../lib/types";
import {
  ClockIcon,
  CopyIcon,
  LinkIcon,
  PinIcon,
  SearchIcon,
  ShieldIcon,
  TrashIcon,
} from "./Icons";

interface SpotlightPaletteProps {
  entries: ClipEntry[];
  now: number;
  jsonIndent: number;
  onCopy: (entry: ClipEntry) => void;
  onTogglePin: (id: string) => void;
  onDelete: (id: string) => void;
  onUpdateContent: (id: string, nextContent: string, stripped?: boolean) => void;
  onPurgeExpired: () => void;
}

const FILTER_TAGS: Array<{ value: ClipTag | "all"; label: string }> = [
  { value: "all", label: "All" },
  { value: "code", label: "Code" },
  { value: "url", label: "URL" },
  { value: "json", label: "JSON" },
  { value: "email", label: "Email" },
  { value: "text", label: "Text" },
];

export function SpotlightPalette({
  entries,
  now,
  jsonIndent,
  onCopy,
  onTogglePin,
  onDelete,
  onUpdateContent,
  onPurgeExpired,
}: SpotlightPaletteProps) {
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"history" | "pinned">("history");
  const [tagFilter, setTagFilter] = useState<ClipTag | "all">("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const searchRef = useRef<HTMLInputElement>(null);

  const hits = useMemo(
    () => searchEntries(entries, query, tagFilter, tab === "pinned", now),
    [entries, query, tagFilter, tab, now]
  );

  const selectedEntry = useMemo(() => {
    if (hits.length === 0) return null;
    const found = hits.find((h) => h.entry.id === selectedId);
    return found ? found.entry : hits[0].entry;
  }, [hits, selectedId]);

  const pinnedCount = useMemo(
    () => entries.filter((e) => e.pinned).length,
    [entries]
  );
  const ephemeralCount = useMemo(
    () => entries.filter((e) => e.ephemeral).length,
    [entries]
  );

  // Global Spotlight keyboard shortcut: Cmd/Ctrl+Shift+V or Cmd/Ctrl+K + list arrows.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const mod = event.metaKey || event.ctrlKey;
      if (
        (mod && event.shiftKey && event.key.toLowerCase() === "v") ||
        (mod && event.key.toLowerCase() === "k")
      ) {
        event.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
        return;
      }

      if (hits.length === 0) return;
      const activeEl = document.activeElement;
      const inTextarea = activeEl?.tagName === "TEXTAREA";
      if (inTextarea) return;

      const currentIdx = Math.max(
        0,
        hits.findIndex((h) => h.entry.id === selectedEntry?.id)
      );

      if (event.key === "ArrowDown") {
        event.preventDefault();
        const next = hits[(currentIdx + 1) % hits.length];
        setSelectedId(next.entry.id);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        const prev = hits[(currentIdx - 1 + hits.length) % hits.length];
        setSelectedId(prev.entry.id);
      } else if (event.key === "Enter" && activeEl === searchRef.current && selectedEntry) {
        event.preventDefault();
        onCopy(selectedEntry);
      } else if (event.key === "Escape" && query) {
        setQuery("");
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [hits, selectedEntry, onCopy, query]);

  const remainingSecs = (entry: ClipEntry): number | null => {
    if (!entry.expiresAt) return null;
    return Math.max(0, Math.ceil((entry.expiresAt - now) / 1000));
  };

  const canCleanUrl =
    selectedEntry && !selectedEntry.ephemeral
      ? stripTrackingParams(selectedEntry.content)
      : null;

  const canPrettyJson =
    selectedEntry &&
    !selectedEntry.ephemeral &&
    selectedEntry.tags.includes("json")
      ? formatJsonPretty(selectedEntry.content, jsonIndent)
      : null;

  const isRevealed = selectedEntry ? Boolean(revealedIds[selectedEntry.id]) : false;

  return (
    <>
      <div className="search-strip">
        <span className="search-icon">
          <SearchIcon />
        </span>
        <input
          ref={searchRef}
          type="text"
          className="search-input"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Fuzzy search encrypted history, tags, or snippets..."
          aria-label="Fuzzy search clipboard history"
        />
        <span className="kbd">Ctrl+Shift+V</span>
      </div>

      <div className="filter-bar">
        <div className="tab-group" role="tablist" aria-label="Clipboard views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "history"}
            className={`tab-btn ${tab === "history" ? "active" : ""}`}
            onClick={() => setTab("history")}
          >
            History ({entries.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "pinned"}
            className={`tab-btn ${tab === "pinned" ? "active" : ""}`}
            onClick={() => setTab("pinned")}
          >
            <PinIcon size={12} />
            Pinned Snippets ({pinnedCount})
          </button>
        </div>

        <div className="tag-group" aria-label="Tag filters">
          {FILTER_TAGS.map((tag) => (
            <button
              key={tag.value}
              type="button"
              className={`tag-pill ${tagFilter === tag.value ? "active" : ""}`}
              onClick={() => setTagFilter(tag.value)}
            >
              {tag.label}
            </button>
          ))}
        </div>
      </div>

      <div className="workspace-split">
        <div className="clip-list" role="listbox" aria-label="Clipboard entries">
          {hits.length === 0 ? (
            <div className="empty-state">
              <div>No matching clipboard entries.</div>
              <div>Try clearing your query or capturing a new clip.</div>
            </div>
          ) : (
            hits.map(({ entry }) => {
              const ttlLeft = remainingSecs(entry);
              const ttlPct =
                ttlLeft !== null && entry.ttlTotalSecs
                  ? Math.max(0, Math.min(100, (ttlLeft / entry.ttlTotalSecs) * 100))
                  : 0;
              const isSelected = selectedEntry?.id === entry.id;

              return (
                <button
                  key={entry.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`clip-row ${isSelected ? "selected" : ""}`}
                  onClick={() => setSelectedId(entry.id)}
                  onDoubleClick={() => onCopy(entry)}
                >
                  <div className="clip-row-header">
                    <span
                      className={`clip-title ${
                        entry.tags.includes("code") ||
                        entry.tags.includes("json") ||
                        entry.ephemeral
                          ? "mono"
                          : ""
                      }`}
                    >
                      {entry.snippetTitle ?? entry.preview}
                    </span>
                    {entry.pinned && (
                      <span className="badge badge-accent">Pinned</span>
                    )}
                  </div>

                  <div className="clip-meta">
                    {entry.ephemeral && ttlLeft !== null && (
                      <span className="badge badge-warn">
                        <ClockIcon size={11} />
                        {ttlLeft}s TTL
                      </span>
                    )}
                    {entry.trackerStripped && (
                      <span className="badge badge-pass">
                        <LinkIcon size={11} />
                        Cleaned
                      </span>
                    )}
                    {entry.tags.map((t) => (
                      <span key={t} className="badge">
                        {t}
                      </span>
                    ))}
                    {entry.sourceApp && (
                      <span className="badge">{entry.sourceApp}</span>
                    )}
                  </div>

                  {entry.ephemeral && (
                    <div className="ttl-track" aria-hidden="true">
                      <div className="ttl-fill" style={{ width: `${ttlPct}%` }} />
                    </div>
                  )}
                </button>
              );
            })
          )}
        </div>

        <section className="inspector" aria-label="Clip inspector">
          {!selectedEntry ? (
            <div className="empty-state">
              <div>Select an item to inspect or press Enter to copy.</div>
            </div>
          ) : (
            <>
              <div className="inspector-head">
                <div>
                  <h2 className="inspector-heading">
                    {selectedEntry.snippetTitle ??
                      (selectedEntry.ephemeral
                        ? "Masked Sensitive Clip"
                        : "Clipboard Entry")}
                  </h2>
                  <div className="inspector-sub">
                    <span>ID {selectedEntry.id.slice(0, 10)}</span>
                    <span>Copies: {selectedEntry.copyCount}</span>
                    {selectedEntry.sourceApp && (
                      <span>Source: {selectedEntry.sourceApp}</span>
                    )}
                    {selectedEntry.trackerStripped && (
                      <span className="badge badge-pass">Trackers Stripped</span>
                    )}
                  </div>
                </div>

                <div className="inspector-actions">
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => onCopy(selectedEntry)}
                  >
                    <CopyIcon />
                    Copy
                  </button>
                  {!selectedEntry.ephemeral && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => onTogglePin(selectedEntry.id)}
                    >
                      <PinIcon />
                      {selectedEntry.pinned ? "Unpin" : "Pin"}
                    </button>
                  )}
                  {canPrettyJson && canPrettyJson !== selectedEntry.content && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        onUpdateContent(selectedEntry.id, canPrettyJson)
                      }
                    >
                      Pretty JSON
                    </button>
                  )}
                  {canCleanUrl && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        onUpdateContent(selectedEntry.id, canCleanUrl, true)
                      }
                    >
                      <LinkIcon />
                      Strip Trackers
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => onDelete(selectedEntry.id)}
                    aria-label="Delete clip"
                  >
                    <TrashIcon />
                  </button>
                </div>
              </div>

              {selectedEntry.ephemeral ? (
                <div className="shield-box">
                  <div className="shield-box-title">
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                      <ShieldIcon />
                      Sensitive-Clip Auto-Shield Active
                    </span>
                    <span className="kbd">
                      {remainingSecs(selectedEntry) ?? 0}s remaining
                    </span>
                  </div>
                  <p>
                    Detected{" "}
                    <strong>{selectedEntry.sensitiveReasons.join(", ")}</strong>.
                    This clip is masked in history and will be zero-wiped automatically
                    when the TTL reaches zero.
                  </p>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        setRevealedIds((prev) => ({
                          ...prev,
                          [selectedEntry.id]: !prev[selectedEntry.id],
                        }))
                      }
                    >
                      {isRevealed ? "Hide Masked Value" : "Reveal Temporarily"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => onDelete(selectedEntry.id)}
                    >
                      Wipe Now
                    </button>
                  </div>
                </div>
              ) : null}

              <pre className="code-surface">
                {selectedEntry.ephemeral && !isRevealed
                  ? selectedEntry.preview
                  : selectedEntry.content}
              </pre>
            </>
          )}
        </section>
      </div>

      <footer className="statusbar">
        <span>
          Vault: Argon2id + AES-256-GCM AAD · {hits.length} visible · {ephemeralCount} ephemeral
        </span>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {ephemeralCount > 0 && (
            <button
              type="button"
              className="btn"
              style={{ height: 24, fontSize: 11 }}
              onClick={onPurgeExpired}
            >
              Sweep Expired
            </button>
          )}
          <span>Arrows to navigate · Enter to copy</span>
        </div>
      </footer>
    </>
  );
}
