import { useState } from "react";
import { CloseIcon } from "./Icons";

interface QuickAddModalProps {
  open: boolean;
  onClose: () => void;
  onSubmit: (payload: {
    content: string;
    sourceApp: string;
    pin: boolean;
    snippetTitle: string;
  }) => void;
}

const SOURCE_APPS = [
  "VSCode",
  "Terminal",
  "Browser",
  "Mail",
  "1Password",
  "Bitwarden",
  "KeePassXC",
  "vault-zero",
];

export function QuickAddModal({
  open,
  onClose,
  onSubmit,
}: QuickAddModalProps) {
  const [content, setContent] = useState("");
  const [sourceApp, setSourceApp] = useState("VSCode");
  const [pin, setPin] = useState(false);
  const [snippetTitle, setSnippetTitle] = useState("");

  if (!open) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) return;
    onSubmit({
      content,
      sourceApp,
      pin,
      snippetTitle: snippetTitle.trim(),
    });
    setContent("");
    setSnippetTitle("");
    setPin(false);
    onClose();
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-label="Capture Clipboard Entry"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <form className="modal-card" onSubmit={handleSubmit}>
        <div className="drawer-header">
          <div>
            <div className="brand-title">Capture Clip</div>
            <div className="plugin-id">
              Passes through Sensitive-Clip Auto-Shield and URL Tracker Stripper
            </div>
          </div>
          <button
            type="button"
            className="btn btn-icon"
            onClick={onClose}
            aria-label="Close modal"
          >
            <CloseIcon />
          </button>
        </div>

        <div className="modal-body">
          <label className="field-label">
            Clipboard Content
            <textarea
              className="field-textarea"
              placeholder="Paste text, code, JSON, a URL with utm_* params, or a test secret..."
              value={content}
              onChange={(e) => setContent(e.target.value)}
              autoFocus
            />
          </label>

          <label className="field-label">
            Source Application
            <select
              className="field-select"
              value={sourceApp}
              onChange={(e) => setSourceApp(e.target.value)}
            >
              {SOURCE_APPS.map((app) => (
                <option key={app} value={app}>
                  {app}
                </option>
              ))}
            </select>
          </label>

          <label className="field-label">
            Snippet Title (Optional)
            <input
              className="field-input"
              type="text"
              placeholder="e.g. Production Health Check"
              value={snippetTitle}
              onChange={(e) => setSnippetTitle(e.target.value)}
            />
          </label>

          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12,
              color: "var(--text-secondary)",
            }}
          >
            <input
              type="checkbox"
              checked={pin}
              onChange={(e) => setPin(e.target.checked)}
            />
            Pin to Snippets (ignored automatically if marked ephemeral sensitive)
          </label>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary">
            Store Encrypted
          </button>
        </div>
      </form>
    </div>
  );
}
