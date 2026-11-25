import type { PluginManifest } from "../lib/types";
import { CloseIcon } from "./Icons";

interface PluginsDrawerProps {
  open: boolean;
  plugins: PluginManifest[];
  onClose: () => void;
  onTogglePlugin: (id: string) => void;
  onImportTemplates: () => void;
}

export function PluginsDrawer({
  open,
  plugins,
  onClose,
  onTogglePlugin,
  onImportTemplates,
}: PluginsDrawerProps) {
  if (!open) return null;

  const activeCount = plugins.filter((p) => p.enabled).length;

  return (
    <div
      className="drawer-backdrop"
      role="dialog"
      aria-label="ClipCrypt Plugins"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="drawer-panel">
        <div className="drawer-header">
          <div>
            <div className="brand-title">Plugins</div>
            <div className="plugin-id">
              {activeCount} of {plugins.length} active · schema verified
            </div>
          </div>
          <button
            type="button"
            className="btn btn-icon"
            onClick={onClose}
            aria-label="Close plugins drawer"
          >
            <CloseIcon />
          </button>
        </div>

        <div className="drawer-body">
          {plugins.map((plugin) => (
            <div key={plugin.id} className="plugin-card">
              <div className="plugin-card-top">
                <div>
                  <div className="plugin-name">{plugin.name}</div>
                  <div className="plugin-id">
                    {plugin.id} · v{plugin.version}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={plugin.enabled}
                  aria-label={`Toggle ${plugin.name}`}
                  className={`switch ${plugin.enabled ? "on" : ""}`}
                  onClick={() => onTogglePlugin(plugin.id)}
                >
                  <span className="switch-thumb" />
                </button>
              </div>

              <p className="plugin-desc">{plugin.description}</p>

              <div className="clip-meta">
                <span className="badge badge-accent">{plugin.category}</span>
                {plugin.hooks.map((hook) => (
                  <span key={hook} className="badge">
                    {hook}
                  </span>
                ))}
                <span className="badge badge-pass">valid</span>
              </div>

              {plugin.id === "code-snippet-templates" && plugin.enabled && (
                <div>
                  <button
                    type="button"
                    className="btn"
                    onClick={onImportTemplates}
                  >
                    Pin Starter Snippet Templates
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      </aside>
    </div>
  );
}
