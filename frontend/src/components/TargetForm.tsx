import { useEffect, useState } from "react";
import type { Target } from "../api/types";
import { api, type TargetInput } from "../api/client";

interface Props {
  target: Target | null;
  onSaved: (target: Target) => void;
  onClose: () => void;
}

const EMPTY = {
  name: "",
  base_url: "",
  kind: "local",
  allowed_hosts: "",
  authorization_reference: "",
  authorized_by: "",
  authorization_note: "",
  authorization_confirmed: false,
  allow_insecure_tls: false,
};

export default function TargetForm({ target, onSaved, onClose }: Props) {
  const [form, setForm] = useState({ ...EMPTY });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (target) {
      setForm({
        name: target.name,
        base_url: target.base_url,
        kind: target.kind,
        allowed_hosts: target.allowed_hosts.join(", "),
        authorization_reference: target.authorization_reference ?? "",
        authorized_by: target.authorized_by ?? "",
        authorization_note: target.authorization_note ?? "",
        authorization_confirmed: target.authorization_confirmed,
        allow_insecure_tls: target.allow_insecure_tls,
      });
    } else {
      setForm({ ...EMPTY });
    }
    setError(null);
  }, [target]);

  const external = form.kind === "external";

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError(null);
    const payload: TargetInput = {
      name: form.name.trim(),
      base_url: form.base_url.trim(),
      kind: form.kind,
      allowed_hosts: form.allowed_hosts
        .split(",")
        .map((value) => value.trim())
        .filter(Boolean),
      authorization_reference: form.authorization_reference.trim() || null,
      authorized_by: form.authorized_by.trim() || null,
      authorization_note: form.authorization_note.trim() || null,
      authorization_confirmed: form.authorization_confirmed,
      allow_insecure_tls: form.allow_insecure_tls && !external,
    };
    try {
      const saved = target
        ? await api.targets.update(target.id, payload)
        : await api.targets.create(payload);
      onSaved(saved);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save target");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-ink-950/70 backdrop-blur-sm" onClick={onClose}>
      <form
        className="h-full w-full max-w-lg overflow-y-auto border-l border-line bg-ink-900 p-6 shadow-2xl"
        onClick={(event) => event.stopPropagation()}
        onSubmit={submit}
      >
        <div className="flex items-start justify-between">
          <div>
            <div className="label">{target ? "Edit target" : "Register target"}</div>
            <h2 className="mt-1 text-xl font-semibold text-white">{target?.name ?? "New target"}</h2>
          </div>
          <button type="button" className="btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="mt-6 space-y-4">
          <div>
            <label className="label mb-1.5 block" htmlFor="name">Name</label>
            <input
              id="name"
              className="field"
              value={form.name}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              placeholder="Internal lab"
              required
              maxLength={120}
            />
          </div>

          <div>
            <label className="label mb-1.5 block" htmlFor="base_url">Base URL</label>
            <input
              id="base_url"
              className="field font-mono text-xs"
              value={form.base_url}
              onChange={(event) => setForm({ ...form, base_url: event.target.value })}
              placeholder="http://127.0.0.1:9099"
              required
              disabled={Boolean(target)}
            />
            <p className="mt-1 text-[11px] text-slate-500">
              Scheme, host and path only. Credentials, queries and fragments are rejected.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label mb-1.5 block" htmlFor="kind">Target kind</label>
              <select
                id="kind"
                className="field"
                value={form.kind}
                onChange={(event) => setForm({ ...form, kind: event.target.value })}
                disabled={Boolean(target)}
              >
                <option value="local">Local (loopback)</option>
                <option value="private">Private network</option>
                <option value="external">External (authorized)</option>
              </select>
            </div>
            <div>
              <label className="label mb-1.5 block" htmlFor="hosts">Additional hosts</label>
              <input
                id="hosts"
                className="field font-mono text-xs"
                value={form.allowed_hosts}
                onChange={(event) => setForm({ ...form, allowed_hosts: event.target.value })}
                placeholder="*.example.test"
              />
            </div>
          </div>

          <div className="rounded-xl border border-line bg-ink-850/60 p-4">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-sm font-medium text-slate-200">Authorization</div>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  {external
                    ? "Required for public systems. Record the engagement reference and confirm consent."
                    : "Optional for lab targets. Stored as an audit record."}
                </p>
              </div>
              <span className={`badge ${form.authorization_confirmed ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300" : "border-line bg-ink-900 text-slate-400"}`}>
                {form.authorization_confirmed ? "confirmed" : "not confirmed"}
              </span>
            </div>
            <div className="mt-4 space-y-3">
              <input
                className="field"
                value={form.authorization_reference}
                onChange={(event) => setForm({ ...form, authorization_reference: event.target.value })}
                placeholder="Authorization / engagement reference"
                required={external}
                maxLength={512}
              />
              <input
                className="field"
                value={form.authorized_by}
                onChange={(event) => setForm({ ...form, authorized_by: event.target.value })}
                placeholder="Authorized by (name or team)"
                maxLength={200}
              />
              <textarea
                className="field min-h-[72px] resize-y"
                value={form.authorization_note}
                onChange={(event) => setForm({ ...form, authorization_note: event.target.value })}
                placeholder="Scope notes, restrictions, engagement window"
                maxLength={4000}
              />
              <label className="flex items-center gap-2 text-sm text-slate-300">
                <input
                  type="checkbox"
                  className="h-4 w-4 rounded border-line bg-ink-900 accent-accent"
                  checked={form.authorization_confirmed}
                  onChange={(event) => setForm({ ...form, authorization_confirmed: event.target.checked })}
                />
                I confirm written authorization covers this host and the configured scope
              </label>
            </div>
          </div>

          {!external ? (
            <label className="flex items-center gap-2 text-sm text-slate-300">
              <input
                type="checkbox"
                className="h-4 w-4 rounded border-line bg-ink-900 accent-accent"
                checked={form.allow_insecure_tls}
                onChange={(event) => setForm({ ...form, allow_insecure_tls: event.target.checked })}
              />
              Allow self-signed TLS certificates (lab targets only)
            </label>
          ) : null}

          {error ? (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-300">
              {error}
            </div>
          ) : null}
        </div>

        <div className="mt-6 flex items-center justify-end gap-2 border-t border-line pt-4">
          <button type="button" className="btn-ghost" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn-primary" disabled={saving}>
            {saving ? "Saving…" : target ? "Save changes" : "Register target"}
          </button>
        </div>
      </form>
    </div>
  );
}
