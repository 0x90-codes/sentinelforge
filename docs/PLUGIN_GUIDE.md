# Plugin guide

A plugin turns bounded, in-scope HTTP observations into normalized findings. Plugins never
talk to the database, never write reports, and cannot bypass the shared scope guard or
request budget.

## Contract

Subclass `Plugin`, declare `metadata`, and implement `run(ctx)`:

```python
from __future__ import annotations

from sentinelforge.domain import Confidence, Severity, Verification
from sentinelforge.engine.plugins.base import (
    Observation,
    Plugin,
    PluginMetadata,
    PluginOutput,
    PluginSkipped,
    ScanContext,
)


class XRobotsTagPlugin(Plugin):
    metadata = PluginMetadata(
        id="x_robots_tag",
        name="X-Robots-Tag review",
        version="1.0.0",
        description="Flags pages that opt out of indexing on production hosts.",
        category="disclosure",
        author="Example",
        requires=("pages",),
        safe_methods=("GET",),
        documentation="docs/PLUGIN_GUIDE.md",
        order=120,
    )

    def validate(self, ctx: ScanContext) -> None:
        super().validate(ctx)
        if not ctx.pages:
            raise PluginSkipped("no pages discovered")

    async def run(self, ctx: ScanContext) -> PluginOutput:
        output = PluginOutput()
        for page in ctx.pages[:5]:
            headers = dict(page.headers)
            value = headers.get("x-robots-tag")
            if not value:
                continue
            output.observations.append(
                Observation(
                    key="x_robots_tag_present",
                    title="X-Robots-Tag disables indexing",
                    category="disclosure",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    verification=Verification.INFORMATIONAL,
                    description=(
                        "The response sets X-Robots-Tag. Confirm this is intentional for the "
                        "environment; accidental noindex directives hide content from search."
                    ),
                    endpoint=page.url,
                    evidence={"header": value},
                    reproduction=f"curl -sS -D - -o /dev/null {page.url}",
                    remediation="Remove the header where indexing is expected.",
                    dedupe_discriminator="x-robots-tag",
                )
            )
        return output
```

## Observation fields

| Field | Required | Notes |
| --- | --- | --- |
| `key` | yes | Stable lowercase slug (`^[a-z0-9][a-z0-9._-]{2,120}$`). It is part of the fingerprint, so do not change it casually. |
| `title` | yes | Short human-readable title. |
| `category` | yes | Grouping label used by the dashboard (`headers`, `session`, `cors`, `transport`, `dependencies`, …). |
| `severity` | yes | `Severity.CRITICAL/HIGH/MEDIUM/LOW/INFO`. |
| `confidence` | yes | `Confidence.HIGH/MEDIUM/LOW`. |
| `verification` | yes | `confirmed` (directly observed, deterministic), `potential` (heuristic), `informational` (hardening/context). |
| `description` | yes | What was observed and why it matters. |
| `endpoint` | yes | Absolute `http(s)` URL that produced the observation. |
| `evidence` | yes | JSON-serializable, **redacted** facts. Never store cookies or authorization values. |
| `reproduction` | yes | A safe `GET`/`HEAD` command the operator can run. |
| `remediation` | yes | Concrete guidance. |
| `references` | no | Up to 20 URLs (trimmed by the constructor). |
| `dedupe_discriminator` | no | Distinguishes multiple valid findings from the same key (for example a cookie name). |
| `asset` | no | Defaults to the target host. |
| `metadata` | no | Non-rendered context for future use. |

`Observation` validates the enum values, key shape and endpoint, so a malformed observation
fails inside the plugin and is reported as a plugin failure instead of corrupting the run.

## ScanContext

| Attribute | Description |
| --- | --- |
| `ctx.target` | `TargetView` (`id`, `name`, `base_url`, `host`, `kind`, `authorization_reference`). |
| `ctx.guard` | The scope guard; already pinned for this assessment. |
| `ctx.http` | Budgeted HTTP client. Prefer `ctx.get(...)`. |
| `ctx.discovery` | `DiscoveryResult` with discovered pages, endpoints, technologies and errors. |
| `ctx.pages` | Convenience alias for discovered pages. |
| `ctx.html_pages()` | Up to ten HTML pages. |
| `ctx.settings` | Resolved settings, including limits. |
| `ctx.assessment_id` / `ctx.profile` | Run identity. |
| `ctx.get(url, headers=..., allow_redirects=False, max_bytes=...)` | Scoped request helper. |

Discovery has already fetched the base page and bounded same-host links. Plugins should
reuse `ctx.pages` when possible instead of issuing redundant requests.

## Rules

1. **Read-only.** Only `GET`/`HEAD`; never send credentials or payloads that change state.
2. **Stay in scope.** Use `ctx.get`; never construct a raw `httpx` client.
3. **Redact.** Remove cookies, authorization values, tokens and personal data from
   evidence. Use `sentinelforge.core.redaction` helpers if you capture raw text.
4. **Bound your work.** Respect `ctx.settings` and assume the request budget is finite.
   Analyze a representative subset of pages rather than everything.
5. **Be precise about verification.** If you infer a weakness from a pattern rather than a
   deterministic response, mark the observation `potential`.
6. **Stable keys.** Fingerprints are derived from plugin id + host + endpoint + key +
   discriminator. Changing a key creates a new finding and resolves the old one.
7. **Fail soft.** Raise `PluginSkipped` for expected preconditions (no TLS target, no
   manifests). Any other exception is recorded as a failed plugin run without aborting the
   assessment.

## Registration

Built-ins are hard-coded in `build_default_registry()`. Third-party plugins can expose an
entry point in the `sentinelforge.plugins` group:

```toml
[project.entry-points."sentinelforge.plugins"]
x_robots_tag = "my_package.plugins:XRobotsTagPlugin"
```

The loader accepts a class or a zero-argument callable returning a `Plugin` instance.
Duplicate ids fail registration and are logged. The API's `plugin_ids` field selects a
subset; unknown ids are rejected with a 422.

## Testing

Unit-test observations without a network:

```python
def test_plugin_flags_header():
    plugin = XRobotsTagPlugin()
    page = PageRecord(...)  # build a minimal page fixture
    ctx = ScanContext(
        target=TargetView(id="t", name="lab", base_url="http://127.0.0.1:9099/",
                          host="127.0.0.1", kind="local"),
        guard=...,
        http=...,
        discovery=DiscoveryResult(pages=[page]),
        settings=..., assessment_id="a",
    )
    output = asyncio.run(plugin.run(ctx))
    assert output.observations[0].key == "x_robots_tag_present"
```

The repository's end-to-end test (`tests/test_integration.py`) runs every built-in plugin
against the deliberately vulnerable lab app, which is the best template for validating a
new plugin's behavior and fingerprint stability.

## Checklist before shipping a plugin

- [ ] Metadata id/version are valid; safe methods are only GET/HEAD.
- [ ] Every observation has a stable key, absolute endpoint and redacted evidence.
- [ ] Reproduction is a safe command; remediation is actionable.
- [ ] Requests go through `ctx.get` and stay within the budget.
- [ ] `PluginSkipped` used for expected inapplicability.
- [ ] Unit tests cover positive and negative paths.
- [ ] End-to-end run against `demo/vulnerable_app.py` produces the intended findings.
