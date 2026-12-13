"""Assessment orchestration: discovery, isolated plugin execution, persistence, diffing."""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from sentinelforge.config import VERSION, Settings
from sentinelforge.core.errors import (
    AuthorizationError,
    BudgetExceeded,
    SentinelForgeError,
    TargetUnreachable,
)
from sentinelforge.core.logging import get_logger, set_log_context
from sentinelforge.core.redaction import redact_text
from sentinelforge.core.scope import ScopeDescriptor, ScopeGuard
from sentinelforge.db.models import (
    Assessment,
    AssessmentDiff,
    Endpoint,
    Finding,
    FindingOccurrence,
    PluginRun,
    Target,
    utcnow,
)
from sentinelforge.db.session import session_scope
from sentinelforge.domain import AssessmentStatus, PluginRunStatus
from sentinelforge.engine.discovery import Discovery, DiscoveryResult
from sentinelforge.engine.findings import (
    normalize_observations,
    resolve_missing_findings,
    summarise_findings,
    upsert_findings,
)
from sentinelforge.engine.http_client import Budget, ScopedHttpClient
from sentinelforge.engine.plugins.base import (
    Observation,
    PluginOutput,
    PluginSkipped,
    ScanContext,
    TargetView,
)
from sentinelforge.engine.plugins.registry import PluginRegistry
from sentinelforge.engine.regression import compute_diff, select_baseline

log = get_logger("runner")


class AssessmentRunner:
    def __init__(self, registry: PluginRegistry, settings: Settings) -> None:
        self.registry = registry
        self.settings = settings

    async def execute(self, assessment_id: str) -> None:
        set_log_context(assessment_id=assessment_id, component="assessment")
        client: ScopedHttpClient | None = None
        started_monotonic = time.monotonic()
        try:
            loaded = await self._begin(assessment_id)
            if loaded is None:
                return
            target_view, plugin_ids = loaded
            async with asyncio.timeout(self.settings.assessment_timeout_seconds):
                descriptor = await self._descriptor(assessment_id)
                guard = ScopeGuard(descriptor, self.settings)
                budget = Budget(self.settings.max_requests_per_assessment)
                client = ScopedHttpClient(
                    guard,
                    self.settings,
                    budget=budget,
                    verify_tls=not descriptor.allow_insecure_tls,
                )
                await self._stage(assessment_id, "discovery")
                discovery = await Discovery(guard, client, self.settings).run()
                await self._persist_endpoints(assessment_id, discovery)
                await self._stage(
                    assessment_id,
                    "plugins",
                    pages=len(discovery.pages),
                    endpoints=len(discovery.endpoints),
                )
                ctx = ScanContext(
                    target=target_view,
                    guard=guard,
                    http=client,
                    discovery=discovery,
                    settings=self.settings,
                    assessment_id=assessment_id,
                    profile=await self._profile(assessment_id),
                )
                observations = await self._run_plugins(assessment_id, plugin_ids, ctx)
                await self._complete(
                    assessment_id,
                    discovery,
                    observations,
                    requests=budget.used,
                    duration_ms=round((time.monotonic() - started_monotonic) * 1000, 1),
                )
        except TimeoutError:
            await self._fail(assessment_id, "Assessment exceeded the configured time limit.")
        except asyncio.CancelledError:
            await asyncio.shield(
                self._fail(assessment_id, "Assessment stopped by operator.", cancelled=True)
            )
        except (AuthorizationError, TargetUnreachable, SentinelForgeError) as exc:
            await self._fail(assessment_id, redact_text(str(exc), limit=2000))
        except Exception as exc:  # pragma: no cover - unexpected engine faults
            log.exception("assessment_crashed")
            await self._fail(
                assessment_id,
                redact_text(f"Assessment failed: {exc.__class__.__name__}: {exc}", limit=2000),
            )
        finally:
            if client is not None:
                await client.aclose()
            log.info(
                "assessment_finished",
                extra={"duration_ms": round((time.monotonic() - started_monotonic) * 1000, 1)},
            )

    # ------------------------------------------------------------------ phases
    async def _begin(self, assessment_id: str) -> tuple[TargetView, list[str]] | None:
        async with session_scope() as session:
            assessment = await session.get(Assessment, assessment_id)
            if assessment is None or assessment.status not in {
                AssessmentStatus.QUEUED.value,
                AssessmentStatus.RUNNING.value,
            }:
                return None
            target = await session.get(Target, assessment.target_id)
            if target is None:
                raise TargetUnreachable("Target no longer exists")
            if not target.is_active:
                raise TargetUnreachable("Target is disabled")
            assessment.status = AssessmentStatus.RUNNING.value
            assessment.started_at = assessment.started_at or utcnow()
            assessment.error = None
            assessment.summary = {"stage": "starting"}
            plugin_ids = list(assessment.plugin_ids or self.registry.ids())
            target_view = TargetView(
                id=target.id,
                name=target.name,
                base_url=target.base_url,
                host=target.host,
                kind=target.kind,
                authorization_reference=target.authorization_reference,
            )
            return target_view, plugin_ids

    async def _descriptor(self, assessment_id: str) -> ScopeDescriptor:
        async with session_scope() as session:
            assessment = await session.get(Assessment, assessment_id)
            assert assessment is not None
            target = await session.get(Target, assessment.target_id)
            assert target is not None
            return ScopeDescriptor.from_target(target)

    async def _profile(self, assessment_id: str) -> str:
        async with session_scope() as session:
            assessment = await session.get(Assessment, assessment_id)
            return assessment.profile if assessment else "standard"

    async def _stage(self, assessment_id: str, stage: str, **extra: Any) -> None:
        async with session_scope() as session:
            assessment = await session.get(Assessment, assessment_id)
            if assessment is None:
                return
            assessment.summary = {"stage": stage, **extra}

    async def _persist_endpoints(self, assessment_id: str, discovery: DiscoveryResult) -> None:
        async with session_scope() as session:
            existing = set(
                (
                    await session.execute(
                        select(Endpoint.url).where(Endpoint.assessment_id == assessment_id)
                    )
                ).scalars()
            )
            for record in discovery.endpoints:
                if record.url in existing:
                    continue
                existing.add(record.url)
                session.add(
                    Endpoint(
                        assessment_id=assessment_id,
                        url=record.url[:2048],
                        path=record.path[:1024],
                        method=record.method,
                        status_code=record.status_code,
                        content_type=record.content_type,
                        content_length=record.content_length,
                        server=_server_of(discovery, record.url),
                        title=record.title,
                        technologies=discovery.technologies,
                        depth=record.depth,
                        discovered_from=record.discovered_from[:2048] or None,
                    )
                )

    async def _run_plugins(
        self, assessment_id: str, plugin_ids: list[str], ctx: ScanContext
    ) -> list[tuple[str, Observation]]:
        plugins = self.registry.select(plugin_ids)
        runs: dict[str, str] = {}
        async with session_scope() as session:
            for plugin in plugins:
                run = PluginRun(
                    assessment_id=assessment_id,
                    plugin_id=plugin.metadata.id,
                    plugin_version=plugin.metadata.version,
                    status=PluginRunStatus.SKIPPED.value,
                )
                session.add(run)
                await session.flush()
                runs[plugin.metadata.id] = run.id

        all_items: list[tuple[str, Observation]] = []
        seen_fingerprints: set[str] = set()

        for plugin in plugins:
            run_id = runs[plugin.metadata.id]
            started = time.monotonic()
            used_before = ctx.http.budget.used
            status = PluginRunStatus.SUCCESS
            error: str | None = None
            notes: list[str] = []
            output = PluginOutput()
            await self._update_run(run_id, status="pending", start=True)
            try:
                plugin.validate(ctx)
                output = await asyncio.wait_for(
                    plugin.run(ctx), timeout=self.settings.plugin_timeout_seconds
                )
                if not isinstance(output, PluginOutput):
                    raise TypeError("plugin returned an unexpected result type")
                normalized = normalize_observations(
                    output.observations, target=ctx.target, plugin_id=plugin.metadata.id
                )
                for fingerprint, observation in normalized:
                    if fingerprint in seen_fingerprints:
                        continue
                    seen_fingerprints.add(fingerprint)
                    all_items.append((fingerprint, observation))
                notes = [redact_text(note, limit=500) for note in output.notes][:20]
            except PluginSkipped as exc:
                status = PluginRunStatus.SKIPPED
                notes.append(redact_text(str(exc), limit=500))
            except TimeoutError:
                status = PluginRunStatus.TIMED_OUT
                error = f"Plugin exceeded its {self.settings.plugin_timeout_seconds:g}s time limit."
            except BudgetExceeded as exc:
                status = PluginRunStatus.FAILED
                error = redact_text(str(exc), limit=1000)
            except Exception as exc:
                status = PluginRunStatus.FAILED
                error = redact_text(f"{exc.__class__.__name__}: {exc}", limit=1000)
                log.exception("plugin_failed", extra={"plugin": plugin.metadata.id})
            await self._update_run(
                run_id,
                status=status.value,
                error=error,
                notes=notes,
                findings_count=sum(
                    1
                    for fingerprint, item in all_items
                    if item.metadata.get("plugin_id") == plugin.metadata.id
                ),
                requests_count=ctx.http.budget.used - used_before,
                duration_ms=round((time.monotonic() - started) * 1000, 1),
            )
        return all_items

    async def _update_run(
        self,
        run_id: str,
        *,
        status: str,
        start: bool = False,
        error: str | None = None,
        notes: list[str] | None = None,
        findings_count: int = 0,
        requests_count: int = 0,
        duration_ms: float | None = None,
    ) -> None:
        async with session_scope() as session:
            run = await session.get(PluginRun, run_id)
            if run is None:
                return
            run.status = status
            run.error = error
            if notes is not None:
                run.notes = notes
            run.findings_count = findings_count
            run.requests_count = requests_count
            run.duration_ms = duration_ms
            if start:
                run.started_at = utcnow()
            if status != "pending":
                run.finished_at = utcnow()

    async def _complete(
        self,
        assessment_id: str,
        discovery: DiscoveryResult,
        items: list[tuple[str, Observation]],
        *,
        requests: int,
        duration_ms: float,
    ) -> None:
        async with session_scope() as session:
            assessment = await session.get(Assessment, assessment_id)
            if assessment is None:
                return
            target = await session.get(Target, assessment.target_id)
            if target is None:
                return
            await upsert_findings(session, assessment, target, items)
            observed = {fingerprint for fingerprint, _ in items}
            await resolve_missing_findings(session, assessment, target.id, observed)

            rows = (
                await session.execute(
                    select(Finding)
                    .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
                    .where(FindingOccurrence.assessment_id == assessment_id)
                )
            ).scalars()
            current_findings = list(rows)
            summary = summarise_findings(current_findings)
            summary.update(
                {
                    "stage": "completed",
                    "pages": len(discovery.pages),
                    "endpoints": len(discovery.endpoints),
                    "technologies": discovery.technologies,
                    "requests": requests,
                    "duration_ms": duration_ms,
                    "plugins": len(assessment.plugin_ids or self.registry.ids()),
                    "engine_version": VERSION,
                }
            )
            assessment.summary = summary
            assessment.request_count = requests
            assessment.finding_count = len(current_findings)
            assessment.status = AssessmentStatus.COMPLETED.value
            assessment.finished_at = utcnow()

            baseline = await select_baseline(session, assessment)
            diff_summary = await compute_diff(session, assessment, baseline)
            existing = (
                (
                    await session.execute(
                        select(AssessmentDiff).where(AssessmentDiff.assessment_id == assessment_id)
                    )
                )
                .scalars()
                .first()
            )
            if existing is not None:
                await session.delete(existing)
                await session.flush()
            if baseline is not None:
                assessment.baseline_id = baseline.id
            session.add(
                AssessmentDiff(
                    assessment_id=assessment_id,
                    baseline_id=baseline.id if baseline else "",
                    summary=diff_summary,
                )
            )
            await session.flush()

    async def _fail(self, assessment_id: str, message: str, *, cancelled: bool = False) -> None:
        try:
            async with session_scope() as session:
                assessment = await session.get(Assessment, assessment_id)
                if assessment is None:
                    return
                if assessment.status in {
                    AssessmentStatus.COMPLETED.value,
                    AssessmentStatus.CANCELLED.value,
                }:
                    return
                assessment.status = (
                    AssessmentStatus.CANCELLED.value if cancelled else AssessmentStatus.FAILED.value
                )
                assessment.error = message
                assessment.finished_at = utcnow()
                if not assessment.summary or "stage" not in assessment.summary:
                    assessment.summary = {}
                assessment.summary = {
                    **assessment.summary,
                    "stage": assessment.status,
                }
                pending = (
                    await session.execute(
                        select(PluginRun).where(
                            PluginRun.assessment_id == assessment_id,
                            PluginRun.status == PluginRunStatus.SKIPPED.value,
                        )
                    )
                ).scalars()
                for run in pending:
                    if run.started_at is None:
                        run.error = "assessment ended before this plugin ran"
        except Exception:  # pragma: no cover - best effort on shutdown
            log.exception("assessment_failure_persist_failed")


def _server_of(discovery: DiscoveryResult, url: str) -> str | None:
    for page in discovery.pages:
        if page.url == url:
            return page.header("server")
    return None


class TaskManager:
    """Owns background assessment tasks for one API process."""

    def __init__(self, runner: AssessmentRunner) -> None:
        self.runner = runner
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def start(self, assessment_id: str) -> bool:
        if assessment_id in self._tasks and not self._tasks[assessment_id].done():
            return False
        task = asyncio.create_task(
            self.runner.execute(assessment_id), name=f"assessment-{assessment_id}"
        )
        self._tasks[assessment_id] = task

        def _cleanup(_task: asyncio.Task[None]) -> None:
            self._tasks.pop(assessment_id, None)

        task.add_done_callback(_cleanup)
        return True

    def stop(self, assessment_id: str) -> bool:
        task = self._tasks.get(assessment_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    def is_running(self, assessment_id: str) -> bool:
        task = self._tasks.get(assessment_id)
        return task is not None and not task.done()

    @property
    def active_count(self) -> int:
        return sum(1 for task in self._tasks.values() if not task.done())

    async def shutdown(self) -> None:
        for task in list(self._tasks.values()):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        self._tasks.clear()


async def recover_interrupted_assessments() -> int:
    """Mark assessments left running by a previous process as failed."""
    async with session_scope() as session:
        rows = (
            await session.execute(
                select(Assessment).where(
                    Assessment.status.in_(
                        [AssessmentStatus.QUEUED.value, AssessmentStatus.RUNNING.value]
                    )
                )
            )
        ).scalars()
        count = 0
        now = datetime.now(UTC)
        for assessment in rows:
            assessment.status = AssessmentStatus.FAILED.value
            assessment.finished_at = now
            assessment.error = "Assessment was interrupted by an application restart."
            count += 1
        return count
