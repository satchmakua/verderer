"""L5 — LLM-assisted change summaries (DESIGN §6.2, M6): for reviewers only.

A plain-language draft of *what changed and whether it plausibly alters meaning*, to help
a human reviewer triage an L3-surfaced rewrite faster. It is a drafting aid and **never an
authority**: the summary is written to a review sidecar (`verderer-data/review/`), clearly
labelled best-effort, and is **never** placed in a ledger leaf — the trust core neither
sees nor attests it. The summarizer is injected behind the :class:`Summarizer` port so
tests need no API and no network; the default calls Claude (an optional `triage` extra).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol

from .models import DiffType
from .pipeline import Verderer

REVIEW_SCHEMA = "verderer.review/v1"
DISCLAIMER = (
    "Best-effort LLM draft for a human reviewer. Not attested, not in the ledger, "
    "never a verified fact about the source. See DESIGN 4.2 / 6.2."
)

_SYSTEM = (
    "You help a human reviewer triage changes to U.S. government environmental web pages. "
    "Given the BEFORE and AFTER of a passage, write 2-4 plain sentences: what changed, and "
    "whether it plausibly alters the meaning or policy (e.g. a commitment weakened, a "
    "requirement softened, a scope narrowed). Be factual and specific; quote short phrases. "
    "Do not speculate about motive. You are a drafting aid, not an authority."
)


class Summarizer(Protocol):
    """The summarizing port: drafts a plain-language reading of a change. Injectable."""
    def __call__(self, before: str, after: str, *, context: str = "") -> str:
        """Draft a summary of a change.

        Args:
            before: The passage before.
            after: The passage after.
            context: What the page is, for the summarizer.

        Returns:
            The summary.
        """
        ...


def claude_summarizer(
    model: str = "claude-sonnet-5-5", *, effort: str = "low", client: Any = None
) -> Summarizer:
    """Build the default :class:`Summarizer`: a single Claude Messages call.

    Needs the optional `triage` extra (`anthropic`). A live call is billable and hits the
    network.

    Args:
        model: The Claude model.
        effort: The effort level to request.
        client: An Anthropic client; injectable for testing. By default a live
            `anthropic.Anthropic()` is built lazily (it resolves credentials from the
            environment or an `ant auth login` profile).

    Returns:
        The summarizer.
    """

    def summarize(before: str, after: str, *, context: str = "") -> str:
        api = client
        if api is None:
            import anthropic  # lazy: optional dep

            api = anthropic.Anthropic()
        user = (
            (f"Context: {context}\n\n" if context else "")
            + f"BEFORE:\n{before}\n\nAFTER:\n{after}\n\n"
            + "Summarize the change for a reviewer."
        )
        message = api.messages.create(
            model=model,
            max_tokens=1024,
            # A short drafting summary: low effort keeps it quick and cheap.
            output_config={"effort": effort},
            system=_SYSTEM,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(block.text for block in message.content if block.type == "text").strip()

    return summarize


def _latest_reworded_event(verderer: Verderer, target_id: str) -> dict[str, Any] | None:
    """Find a target's most recent L3 rewrite: the thing a reviewer most wants explained.

    Args:
        verderer: The watchdog.
        target_id: The target.

    Returns:
        The latest `ContentEdit` carrying before/after passages, or None.
    """
    latest: dict[str, Any] | None = None
    for row in verderer.timeline():
        if (
            row.get("schema") == "verderer.diff/v1"
            and row.get("target_id") == target_id
            and row.get("diff_type") == str(DiffType.ContentEdit)
            and "to" in row.get("evidence", {})
        ):
            latest = row
    return latest


def _review_dir(verderer: Verderer) -> Path:
    return verderer.data_dir / "review"


def summarize_event(verderer: Verderer, target_id: str, summarizer: Summarizer) -> dict[str, Any] | None:
    """Draft a reviewer summary for a target's latest L3 rewrite and save it to the review sidecar.

    The sidecar lives outside the ledger by design: re-running re-drafts it, and nothing here
    is ever attested.

    Args:
        verderer: The watchdog.
        target_id: The target.
        summarizer: The summarizer.

    Returns:
        The review record, or None if there is nothing to explain.
    """
    event = _latest_reworded_event(verderer, target_id)
    if event is None:
        return None
    evidence = event["evidence"]
    before, after = evidence.get("from", ""), evidence.get("to", "")
    summary = summarizer(before, after, context=f"target {target_id}")
    review = {
        "schema": REVIEW_SCHEMA,
        "target_id": target_id,
        "to_observation_hash": event.get("to_observation_hash"),
        "detected_at": event.get("detected_at"),
        "before": before,
        "after": after,
        "summary": summary,
        "disclaimer": DISCLAIMER,
    }
    review_dir = _review_dir(verderer)
    review_dir.mkdir(parents=True, exist_ok=True)
    key = f"{event.get('to_observation_hash', 'unknown')[:18]}.json"
    (review_dir / key).write_text(json.dumps(review, indent=2), encoding="utf-8")
    return review
