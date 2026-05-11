"""Retry storm prevention — exponential backoff enforcer."""
from __future__ import annotations

import asyncio
import logging
from functools import wraps
from typing import Callable, Type

from agentwall.core.context import RunContext, get_current_context
from agentwall.core.event_bus import AgentWallEvent, EventType, get_bus

logger = logging.getLogger("agentwall.reliability.retry")


class RetryStormError(Exception):
    pass


def guarded_retry(
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    exceptions: tuple[Type[Exception], ...] = (Exception,),
):
    """
    Decorator that wraps an async callable with guarded retry logic.
    Tracks per-operation retry counts in the RunContext and raises
    RetryStormError if max_retries is breached.
    """
    def decorator(fn: Callable):
        @wraps(fn)
        async def wrapper(*args, **kwargs):
            ctx: RunContext | None = get_current_context()
            key = fn.__qualname__
            attempt = 0

            while True:
                try:
                    return await fn(*args, **kwargs)
                except exceptions as exc:
                    attempt += 1
                    if ctx:
                        ctx.retry_counts[key] = ctx.retry_counts.get(key, 0) + 1
                        total = ctx.retry_counts[key]
                        if total > max_retries:
                            bus = get_bus()
                            await bus.publish(AgentWallEvent(
                                event_type=EventType.RETRY_STORM,
                                agent_id=ctx.agent_id if ctx else "unknown",
                                run_id=ctx.run_id if ctx else "unknown",
                                severity="critical",
                                payload={"fn": key, "total_retries": total, "max": max_retries},
                            ))
                            raise RetryStormError(
                                f"Retry storm detected for '{key}': {total} retries exceeded limit {max_retries}"
                            ) from exc

                    delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
                    logger.warning("Retry %d/%d for %s after %.1fs: %s", attempt, max_retries, key, delay, exc)
                    await asyncio.sleep(delay)

        return wrapper
    return decorator
