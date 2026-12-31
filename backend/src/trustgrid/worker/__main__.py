"""CLI entry point for the background worker process (PLT-09).

Usage:
    python -m trustgrid.worker
    python -m trustgrid.worker --once
    python -m trustgrid.worker --poll-seconds 0.2 --lease-seconds 30
"""

import argparse
import signal
import sys
import threading

from trustgrid.core.config import get_settings
from trustgrid.core.logging import configure_logging
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.worker.runner import Worker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m trustgrid.worker",
        description="Run the TRUSTGRID background worker process.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Claim and run at most one job, then exit.",
    )
    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=None,
        help="Seconds to sleep when no job is queued.",
    )
    parser.add_argument(
        "--lease-seconds",
        type=int,
        default=None,
        help="Lease duration in seconds before a stalled job can be reclaimed.",
    )
    parser.add_argument(
        "--worker-id",
        default=None,
        help="Explicit worker identifier (defaults to hostname-pid-random).",
    )
    parser.add_argument(
        "--no-schedule",
        action="store_true",
        help="Process queued jobs only; do not run periodic collectors or auto-detection.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging("DEBUG" if settings.debug else "INFO")
    engine = create_db_engine(settings.db_url)
    session_factory = make_session_factory(engine)
    stop_event = threading.Event()

    def _stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    worker = Worker(
        session_factory,
        settings,
        worker_id=args.worker_id,
        lease_seconds=args.lease_seconds,
        poll_seconds=args.poll_seconds,
        run_scheduled=not args.no_schedule and settings.collect_scheduler,
    )
    try:
        if args.once:
            worker.run_once()
        else:
            worker.run_forever(stop_event)
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
