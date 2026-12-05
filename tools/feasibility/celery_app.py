"""Celery application used by the Redis and Celery feasibility spike.

The broker and result backend URLs arrive through the environment so that the
spike can point them at a throwaway Redis instance on a random port.
"""
import os
import time

from celery import Celery

app = Celery("feas", broker=os.environ["FEAS_BROKER"], backend=os.environ["FEAS_BACKEND"])
app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=5,
    task_time_limit=10,
    task_default_queue="default",
    task_routes={
        "celery_app.scan_task": {"queue": "scans"},
        "celery_app.report_task": {"queue": "reports"},
    },
    broker_transport_options={"visibility_timeout": 3600},
    result_expires=3600,
)


@app.task(name="celery_app.add")
def add(x, y):
    return x + y


@app.task(name="celery_app.slow")
def slow(seconds):
    time.sleep(seconds)
    return "slept"


@app.task(name="celery_app.flaky", bind=True, max_retries=2, default_retry_delay=1)
def flaky(self):
    if self.request.retries < 2:
        raise self.retry(exc=RuntimeError("transient"))
    return f"ok after {self.request.retries} retries"


@app.task(name="celery_app.scan_task")
def scan_task(asset_id):
    return {"asset_id": asset_id, "status": "completed"}


@app.task(name="celery_app.report_task")
def report_task(scan_id):
    return {"report_id": f"r-{scan_id}"}


@app.task(name="celery_app.sum_all")
def sum_all(nums):
    return sum(nums)


@app.task(name="celery_app.write_db")
def write_db(value):
    from sqlalchemy import create_engine, text

    engine = create_engine(os.environ["FEAS_PG_URI"], pool_pre_ping=True)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO worker_probe (value) VALUES (:v)"), {"v": value})
    engine.dispose()
    return "written"
