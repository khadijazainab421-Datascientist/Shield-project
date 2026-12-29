# syntax=docker/dockerfile:1
# One image for the API, the workers, beat, and the one-shot migration job; the
# command selects the process (deploy/compose.yaml). It holds no secret and no
# environment file: every setting arrives at run time.

FROM python:3.11-slim-bookworm AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN python -m venv /opt/venv
COPY requirements.txt /tmp/requirements.txt
RUN /opt/venv/bin/pip install -r /tmp/requirements.txt

FROM python:3.11-slim-bookworm
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    REPORT_STORAGE_DIR=/var/lib/cybershield/reports
# The API and the report worker share this identity: report files are private to
# their owner (0600), and both processes must be able to read and remove them.
RUN groupadd --gid 10001 cybershield \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin cybershield \
 && install -d -o 10001 -g 10001 -m 0700 /var/lib/cybershield /var/lib/cybershield/reports
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv/backend
# Owned by root, so the running process cannot change its own code.
COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-keep-alive", "65", "--no-server-header"]
