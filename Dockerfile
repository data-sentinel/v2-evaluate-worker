# Data Sentinel evaluate worker (V2) 2026.49.5 - to worker core standard 2026-48-37, architect 2026-49-59, 2026-49-63, 2026-49-67 and 2026-49-81,
# with the policy library ds_policy_lib 2026.49.2 beside it. The service block to run it: deploy/ds_evaluate_worker.example.yml
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg DS_UID=<uid> --build-arg DS_GID=<gid> -t ds_evaluate:2026.49.5 .
FROM python:3.13-slim-trixie

ARG DS_UID=10001
ARG DS_GID=10001

# Who it is: the defaults only. The services are ds_evaluate_worker_01, _02 and so on, each on the one port the site
# assigns it (proposed 6801, 6802 and up: architect note 2026-49-63, section 3): it listens on it and shows it.
ENV DS_SERVICE=ds_evaluate \
    DS_SERVICE_EXTERNAL_PORT=6800 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt

COPY main.py ds_evaluate.py ds_policy_lib.py ./

RUN groupadd --gid ${DS_GID} sentinel \
 && useradd --uid ${DS_UID} --gid ${DS_GID} --no-create-home --shell /usr/sbin/nologin sentinel \
 && mkdir -p /mnt/logs && chown ${DS_UID}:${DS_GID} /mnt/logs

USER ${DS_UID}:${DS_GID}

EXPOSE 6800
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('DS_SERVICE_EXTERNAL_PORT', '6800') + '/health', timeout=4)" || exit 1
STOPSIGNAL SIGTERM

CMD ["python", "main.py"]
