# Минимальный образ с Python 3.11.
FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf

# Не буферизуем stdout/stderr — логи видны в `docker compose logs` сразу.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Сначала зависимости: слой кэшируется, пока не менялся requirements.txt.
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

# Затем код приложения.
COPY --chown=root:root --chmod=444 app.py .

# Не работаем от root — хорошая практика для сетевых сервисов.
RUN groupadd --gid 10001 bot \
    && useradd --no-create-home --uid 10001 --gid 10001 bot \
    && install -d -o 10001 -g 10001 -m 0750 /app/state
USER 10001:10001

# Метка живости обновляется в конце каждого цикла; 8 ч — с запасом на 6-часовой
# сон плюс длинный цикл. Healthcheck не перезапускает контейнер, только статус.
HEALTHCHECK --interval=5m --timeout=10s --start-period=10m --retries=3 \
    CMD ["python", "-c", "import os,sys,time; p='/tmp/heartbeat'; sys.exit(0 if os.path.exists(p) and time.time()-os.path.getmtime(p) < 8*3600 else 1)"]

CMD ["python", "-u", "app.py"]
