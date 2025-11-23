# docker/Dockerfile
FROM python:3.11-slim as builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# build deps for any wheels (kept minimal)
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential gcc && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src

# copy only dependency files first for docker cache
COPY backend/requirements.txt /src/requirements.txt

RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r /src/requirements.txt

# ---- final image ----
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_HOME=/srv/app \
    SERVICE_USER=web

RUN groupadd -r $SERVICE_USER && useradd -r -g $SERVICE_USER -s /sbin/nologin -d $APP_HOME $SERVICE_USER

WORKDIR $APP_HOME

# copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.11 /usr/local/lib/python3.11
COPY --from=builder /usr/local/bin /usr/local/bin

# copy app code
COPY backend/ $APP_HOME/

# entrypoint script
COPY docker/start.sh $APP_HOME/start.sh
RUN chmod +x $APP_HOME/start.sh

# create directory for runtime data & secrets (mounted from host)
RUN mkdir -p /srv/app/data /srv/app/secrets && chown -R $SERVICE_USER:$SERVICE_USER /srv/app

USER $SERVICE_USER
WORKDIR /srv/app

EXPOSE 8080
ENV PORT=8080

CMD ["/srv/app/start.sh"]
