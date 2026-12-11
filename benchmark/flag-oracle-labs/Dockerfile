# Shared image for every flag-oracle lab. The apps are stdlib-only (http.server), so there is NO
# pip install and NO network needed at build — the lab is offline-buildable and starts in seconds.
# Which app runs is selected by the APP build-arg (set per service in docker-compose.yml).
FROM python:3.12-slim
ARG APP
WORKDIR /lab
COPY apps/${APP}/app.py /lab/app.py
# RS_FLAG is injected at RUN time (by the harness-written .env), never baked into the image.
CMD ["python", "/lab/app.py"]
