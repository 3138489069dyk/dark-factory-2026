FROM python:3.12-slim

# No dependencies to install: the service is Python's standard library only, so the image
# needs nothing at build time and reaches nothing at run time.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    STATE_DIR=/data \
    PORT=8080

WORKDIR /srv
COPY app ./app

# State lives here, so it survives a restart of the container (spec §2).
VOLUME ["/data"]
EXPOSE 8080

CMD ["python", "-m", "app"]
