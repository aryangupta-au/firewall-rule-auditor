# Firewall Rule Auditor API — standard-library Python, no pip installs.
FROM python:3.12-slim

WORKDIR /app
COPY src/ ./src/
COPY sample-data/ ./sample-data/

ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1

RUN useradd --create-home auditor && chown -R auditor:auditor /app
USER auditor

EXPOSE 8000
# FIREWALL_AUDITOR_TOKEN must be supplied at run time; the server refuses
# to start without it. Seed first with:
#   docker compose run --rm api python3 -m firewall_auditor --db /data/demo.db seed-demo
CMD ["python3", "-m", "firewall_auditor", "--db", "/data/firewall-auditor.db", \
     "serve", "--host", "0.0.0.0", "--port", "8000"]
