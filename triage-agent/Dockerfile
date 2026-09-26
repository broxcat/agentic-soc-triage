# Service de triage (phase 2B). Image de base épinglée, identique à celle des tests. Aucune dépendance pip : bibliothèque standard uniquement.
FROM python:3.12.14-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home triage && mkdir -p /var/log/triage && chown 10001 /var/log/triage
WORKDIR /app
COPY triage_agent /app/triage_agent
COPY scripts/autoclose_retry.py /app/scripts/autoclose_retry.py
USER 10001
CMD ["python", "-m", "triage_agent.server"]
