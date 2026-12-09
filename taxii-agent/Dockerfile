# One image for every cluster. No configuration is baked in.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY taxii_agent/requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

COPY taxii_agent /app/taxii_agent

RUN useradd --uid 10001 --no-create-home agent
USER 10001

EXPOSE 8080
CMD ["python", "-m", "taxii_agent"]
