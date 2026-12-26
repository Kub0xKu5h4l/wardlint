FROM python:3.12-slim

RUN useradd --create-home --shell /bin/bash wardlint

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY . /app/

RUN pip install --no-cache-dir .[web]

RUN mkdir -p /app/database /app/generated_reports /home/wardlint/.wardlint \
    && chown -R wardlint:wardlint /app /home/wardlint/.wardlint

USER wardlint

ENV WARDLINT_DATABASE_PATH=/app/database/securescan.db
ENV WARDLINT_REPORTS_DIR=/app/generated_reports

EXPOSE 5000

ENTRYPOINT ["wardlint"]
CMD ["web", "--host", "0.0.0.0", "--port", "5000"]
