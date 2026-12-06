FROM python:3.12-alpine3.24

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/app

COPY app/requirements.txt /tmp/requirements.txt

RUN apk upgrade --no-cache \
    && python -m pip install --no-cache-dir --upgrade pip "setuptools>=83.0.0" \
    && python -m pip install --no-cache-dir -r /tmp/requirements.txt \
    && python -m pip uninstall -y setuptools pip \
    && addgroup -S appgroup \
    && adduser -S -D -H -u 10001 -G appgroup appuser

COPY app /opt/app/app

USER appuser

EXPOSE 8080

CMD ["python", "-m", "flask", "--app", "app:create_app", "run", "--host", "0.0.0.0", "--port", "8080"]