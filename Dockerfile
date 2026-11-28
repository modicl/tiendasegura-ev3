# Imagen inicial de TiendaSegura (línea base, antes del endurecimiento)
FROM python:3.12-slim AS base
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV DEBUG_METRICS=1 PYTHONUNBUFFERED=1

# Imagen usada por la etapa de pruebas
FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt

# Imagen de ejecución (destino por defecto)
FROM base AS runtime
EXPOSE 5000
CMD ["python", "app.py"]
