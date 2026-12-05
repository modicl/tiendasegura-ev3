# Imagen inicial de TiendaSegura (línea base, antes del endurecimiento)
FROM python:3.15-slim AS base
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV DEBUG_METRICS=1 PYTHONUNBUFFERED=1

# Imagen usada por la etapa de pruebas: incluye las pruebas y las
# herramientas de SAST (Bandit, Semgrep, Gitleaks) para que el pipeline de
# Jenkins (que construye contenedores "hermanos" vía el docker.sock del
# anfitrión) no dependa de montar la carpeta de trabajo del propio Jenkins.
FROM base AS test
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt \
    && GITLEAKS_VERSION=8.30.1 \
    && curl -fsSL -o /tmp/gitleaks.tar.gz \
         "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm -f /tmp/gitleaks.tar.gz
COPY . .

# Imagen de ejecución (destino por defecto)
FROM base AS runtime
EXPOSE 5000
CMD ["python", "app.py"]
