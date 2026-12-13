# Imagen del servicio REST de PAdES-LTA Renewer (API /api/v1 con gunicorn).
#
#   docker build -t pades-lta-renewer .
#   docker run --rm -p 8000:8000 -e PADES_API_KEYS=cambie-esta-clave pades-lta-renewer
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[server]" && useradd --create-home --uid 10001 pades

USER pades
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4)"

# Un solo proceso con varios hilos: los PDF renovados viven en la memoria del proceso, así
# que con varios workers una descarga podría llegar a un proceso que no tiene el documento.
# --timeout cubre las descargas de CRL/OCSP y la respuesta de la TSA-SINPE.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "8", "--timeout", "120", \
     "--access-logfile", "-", "pades_renewer.api:create_service_app()"]
