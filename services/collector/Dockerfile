FROM python:3.13-slim
RUN useradd --create-home app
WORKDIR /app
COPY services/collector/collector ./collector
COPY fixtures /fixtures
USER app
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=5s --timeout=2s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7000/health', timeout=1)"
CMD ["python", "-m", "collector"]
