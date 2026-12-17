FROM python:3.12-slim
RUN useradd -m -u 10001 handle && install -d -m 700 -o handle -g handle /data && python -m venv /opt/store
COPY pyproject.toml README.md LICENSE /src/
COPY src/ /src/src/
RUN /opt/store/bin/pip install --no-cache-dir /src 'mcp==2.3.0' && pip install --no-cache-dir 'httpx==0.29.0' 'fastapi==0.168.2' 'uvicorn>=0.34,<1' 'pyjwt[crypto]==2.15.1'
ENV PATH="/opt/store/bin:$PATH" HOME=/home/handle PYTHONDONTWRITEBYTECODE=1 TMPDIR=/dev/shm
COPY hosted/*.py hosted/*.js /src/hosted/
USER handle
WORKDIR /src/hosted
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3)"]
CMD ["/usr/local/bin/uvicorn","server:app","--host","0.0.0.0","--port","8000","--no-access-log","--no-proxy-headers","--workers","1"]
