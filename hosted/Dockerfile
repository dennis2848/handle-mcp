FROM python:3.12-slim
RUN useradd -m -u 10001 handle && install -d -m 700 -o handle -g handle /data && python -m venv /opt/store
COPY . /src
RUN /opt/store/bin/pip install --no-cache-dir /src && pip install --no-cache-dir 'httpx>=0.27,<1' 'fastapi>=0.115,<1' 'uvicorn>=0.34,<1' 'pyjwt[crypto]>=2.12,<3'
ENV PATH="/opt/store/bin:$PATH" HOME=/home/handle
USER handle
WORKDIR /src/hosted
EXPOSE 8000
CMD ["/usr/local/bin/uvicorn","server:app","--host","0.0.0.0","--port","8000","--no-access-log"]
