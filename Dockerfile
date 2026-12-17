FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends ipmitool iproute2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/idrac-hub
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY static ./static
COPY vendor ./vendor
COPY serve.py .
ENV IDRAC_HUB_DATA=/data PORT=9443
VOLUME /data
EXPOSE 9443
ENTRYPOINT ["python", "serve.py"]
