FROM python:3.13-slim-trixie

WORKDIR /opt/far-from-home-compressor
COPY requirements.txt fetch-frp.sh ./
RUN python -m pip --no-cache-dir install --only-binary=:all: -r requirements.txt \
    && ./fetch-frp.sh frpc /usr/local/bin

COPY proxy.py home_assistant.py LICENSE.Arachnidium ./far_from_home_compressor/
EXPOSE 8099/tcp 51820-51823/udp
ENTRYPOINT ["python", "-m", "far_from_home_compressor.home_assistant"]
