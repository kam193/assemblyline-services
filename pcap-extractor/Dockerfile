ARG REGISTRY=
ARG BASE_IMAGE=cccs/assemblyline-v4-service-base:stable
ARG MANIFEST_REGISTRY=ghcr.io/
FROM ${BASE_IMAGE} AS base

ENV SERVICE_PATH service.al_run.AssemblylineService

USER root
RUN --mount=type=secret,id=apt,target=/etc/apt/apt.conf.d/00cfg \
    echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
        && printf 'Types: deb\nURIs: http://deb.debian.org/debian\nSuites: forky\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.pgp\n' > /etc/apt/sources.list.d/forky.sources \
        && printf 'Package: *\nPin: release n=forky\nPin-Priority: 100\n' > /etc/apt/preferences.d/forky \
        && apt-get update \
        && apt-get upgrade -y \
        && apt-get install -y -t forky tshark \
        && rm -rf /var/lib/apt/lists/*

USER assemblyline
COPY requirements.txt requirements.txt

RUN --mount=type=secret,id=pypi,target=/etc/pip.conf,mode=0444 \
    pip install --no-cache-dir --user --requirement requirements.txt && rm -rf ~/.cache/pip

WORKDIR /opt/al_service

FROM base AS test
COPY requirements-test.txt requirements-test.txt
RUN --mount=type=secret,id=pypi,target=/etc/pip.conf,mode=0444 \
    pip install --no-cache-dir --user --requirement requirements-test.txt && rm -rf ~/.cache/pip
ENV SERVICE_MANIFEST_PATH=/opt/al_service/service_manifest.yml
ENTRYPOINT ["python", "-m", "pytest"]

FROM base AS service
COPY . .

USER root
ARG BASE_TAG=4.6.0.stable
ARG MANIFEST_REGISTRY=ghcr.io/
RUN awk 'NR==1 && /^[0-9]+$/ {ok=1} END {exit !(ok && NR==1)}' VERSION && \
    sed -i "s|\(image: \${REGISTRY}\).*\(kam193/.*\)|\1$MANIFEST_REGISTRY\2|g" service_manifest.yml && \
    sed -i "s/\$SERVICE_TAG/$BASE_TAG$(cat VERSION)/g" service_manifest.yml

USER assemblyline
