FROM archlinux:latest

LABEL org.opencontainers.image.description="Motte sandbox base: opencode + shared tooling"

COPY --chmod=0644 pacman-mirrorlist /etc/pacman.d/mirrorlist
COPY --chmod=0644 unprivileged-userns-setuid.hook /etc/pacman.d/hooks/unprivileged-userns-setuid.hook
# Arch's vendor drop-in in this directory overrides /etc/containers/containers.conf,
# so the motte defaults must ride in a drop-in sorting after it.
COPY --chmod=u=rwX,go=rX containers.conf /usr/share/containers/containers.conf.d/50-motte.conf
COPY --chmod=u=rwX,go=rX storage.conf /etc/containers/storage.conf
COPY --chmod=u=rwX,go=rX registries.conf /etc/containers/registries.conf
COPY --chmod=u=rwX,go=rX 90-mise.sh /etc/profile.d/90-mise.sh

ENV COLORTERM=truecolor

RUN pacman -Syu --noconfirm --needed \
        ca-certificates \
        curl \
        fd \
        fuse-overlayfs \
        git \
        git-lfs \
        less \
        mise \
        # uv required for mise pypi backend
        uv \
        opencode \
        podman \
        podman-docker \
        podman-compose \
        ripgrep \
        base-devel \
    && rm -rf /var/cache/pacman/pkg/* \
    && chmod u+s /usr/bin/newuidmap /usr/bin/newgidmap \
    && touch /etc/containers/nodocker \
    && useradd --create-home --uid 1000 --shell /bin/bash motte

USER 1000:1000
