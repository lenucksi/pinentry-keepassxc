# A real KeePassXC for tests/e2e-keepassxc.sh. Separate from the gate runner,
# because it pulls in Qt and the runner must stay Wolfi. Digest is Fedora 45.
# dbus-daemon and gobject carry tests/notifications.py, the desktop stand-in.
FROM registry.fedoraproject.org/fedora-minimal@sha256:f4ab353c61c58ac1a765bee4b7afa7d7ce2dc369e984108b7a57c637ce2fa124
RUN dnf -y install --setopt=install_weak_deps=False --nodocs \
      keepassxc dbus-daemon python3-gobject-base \
    && dnf clean all \
    && useradd --uid 1000 --create-home dev
USER 1000
ENV QT_QPA_PLATFORM=offscreen
