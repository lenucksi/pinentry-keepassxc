# A real KeePassXC for tests/e2e-keepassxc.sh. Separate from the gate runner,
# because it pulls in Qt and the runner must stay Wolfi. Digest is Fedora 45.
# dbus-daemon and gobject carry tests/notifications.py, the desktop stand-in.
FROM registry.fedoraproject.org/fedora-minimal@sha256:334c895b55f055a080c9824a54729539661163f6aed267b7ba5195f9267b41c2
RUN dnf -y install --setopt=install_weak_deps=False --nodocs \
      keepassxc dbus-daemon python3-gobject-base \
    && dnf clean all \
    && useradd --uid 1000 --create-home dev
USER 1000
ENV QT_QPA_PLATFORM=offscreen
