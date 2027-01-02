# A whole GNOME session without a screen, for scripts/record-demo.sh: the pictures
# of the documentation, and the only test with a real notification service.
# Digest is Fedora 45.
FROM registry.fedoraproject.org/fedora-minimal@sha256:1edef2df5721a73d203ca39eabbdb3bd1767019a8735a6655a4900bab8e74e6c
RUN dnf -y install --setopt=install_weak_deps=False --nodocs \
      gnome-shell keepassxc gnupg2 pinentry git-core foot dbus-daemon \
      pipewire wireplumber pipewire-gstreamer gstreamer1-plugins-base gstreamer1-plugins-good \
      mesa-dri-drivers mesa-libEGL adwaita-sans-fonts adwaita-mono-fonts adwaita-icon-theme \
      gsettings-desktop-schemas python3-gobject-base procps-ng ffmpeg-free qt6-qtwayland glib2 \
    && dnf clean all \
    && useradd --uid 1000 --create-home john
USER 1000
