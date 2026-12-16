"""A stand-in for the tray that the AppIndicator extension adds to GNOME."""

from gi.repository import Gio, GLib

NAME = "org.kde.StatusNotifierWatcher"
XML = """<node><interface name="org.kde.StatusNotifierWatcher">
<method name="RegisterStatusNotifierItem"><arg type="s" direction="in"/></method>
<method name="RegisterStatusNotifierHost"><arg type="s" direction="in"/></method>
<property name="RegisteredStatusNotifierItems" type="as" access="read"/>
<property name="IsStatusNotifierHostRegistered" type="b" access="read"/>
<property name="ProtocolVersion" type="i" access="read"/>
</interface></node>"""
PROPERTIES = {
    "RegisteredStatusNotifierItems": GLib.Variant("as", []),
    "IsStatusNotifierHostRegistered": GLib.Variant("b", True),
    "ProtocolVersion": GLib.Variant("i", 0),
}


def call(_bus, _sender, _path, _interface, _method, _arguments, invocation):
    invocation.return_value(None)


def get(_bus, _sender, _path, _interface, name):
    return PROPERTIES[name]


def acquired(bus, _name):
    interface = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
    bus.register_object("/StatusNotifierWatcher", interface, call, get, None)


Gio.bus_own_name(Gio.BusType.SESSION, NAME, 0, acquired, None, None)
GLib.MainLoop().run()
