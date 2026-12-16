"""A notification service that writes every card to a log and clicks a button.

notifications.py <log> <click>: each line of <click> names an action to invoke, in
order, on the next card that offers it; without the file nobody clicks.
"""

import pathlib
import sys

from gi.repository import Gio, GLib

LOG, CLICK = map(pathlib.Path, sys.argv[1:3])
NAME = "org.freedesktop.Notifications"
PATH = "/org/freedesktop/Notifications"
XML = """<node><interface name="org.freedesktop.Notifications">
<method name="Notify"><arg type="s" direction="in"/><arg type="u" direction="in"/>
<arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
<arg type="as" direction="in"/><arg type="a{sv}" direction="in"/><arg type="i" direction="in"/>
<arg type="u" direction="out"/></method>
<method name="CloseNotification"><arg type="u" direction="in"/></method>
</interface></node>"""
cards = 0
owners = {}


def log(text):
    with LOG.open("a") as file:
        file.write(text.replace("\n", " | ") + "\n")


def click(connection, sender, card, actions):
    clicks = CLICK.read_text().split() if CLICK.exists() else []
    if not clicks or clicks[0] not in actions[::2]:
        return False
    action = clicks[0]
    CLICK.write_text("\n".join(clicks[1:]))
    log(f"click {card} {action}")
    # GNOME sends these three in one go, and to the sender of the card only.
    for signal, value in (
        ("ActivationToken", GLib.Variant("(us)", (card, "token"))),
        ("ActionInvoked", GLib.Variant("(us)", (card, action))),
        ("NotificationClosed", GLib.Variant("(uu)", (card, 2))),
    ):
        connection.emit_signal(sender, PATH, NAME, signal, value)
    del owners[card]
    return False


def call(connection, sender, _path, _interface, method, arguments, invocation):
    global cards
    card = arguments[1] if method == "Notify" else arguments[0]
    if card and owners.get(card) != sender:
        # GNOME lets only the connection that showed a card change it.
        log(f"refused {method} {card}")
        invocation.return_dbus_error(f"{NAME}.Error", "Invalid notification ID")
    elif method == "Notify":
        _app, replaces, _icon, summary, body, actions, _hints, _timeout = arguments
        if not replaces:
            cards += 1
            owners[cards] = sender
            log(f"card {cards} {summary} | {body} {actions[::2]}")
            GLib.timeout_add(300, click, connection, sender, cards, actions)
        invocation.return_value(GLib.Variant("(u)", (replaces or cards,)))
    else:
        log(f"close {card}")
        del owners[card]
        invocation.return_value(None)


def acquired(connection, _name):
    interface = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]
    connection.register_object(PATH, interface, call, None, None)


Gio.bus_own_name(Gio.BusType.SESSION, NAME, 0, acquired, lambda *_: log("ready"), None)
GLib.MainLoop().run()
