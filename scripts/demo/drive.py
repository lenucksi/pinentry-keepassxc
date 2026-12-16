"""Plays the user in front of the GNOME session: types, clicks, takes pictures.

drive.py <scene>. A scene fails when the desktop does not show what it expects.
"""

import json
import os
import pathlib
import subprocess
import sys
import time

from gi.repository import Gio, GLib

OUT = pathlib.Path("/out")
DIR = pathlib.Path(os.environ["DEMO_DIR"])
HOME = pathlib.Path.home()
SHELL = "org.gnome.Shell"
ENTER, CONTROL = 0xFF0D, 0xFFE3
bus = Gio.bus_get_sync(Gio.BusType.SESSION)

# Nothing in here may touch the overview: it runs while GNOME still starts, and
# hiding the overview then leaves the start unfinished for good.
SETUP = """
const {Clutter, St, GLib} = imports.gi;
const seat = global.stage.context.get_backend().get_default_seat();
const now = () => GLib.get_monotonic_time();
// A click in the wrong place can open the overview. This says what did it.
const overviews = [];
Main.overview.connect('showing', () => overviews.push(new Error().stack));
globalThis.demo = {
  overviews,
  pointer: seat.create_virtual_device(Clutter.InputDeviceType.POINTER_DEVICE),
  keys: seat.create_virtual_device(Clutter.InputDeviceType.KEYBOARD_DEVICE),
  move(x, y) { this.pointer.notify_absolute_motion(now(), x, y); },
  press(state) {
    this.pointer.notify_button(now(), Clutter.BUTTON_PRIMARY, Clutter.ButtonState[state]);
  },
  key(value, state) { this.keys.notify_keyval(now(), value, Clutter.KeyState[state]); },
  all() { return global.get_window_actors().map(a => a.meta_window); },
  window(title) { return this.all().find(w => w.get_title()?.includes(title)); },
  windows() {
    return this.all().map(w => {
      const r = w.get_frame_rect();
      return {id: w.get_id(), title: w.get_title() ?? '', x: r.x, y: r.y, w: r.width, h: r.height};
    });
  },
  cards() {
    return Main.messageTray.getSources().flatMap(s => s.notifications).map(n => n.title);
  },
  button(text, actor = Main.layoutManager.uiGroup) {
    if (!actor.mapped) return null;
    for (const child of actor.get_children()) {
      const hit = this.button(text, child);
      if (hit) return hit;
    }
    if (!(actor instanceof St.Button) || !this.words(actor).join(' ').includes(text)) return null;
    const [x, y] = actor.get_transformed_position();
    const [w, h] = actor.get_transformed_size();
    return {x: x + w / 2, y: y + h / 2};
  },
  words(actor) {
    return [actor.label, actor.text, ...actor.get_children().flatMap(c => this.words(c))]
      .filter(Boolean);
  },
};
1
"""


def call(interface, method, signature="()", *args):
    path = "/" + interface.replace(".", "/")
    arguments = GLib.Variant(signature, args)
    return bus.call_sync(
        interface, path, interface, method, arguments, None, 0, 30000, None
    ).unpack()


def js(code):
    """Evaluates code in the shell. A statement needs a value at its end."""
    ok, result = call(SHELL, "Eval", "(s)", code)
    if not ok:
        raise RuntimeError(f"{result}: {code[:200]}")
    return json.loads(result) if result else None


def until(what, check, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if result := check():
                return result
        except GLib.Error:
            pass  # The shell is not on the bus yet.
        time.sleep(0.2)
    shot("failure")
    print("windows:", js("demo.windows()"), "cards:", js("demo.cards()"), file=sys.stderr)
    print("overview:", *js("demo.overviews"), sep="\n", file=sys.stderr)
    raise TimeoutError(what)


def window(title):
    def find():
        return next((w for w in js("demo.windows()") if title in w["title"]), None)

    return until(f"window {title}", find)


def settled(title):
    """The window once it keeps its size. GNOME lists it before it has one."""
    last = None

    def same():
        nonlocal last
        before, last = last, window(title)
        return last if last == before and last["w"] > 0 else None

    return until(f"{title} in its final size", same)


def focused(title):
    until(
        f"{title} in front",
        lambda: title in (js("global.display.focus_window?.get_title() ?? ''")),
    )


def gone(title):
    until(f"{title} closed", lambda: not any(title in w["title"] for w in js("demo.windows()")))


def card(title):
    until(f"card {title}", lambda: any(title in shown for shown in js("demo.cards()")))
    time.sleep(1)


def no_card():
    until("no card", lambda: not js("demo.cards()"), 5)


at = (640, 700)


def click(x, y):
    global at
    if not (0 <= x < 1280 and 32 <= y < 800):
        raise ValueError(f"a click at {x}, {y} is outside the desktop or on the top bar")
    steps = 18
    for step in range(1, steps + 1):
        t = step / steps
        t = t * t * (3 - 2 * t)
        js(f"demo.move({at[0] + (x - at[0]) * t}, {at[1] + (y - at[1]) * t}); 1")
        time.sleep(0.02)
    at = (x, y)
    time.sleep(0.4)
    js("demo.press('PRESSED'); 1")
    # Without a pause GNOME does not take it for a click.
    time.sleep(0.1)
    js("demo.press('RELEASED'); 1")


def button(text):
    where = until(f"button {text}", lambda: js(f"demo.button({json.dumps(text)})"))
    time.sleep(1)
    click(where["x"], where["y"])


def press(*values):
    for value in values:
        js(f"demo.key({value}, 'PRESSED'); 1")
    for value in reversed(values):
        js(f"demo.key({value}, 'RELEASED'); 1")


def type_line(text, pause=0.05):
    for char in text:
        press(ord(char))
        time.sleep(pause)
    press(ENTER)


def shot(name):
    call(SHELL + ".Screenshot", "Screenshot", "(bbs)", False, False, str(OUT / f"{name}.png"))


def spawn(*command, **options):
    # Forked, so that this script is not part of the process chain on the cards.
    subprocess.run(["setsid", "--fork", *command], check=True, **options)


def activate(title):
    js(f"demo.window('{title}').activate(global.get_current_time()); 1")
    focused(title)


def place(title, x, y):
    js(f"demo.window('{title}').move_frame(true, {x}, {y}); 1")


def terminal():
    look = ["--font=Adwaita Mono:size=12", "--title=Terminal", "--window-size-pixels=860x420"]
    with (DIR / "foot.log").open("w") as log:
        spawn("foot", *look, "bash", cwd=HOME / "project", stderr=log)
    window("Terminal")
    place("Terminal", 210, 330)


def desktop():
    """GNOME starts in its overview, and the pointer in the corner that opens it."""
    js("""
const {Gio} = imports.gi;
new Gio.Settings({schema_id: 'org.gnome.desktop.interface'}).set_boolean('enable-hot-corners', false);
1
""")
    js(f"demo.move({at[0]}, {at[1]}); 1")
    time.sleep(1)
    js("Main.messageTray.getSources().forEach(s => s.destroy()); Main.overview.hide(); 1")
    until("the desktop", lambda: js("Main.overview.visible") is False)
    activate("Terminal")


def keepassxc(state):
    spawn(str(DIR / state))
    window("Passwords")
    time.sleep(3)
    place("Passwords", 420, 110)
    activate("Terminal")


def allow():
    window("Access Request")
    activate("Access Request")
    time.sleep(2)
    request = settled("Access Request")
    # The size depends on the text, the distance to the corner does not.
    click(request["x"] + request["w"] - 210, request["y"] + request["h"] - 30)
    # By number: the next request has the same title.
    until("the request closed", lambda: request["id"] not in ids())


def ids():
    return [w["id"] for w in js("demo.windows()")]


def signed():
    command = ["git", "-C", str(HOME / "project"), "verify-commit", "HEAD"]

    def good():
        return subprocess.run(command, capture_output=True, check=False).returncode == 0

    until("a good signature", good)


def unlock():
    button("Unlock KeePassXC")
    focused("Unlock Database")


def sign():
    """KeePassXC is closed. This is the video."""
    video = {"framerate": GLib.Variant("i", 20)}
    call(SHELL + ".Screencast", "Screencast", "(sa{sv})", str(OUT / "sign.webm"), video)
    type_line("git commit -S -m 'Add readme'")
    card("unlock KeePassXC")
    shot("unlock")
    unlock()
    time.sleep(2)
    type_line(os.environ["DEMO_PASSWORD"], 0.15)
    window("Access Request")
    card("answer in KeePassXC")
    shot("access-request")
    allow()
    signed()
    no_card()
    activate("Terminal")
    type_line("git log --show-signature -1")
    time.sleep(4)
    shot("signed")
    call(SHELL + ".Screencast", "StopScreencast")


def locked():
    """Unlock brings the dialog to the front, wherever KeePassXC is."""
    type_line("git commit -S -m 'Add readme'")
    card("unlock KeePassXC")
    unlock()
    type_line(os.environ["DEMO_PASSWORD"], 0.15)
    allow()
    signed()
    no_card()


def in_window():
    keepassxc("locked")
    locked()


def in_tray():
    spawn("python3", str(pathlib.Path(__file__).parent / "tray.py"))
    time.sleep(1)
    keepassxc("locked")
    js("demo.window('Passwords').delete(global.get_current_time()); 1")
    gone("KeePassXC")
    locked()


def create():
    """The second key has no entry yet."""
    keepassxc("unlocked")
    type_line("git commit -Sbackup@example.org -m 'Add readme'")
    card("no usable KeePassXC entry")
    shot("create-entry")
    button("Create entry")
    card("enter the passphrase in KeePassXC")
    shot("enter-passphrase")
    button("Reject")
    no_card()


def busy():
    """A request that ends early leaves its dialog open, and the next one waits."""
    keepassxc("unlocked")
    type_line("git commit -S -m 'Add readme'")
    window("Access Request")
    card("answer in KeePassXC")
    activate("Terminal")
    press(CONTROL, ord("c"))
    card("access request is still open")
    shot("left-open")
    type_line("git commit -S -m 'Add readme'")
    card("another access request is open")
    shot("other-request")
    allow()
    # The first dialog decided nothing; KeePassXC now asks for the second request.
    allow()
    signed()


SCENES = {"sign": sign, "window": in_window, "tray": in_tray, "create": create, "busy": busy}
scene = SCENES[sys.argv[1]]
until("GNOME Shell", lambda: js(SETUP), 60)
until("the end of the start", lambda: js("Main.layoutManager._startingUp") is False)
terminal()
desktop()
scene()
print("ok:", sys.argv[1])
