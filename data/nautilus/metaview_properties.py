"""Adds a "MetaView" group of file details to the Nautilus Properties dialog (Nautilus 43+, nautilus-python 4)."""
import json
import os
import shutil

from gi.repository import GLib, GObject, Gio, Nautilus

MAX_ROWS = 40
TIMEOUT_SECONDS = 8


def metaview_binary():
    local = os.path.expanduser("~/.local/bin/metaview")
    return local if os.access(local, os.X_OK) else shutil.which("metaview")


def rows_from_report(report):
    rows = []
    kind = report.get("kind")
    if kind:
        rows.append(("Type", kind))
    for section in report.get("sections", []):
        for row in section.get("rows", []):
            if "list" in row:
                items = row["list"]
                if not items:
                    continue
                value = "; ".join(items[:3]) + (f" (+{len(items) - 3} more)" if len(items) > 3 else "")
            else:
                value = row.get("value", "")
            rows.append((row["key"], value))
    return rows[:MAX_ROWS]


class MetaViewProperties(GObject.GObject, Nautilus.PropertiesModelProvider):
    def get_models(self, files):
        binary = metaview_binary()
        if not binary or len(files) != 1:
            return []
        f = files[0]
        location = f.get_location()
        if f.is_directory() or location is None or location.get_path() is None:
            return []

        store = Gio.ListStore.new(Nautilus.PropertiesItem)
        store.append(Nautilus.PropertiesItem.new("Status", "Reading…"))
        self._run(binary, location.get_path(), store)
        return [Nautilus.PropertiesModel.new("MetaView", store)]

    def _run(self, binary, path, store):
        try:
            proc = Gio.Subprocess.new(
                [binary, "--dump", "--summary", "--json", path],
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE,
            )
        except GLib.Error:
            store.splice(0, 1, [Nautilus.PropertiesItem.new("Status", "could not start metaview")])
            return
        state = {"timer": None}

        def kill():
            state["timer"] = None
            proc.force_exit()
            return GLib.SOURCE_REMOVE

        state["timer"] = GLib.timeout_add_seconds(TIMEOUT_SECONDS, kill)
        proc.communicate_utf8_async(None, None, self._done, (store, state))

    def _done(self, proc, result, data):
        store, state = data
        if state["timer"] is not None:
            GLib.source_remove(state["timer"])
        try:
            _, out, _ = proc.communicate_utf8_finish(result)
            rows = rows_from_report(json.loads(out.splitlines()[0]))
            if not rows:
                rows = [("Status", "no details for this file")]
        except (GLib.Error, ValueError, IndexError, KeyError):
            rows = [("Status", "could not read this file")]
        store.splice(0, store.get_n_items(), [Nautilus.PropertiesItem.new(k, v) for k, v in rows])
