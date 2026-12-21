"""App log on stdout: one line per event, with date and local time (the Supervisor passes Home Assistant's time zone)."""
import time

MAX = 500


def clean(text):
    """One readable line. Error texts can carry foreign content, such as a whole HTML page from a proxy."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
    return text if len(text) <= MAX else text[:MAX] + " … (%d characters cut)" % (len(text) - MAX)


def say(tag, text):
    print("%s [%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), tag, clean(text)), flush=True)
