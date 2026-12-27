#!/usr/bin/env python3

"""
Nearby Wi-Fi access-point scanning via a system Wi-Fi daemon over D-Bus.

Optional feature: needs the ``scan`` extra (``uv add "ifpeek[scan]"``, which pulls
in ``jeepney``). It auto-detects and uses whichever Wi-Fi daemon is running: **iwd**
(``net.connman.iwd``), **NetworkManager** (``org.freedesktop.NetworkManager``) or
**wpa_supplicant** (``fi.w1.wpa_supplicant1``).

Triggering a scan is a privileged operation, so it is delegated to the daemon:
results reflect the daemon's current view, and ``fresh=True`` asks the daemon to
scan first. Neither needs root (the caller must be allowed on the daemon's D-Bus,
e.g. be in the ``wheel``/``network`` group). Per-BSS details a daemon does not
expose (iwd reports one signal per network and no frequency; NetworkManager reports
no dBm) are completed from the kernel's own scan cache, read over nl80211 with
pyroute2, which is unprivileged too.

Whichever daemon answers, the result reads the same: a BSSID in lower case, the
security as one of ``open``, ``wep``, ``psk``, ``8021x`` or ``secured``, and the
strongest access point first.

The kernel's cache is not read once, at the end of a scan. iwd makes a scan out of
several sweeps (the 2.4 GHz channels most used, the 5 GHz band, the rest of
2.4 GHz), each of which, finishing, clears out of the cache what the one before
it heard. Read at the end, the cache held the last sweep and little else: on a
real walk one sighting in seven came back with a frequency, most of them on the
least used channels, and the others with the signal of their network, which where
a network has several access points is that of one of them. So the cache is read
as each sweep finishes, which the kernel announces, and each access point keeps
the reading taken while its own channel was being swept, together with when that
was (``seen_ms_ago``).

The same announcements say which frequencies each sweep covered, and
`wifi_scan` returns them beside the access points (``swept``). An access point
on one of them that is not in the list was listened for and not heard, which
cannot be said of one on a frequency that was not swept: a scan of some channels
only, or a card with no 5 GHz, does not hear what is on the others, and missing
from its list is then no sign of being gone.

And a scan can be asked for some channels only (`wifi_scan` with
``frequencies``), which is shorter by every channel it leaves out.
wpa_supplicant can be told which, and so can iwd in developer mode; where the
daemon cannot, every channel is swept, and ``swept`` says so. `wifi_daemon`
says which daemon answers for an interface, and whether it can be told.

A daemon asked to scan with an interface it does not have scans nothing, and
that is not answered with an empty list, which is what a scan that heard
nothing returns: `NoWifiInterface` is raised.
"""

from collections.abc import Iterable
from select import select
from socket import AF_NETLINK, SOCK_RAW, if_nametoindex, socket
from struct import unpack_from
from time import monotonic, sleep
from typing import NamedTuple

from pyroute2 import IPRoute
from pyroute2.netlink import (
    NETLINK_ADD_MEMBERSHIP,
    NETLINK_GENERIC,
    NLM_F_DUMP,
    NLM_F_REQUEST,
    SOL_NETLINK,
)
from pyroute2.netlink.nl80211 import NL80211, NL80211_NAMES, nl80211cmd

from ifpeek.ifpeek import _NETLINK_BUFFER, _outside_event_loops, access_point_mac_address

try:
    from jeepney import DBusAddress, MessageType, new_method_call
    from jeepney.io.blocking import open_dbus_connection
    from jeepney.low_level import HeaderFields
    _HAVE_JEEPNEY = True
except ImportError:  # pragma: no cover - only without the scan extra
    _HAVE_JEEPNEY = False


_IWD = "net.connman.iwd"
_NM = "org.freedesktop.NetworkManager"
_NM_PATH = "/org/freedesktop/NetworkManager"
_NM_DEVICE_TYPE_WIFI = 2
# NM80211ApFlags: what an access point that speaks neither WPA nor RSN says of itself.
_NM_AP_PRIVACY = 0x1     # NM_802_11_AP_FLAGS_PRIVACY ("usually means WEP")
# NM80211ApSecurityFlags bits used to label a network's security.
_NM_SEC_PSK = 0x100      # NM_802_11_AP_SEC_KEY_MGMT_PSK
_NM_SEC_8021X = 0x200    # NM_802_11_AP_SEC_KEY_MGMT_802_1X
_NM_SEC_SAE = 0x400      # NM_802_11_AP_SEC_KEY_MGMT_SAE (WPA3-Personal)
_NM_SEC_SUITE_B = 0x2000  # NM_802_11_AP_SEC_KEY_MGMT_EAP_SUITE_B_192 (WPA3-Enterprise)

_WPAS = "fi.w1.wpa_supplicant1"
_WPAS_PATH = "/fi/w1/wpa_supplicant1"

_CHANNEL_WIDTH = 20    # MHz, what a channel asked of wpa_supplicant is said to span
_MAX_FREQUENCY = 0xFFFF  # MHz: iwd takes the frequencies to sweep as 16-bit numbers

_SCAN_TIMEOUT = 15.0   # seconds to wait for a daemon-triggered scan to finish
_POLL_INTERVAL = 0.2   # seconds between polls of the daemon's scanning flag
_SETTLE_INTERVAL = 0.02  # and how soon to look again once the kernel says a sweep is over
_DBUS_TIMEOUT = 10.0   # seconds a daemon has to answer any one D-Bus call

# How a daemon says that the object it is asked about is not there, one or the
# other depending on the daemon: wpa_supplicant 2.12 says the first.
_GONE = (
    "org.freedesktop.DBus.Error.UnknownMethod",
    "org.freedesktop.DBus.Error.UnknownObject",
)

# The kernel's announcement that a sweep is over, as much of it as is read here:
# 16 bytes of netlink header, 4 of generic netlink header that start with the
# command, and then the attributes, numbered as <linux/nl80211.h> numbers them.
_NLMSG_HEADER = 16
_GENL_HEADER = 4
_NLA_TYPE_MASK = 0x3FFF       # an attribute's type, without the two flags above it
_ATTR_IFINDEX = 3             # NL80211_ATTR_IFINDEX
_ATTR_SCAN_FREQUENCIES = 44   # NL80211_ATTR_SCAN_FREQUENCIES
_SWEEP_DONE = NL80211_NAMES["NL80211_CMD_NEW_SCAN_RESULTS"]
_SWEEP_ABORTED = NL80211_NAMES["NL80211_CMD_SCAN_ABORTED"]
_SWEEP_OVER = (_SWEEP_DONE, _SWEEP_ABORTED)
_BSS_ASSOCIATED = 1           # NL80211_BSS_STATUS_ASSOCIATED


class AccessPoint(NamedTuple):
    """A nearby Wi-Fi network.

    ``signal_percent`` (0-100) is always present. ``bssid``, ``frequency`` (MHz) and
    ``signal_dbm`` are filled whenever the daemon or the kernel's scan cache knows
    them. iwd reports one signal per network and no frequency: the BSSIDs come from
    its BasicServiceSet objects and the per-BSS frequency and dBm from the kernel
    cache, which holds what the last scan saw (use ``fresh=True`` to make it
    current); without them ``frequency`` is None and ``signal_dbm`` is the network's
    signal. NetworkManager reports no dBm, completed from the kernel cache the same
    way.

    ``seen_ms_ago`` says when that reading is from: how many milliseconds before
    the call returned the kernel heard this BSS. It is None when the kernel has no
    reading of it, which after ``fresh=True`` means the scan did not hear it and
    the daemon lists it from an earlier one. A scan sweeps its channels over
    several seconds, so the access points of one result were not all heard at one
    moment: somebody walking was in a different place for each, and this is what
    says how far back.
    """
    ssid: str
    bssid: str | None
    frequency: int | None
    signal_dbm: int | None
    signal_percent: int
    security: str
    connected: bool
    seen_ms_ago: int | None = None


class WifiScan(NamedTuple):
    """What `wifi_scan` found: the access points, and where it listened for them.

    ``access_points`` is what `scan_access_points` returns. ``swept`` is the
    frequencies, in MHz, the kernel announced as swept on the interface while
    the call waited for its scan. An access point on one of them that is not
    among ``access_points`` was listened for and not heard. One on a frequency
    that is not in it was not listened for at all, which is what a scan of some
    channels only, or a card with no 5 GHz, does to everything on the others.

    Nothing is in it that was not swept. A sweep that was aborted adds nothing,
    since the kernel names the frequencies it was asked to sweep and not how far
    it got, and neither does one whose announcement was lost: ``swept`` can fall
    short of what was swept, and never goes over. It is None where that cannot
    be told: without ``fresh=True``, since no scan is asked for and the daemon's
    view comes from scans the call did not see, and where the kernel cannot be
    listened to. An empty set is a scan that was listened to and swept nothing,
    which is what a refused one is: the daemon answers with its view from before.
    """
    access_points: list[AccessPoint]
    swept: frozenset[int] | None


class WifiDaemon(NamedTuple):
    """The Wi-Fi daemon `wifi_scan` asks, and whether it takes ``frequencies``.

    ``name`` is "iwd", "NetworkManager" or "wpa_supplicant": the first of them
    on D-Bus, in that order, which is the one `wifi_scan` asks. ``interface``
    is the interface it would scan, the one asked for or the first the daemon
    lists, and None when the daemon has none by that name: iwd has none for an
    interface it does not run as a station. `wifi_scan` raises
    `NoWifiInterface` for that one, and this is the way to ask first.
    ``takes_frequencies`` says whether a scan of some frequencies sweeps those
    only: under wpa_supplicant it does, and under iwd where the station has the
    debug interface that developer mode (``iwd -E``) adds. Under NetworkManager
    it never does.
    """
    name: str
    interface: str | None
    takes_frequencies: bool


class KernelBss(NamedTuple):
    """One entry of the kernel's scan cache (nl80211 GET_SCAN).

    ``heard`` is when the kernel last heard it, on the monotonic clock: the
    cache is read more than once during a scan, and an age only means something
    beside the moment it was read at. ``on_channel`` says the signal is known to
    have been measured on the channel the BSS is on, which is not a given: see
    `_keep_best`.
    """
    frequency: int | None
    signal_dbm: int | None
    ssid: str | None
    heard: float | None = None
    on_channel: bool = False


class NoWifiInterface(RuntimeError):
    """The Wi-Fi daemon has no interface to scan with: none by the name asked
    for, or, where no name was given, no Wi-Fi interface at all.

    Raised by `wifi_scan` and `scan_access_points`. Both used to answer with no
    access points, and that is what a street with no Wi-Fi on it answers: a
    name typed wrong, or a card unplugged half way, read as a place where
    nothing was heard, one scan after another. An empty list is a scan that
    heard nothing, and is only returned where there was an interface to hear
    with.

    ``daemon`` is the daemon that was asked, as `WifiDaemon.name` has it, and
    ``interface`` the name asked for, or None. The interface may well be there:
    what the daemon lacks is one it runs, which for iwd is one it runs as a
    station. `wifi_daemon` says beforehand whether it has one, and raises
    nothing if it has not.

    It is a RuntimeError, as the rest of what keeps a scan from being made is.
    """

    def __init__(self, daemon: str, interface: str | None = None) -> None:
        super().__init__(daemon, interface)
        self.daemon = daemon
        self.interface = interface

    def __str__(self) -> str:
        if self.interface is None:
            return f"{self.daemon} has no Wi-Fi interface to scan with"
        return f"{self.daemon} has no Wi-Fi interface named {self.interface!r} to scan with"


def scan_access_points(interface: str | None = None, fresh: bool = False) -> list[AccessPoint]:
    """
    Return the nearby Wi-Fi access points, strongest signal first, from the running
    Wi-Fi daemon (iwd, NetworkManager or wpa_supplicant, auto-detected).

    Reflects the daemon's current view. With ``fresh=True`` the daemon is asked to
    scan first and the call waits, up to 15 s, for that scan to finish. A scan
    takes seconds and does not hear everything at once, so each access point
    says how long before the call returned it was heard (``seen_ms_ago``).

    Requires the ``scan`` extra and a running daemon. A daemon that stops
    answering is given 10 s for each call and then raises RuntimeError, rather
    than holding the caller for good.

    :param interface: limit to this wireless interface; None uses the first one
        the daemon lists, whichever daemon it is.
    :param fresh: trigger a new scan before reading the results.
    :raises NoWifiInterface: as `wifi_scan` does, when the daemon has no such
        interface. An empty list is a scan that heard nothing.

    """
    return wifi_scan(interface, fresh).access_points


def wifi_scan(
    interface: str | None = None,
    fresh: bool = False,
    frequencies: Iterable[int] | None = None,
) -> WifiScan:
    """
    The access points `scan_access_points` returns, and the frequencies their
    scan swept (see `WifiScan`).

    With ``fresh=True`` the kernel is listened to while the scan goes on, and
    as each sweep finishes it says which frequencies the sweep covered. Without
    it no scan is asked for, and ``swept`` is None.

    ``frequencies`` asks for a scan of those only, in MHz, which is shorter by
    every channel it leaves out, at about a tenth of a second each. That is for
    the daemon to do, and two can be told: wpa_supplicant, and iwd started in
    developer mode (``iwd -E``), on the debug interface the mode adds.
    NetworkManager cannot, and neither can iwd otherwise: there every channel
    is swept, and ``swept`` says so. Either way the access points are the
    daemon's whole view, and on a channel the scan did not sweep that is what
    an earlier one heard: ``seen_ms_ago`` is None for those under iwd, which
    has the kernel let go of whatever a scan did not hear, and longer than the
    call took under wpa_supplicant, or None once the kernel has let them go too.

    :param interface: as for `scan_access_points`.
    :param fresh: as for `scan_access_points`.
    :param frequencies: with ``fresh=True``, the frequencies to sweep.
    :raises ValueError: for ``frequencies`` without ``fresh=True``, empty, or
        holding anything that is not a frequency in MHz.
    :raises NoWifiInterface: when the daemon has no interface by that name, or
        none at all where no name is given. Nothing was scanned then, and an
        empty list would say that a scan heard nothing.
    :raises RuntimeError: when no Wi-Fi daemon is on D-Bus, or the one there
        does not answer. `NoWifiInterface` is one of these.

    """
    chosen = _chosen(frequencies, fresh)
    if not _HAVE_JEEPNEY:  # pragma: no cover - only without the scan extra
        raise RuntimeError("Scanning needs the 'scan' extra: uv add 'ifpeek[scan]'")

    conn = open_dbus_connection(bus="SYSTEM")
    try:
        daemon = _daemon(conn)
        if daemon == _IWD:
            return _scan_iwd(conn, interface, fresh, chosen)
        if daemon == _NM:
            # RequestScan takes the networks to look for by name, and nothing
            # about channels: the frequencies chosen cannot be passed on.
            return _scan_networkmanager(conn, interface, fresh)
        return _scan_wpa_supplicant(conn, interface, fresh, chosen)
    finally:
        conn.close()


def wifi_daemon(interface: str | None = None) -> WifiDaemon:
    """
    Which Wi-Fi daemon `wifi_scan` asks for `interface`, and whether it can be
    told which frequencies to sweep (see `WifiDaemon`). The daemon is asked
    over D-Bus, and nothing is scanned.

    :param interface: as for `scan_access_points`.
    :raises RuntimeError: as `wifi_scan` does, when no Wi-Fi daemon is on D-Bus.

    """
    if not _HAVE_JEEPNEY:  # pragma: no cover - only without the scan extra
        raise RuntimeError("Scanning needs the 'scan' extra: uv add 'ifpeek[scan]'")

    conn = open_dbus_connection(bus="SYSTEM")
    try:
        daemon = _daemon(conn)
        if daemon == _IWD:
            objects = _get_managed_objects(conn)
            station_path = _select_iwd_station(objects, interface)
            if station_path is None:
                return WifiDaemon("iwd", None, False)
            station = objects[station_path]
            name = _prop(station.get(f"{_IWD}.Device", {}), "Name")
            return WifiDaemon("iwd", name, f"{_IWD}.StationDebug" in station)
        if daemon == _NM:
            return WifiDaemon("NetworkManager", _nm_wifi_interface(conn, interface), False)
        name = _wpas_interface(conn, interface)
        return WifiDaemon("wpa_supplicant", name, name is not None)
    finally:
        conn.close()


def _daemon(conn):
    """ The bus name of the Wi-Fi daemon to ask: the first of iwd,
    NetworkManager and wpa_supplicant on D-Bus, in that order. """
    for name in (_IWD, _NM, _WPAS):
        if _name_has_owner(conn, name):
            return name
    raise RuntimeError(
        "Scanning needs a Wi-Fi daemon on D-Bus, but none of iwd "
        "(net.connman.iwd), NetworkManager (org.freedesktop.NetworkManager), or "
        "wpa_supplicant (fi.w1.wpa_supplicant1) is running."
    )


def _chosen(frequencies, fresh):
    """ The frequencies a scan is to sweep, checked, or None for every one.

    Checked before the daemon is asked anything, so that a mistake of the
    caller's, a string of digits or a boolean, is a ValueError here and not
    whatever each daemon makes of it. """
    if frequencies is None:
        return None
    if not fresh:
        raise ValueError("frequencies are what a scan sweeps, so they need fresh=True")
    chosen = frozenset(frequencies)
    if not chosen:
        raise ValueError("no frequency to sweep")
    for one in chosen:
        if isinstance(one, bool) or not isinstance(one, int) or not 0 < one <= _MAX_FREQUENCY:
            raise ValueError(f"not a frequency in MHz: {one!r}")
    return chosen


# --- D-Bus plumbing ---------------------------------------------------------

class _DBusError(RuntimeError):
    def __init__(self, name, detail):
        super().__init__(f"D-Bus call failed: {detail}")
        self.name = name


def _call(conn, msg):
    """ Send `msg` and return its reply body, raising on a D-Bus error reply
    (jeepney returns an error *message* rather than raising, so we check it).

    Every call has `_DBUS_TIMEOUT` seconds to be answered. jeepney waits without
    limit unless told otherwise, so a daemon that hung, which a Wi-Fi daemon
    over a flaky driver does, held whoever asked for a scan for as long as it
    stayed hung, with nothing raised and nothing to catch. """
    try:
        reply = conn.send_and_get_reply(msg, timeout=_DBUS_TIMEOUT)
    except TimeoutError:
        raise RuntimeError(
            f"D-Bus call failed: no answer from the daemon in {_DBUS_TIMEOUT:g} s"
        ) from None
    if reply.header.message_type == MessageType.error:
        detail = reply.body[0] if reply.body else "unknown D-Bus error"
        raise _DBusError(reply.header.fields.get(HeaderFields.error_name), detail)
    return reply.body


def _name_has_owner(conn, name):
    """ True if `name` currently owns a D-Bus name (i.e. the daemon is running). """
    dbus = DBusAddress(
        "/org/freedesktop/DBus",
        bus_name="org.freedesktop.DBus",
        interface="org.freedesktop.DBus",
    )
    return _call(conn, new_method_call(dbus, "NameHasOwner", "s", (name,)))[0]


def _get_all_props(conn, bus_name, path, interface):
    """ org.freedesktop.DBus.Properties.GetAll -> {name: (signature, value)}. """
    props = DBusAddress(
        path, bus_name=bus_name, interface="org.freedesktop.DBus.Properties"
    )
    return _call(conn, new_method_call(props, "GetAll", "s", (interface,)))[0]


def _props_of_each(conn, bus_name, paths, interface):
    """ (path, properties) of each object of `paths` that is still there.

    A daemon names its access points in one call and each is read in another,
    and one can go between the two. That one is left out, and does not take the
    rest of the scan with it. Any other error is raised. """
    for path in paths:
        try:
            props = _get_all_props(conn, bus_name, path, interface)
        except _DBusError as exc:
            if exc.name not in _GONE:
                raise
            continue
        yield path, props


def _get_prop(conn, bus_name, path, interface, name):
    """ org.freedesktop.DBus.Properties.Get -> the value, variant unwrapped. """
    props = DBusAddress(
        path, bus_name=bus_name, interface="org.freedesktop.DBus.Properties"
    )
    value = _call(conn, new_method_call(props, "Get", "ss", (interface, name)))[0]
    return value[1] if isinstance(value, tuple) else value


def _prop(props, name, default=None):
    """ Read a value from a jeepney {name: (signature, value)} property dict. """
    value = props.get(name)
    return value[1] if value is not None else default


def _dbm_to_percent(dbm):
    """ Rough dBm -> 0-100 %: -100 dBm -> 0, -50 dBm (or stronger) -> 100. """
    return min(max(2 * (dbm + 100), 0), 100)


def _strongest_first(access_points):
    """ Order access points by signal, strongest first.

    By the percentage, which every backend has, and within one percentage by
    the dBm when it is known. The percentage alone is not an order: it is full
    from -50 dBm up, so an access point at -30 and one at -49 were both 100 and
    came out in whatever order the daemon happened to list them. """
    return sorted(
        access_points,
        key=lambda ap: (ap.signal_percent, ap.signal_dbm if ap.signal_dbm is not None else -1000),
        reverse=True,
    )


def _wait_until(done, timeout=_SCAN_TIMEOUT, interval=_POLL_INTERVAL, pause=None):
    """ Poll `done()` until it is true or `timeout` seconds pass. Returns whether
    it became true. Between two polls it sleeps, or calls `pause(interval)`,
    which is how the wait is spent listening to the kernel instead. """
    deadline = monotonic() + timeout
    while not done():
        if monotonic() >= deadline:
            return False
        (pause or sleep)(interval)
    return True


# --- kernel scan cache (nl80211, no root) -----------------------------------

def _kernel_scan_results(interface, swept=()) -> dict[str, KernelBss]:
    """ {bssid: KernelBss} from the kernel's scan cache for `interface`
    (NL80211_CMD_GET_SCAN, which unlike triggering a scan needs no privilege).
    Empty when the interface is unknown or nl80211 is unavailable. Entries expire
    about 30 s after the scan that produced them. `swept` is the frequencies of
    the sweep that has just finished, when that is why the cache is read. """
    try:
        return _parse_kernel_bss(_kernel_scan_dump(interface), monotonic(), swept)
    except Exception:
        return {}


@_outside_event_loops
def _kernel_scan_dump(interface):
    """ The raw NL80211_CMD_GET_SCAN dump for `interface`: a list of nl80211 messages. """
    with IPRoute() as ipr:
        indexes = ipr.link_lookup(ifname=interface)
    if not indexes:
        return []
    request = nl80211cmd()
    request["cmd"] = NL80211_NAMES["NL80211_CMD_GET_SCAN"]
    request["attrs"] = [["NL80211_ATTR_IFINDEX", indexes[0]]]
    nl = NL80211()
    try:
        nl.bind()
        return list(nl.nlm_request(
            request, msg_type=nl.prid, msg_flags=NLM_F_REQUEST | NLM_F_DUMP
        ))
    finally:
        nl.close()


def _parse_kernel_bss(messages, now=None, swept=()) -> dict[str, KernelBss]:
    """ Pick BSSID, frequency, signal, SSID and age out of GET_SCAN messages.

    `now` is the monotonic time the dump was made at: the kernel gives an age,
    and with it that becomes the moment each BSS was heard. `swept` is the
    frequencies of the sweep the dump comes after, if it comes after one: a BSS
    on one of them was measured on its own channel. So was the one the card is
    associated to, whatever was swept, as that entry is never cleared: see
    `_keep_best`. """
    results = {}
    for message in messages:
        bss = message.get_attr("NL80211_ATTR_BSS")
        if bss is None:
            continue
        bssid = bss.get_attr("NL80211_BSS_BSSID")
        if not bssid:
            continue
        frequency = bss.get_attr("NL80211_BSS_FREQUENCY")
        ago = bss.get_attr("NL80211_BSS_SEEN_MS_AGO")
        results[bssid.lower()] = KernelBss(
            frequency=frequency,
            signal_dbm=_mbm_to_dbm(bss.get_attr("NL80211_BSS_SIGNAL_MBM")),
            ssid=_ie_ssid(bss.get_attr("NL80211_BSS_INFORMATION_ELEMENTS")),
            heard=now - ago / 1000 if now is not None and isinstance(ago, int) else None,
            on_channel=(
                frequency in swept
                or bss.get_attr("NL80211_BSS_STATUS") == _BSS_ASSOCIATED
            ),
        )
    return results


def _keep_best(heard, reading):
    """ Add one reading of the kernel's cache to what has been heard so far,
    keeping one reading of each BSS: one taken on its own channel rather than
    one that was not, and of two alike the later.

    The later alone is not it. The kernel files a BSS under the channel its
    frames say it is on, whatever channel the card was tuned to when one
    arrived, and a strong access point is heard from far off its own: one on
    2462 MHz that measured -57 dBm in the sweep of its channel measured -93 dBm,
    36 dB less, in the sweep of other channels three and a half seconds later.
    The kernel does not let such a frame change the signal of an entry it
    holds. But iwd has each sweep clear the cache of the one before, so by then
    the kernel held nothing of that access point, made a new entry of the weak
    frame, and that was what a read at the end of the scan returned.

    An entry that has left the cache since stays here as it was last read. """
    for bssid, bss in reading.items():
        known = heard.get(bssid)
        if known is None or _standing(bss) >= _standing(known):
            heard[bssid] = bss


def _standing(bss):
    """ What one reading of a BSS is preferred to another by. """
    return bss.on_channel, bss.heard if bss.heard is not None else float("-inf")


def _ms_ago(cached, now):
    """ How long before `now` a cache entry was heard, in whole milliseconds, or
    None when either is unknown. """
    if cached is None or cached.heard is None or now is None:
        return None
    return max(0, round((now - cached.heard) * 1000))


@_outside_event_loops
def _scan_group():
    """ The id of the netlink group nl80211 announces scans on. """
    nl = NL80211()
    try:
        nl.bind()
        return nl.mcast_groups["scan"]
    finally:
        nl.close()


def _scan_events(interface):
    """ A socket that becomes readable whenever the kernel starts or finishes a
    scan, and the index of `interface`, which is what tells its sweeps from
    another card's. (None, None) when they are not to be had: no nl80211, no
    such interface, or not allowed.

    A socket of our own, read with recv(), and pyroute2 only to find the group:
    its sockets keep what they read in a queue of their own, where select()
    cannot see it, which is why watch() has its own too. Joining the group
    needs no privilege. """
    try:
        index = if_nametoindex(interface)
        group = _scan_group()
        events = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC)
        try:
            events.bind((0, 0))
            events.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group)
        except BaseException:
            events.close()
            raise
        return events, index
    except Exception:
        return None, None


def _sweep_over(data, index):
    """ What a datagram from nl80211's scan group says is over on the interface
    of index `index`: the frequencies, in MHz, of the sweep that finished there.
    None when it says anything else: a sweep starting, or one on another card.

    A sweep that was aborted is over too, and what it heard is in the cache all
    the same, but how far it got is not said. The frequencies the kernel names
    are the ones it was asked to sweep, and of an aborted scan <linux/nl80211.h>
    promises only that "partial scan results may be available". So it comes
    back with none of them, as an announcement that names none does. """
    if len(data) <= _NLMSG_HEADER or data[_NLMSG_HEADER] not in _SWEEP_OVER:
        return None
    interface, frequencies = None, set()
    offset = _NLMSG_HEADER + _GENL_HEADER
    while offset + 4 <= len(data):
        length, kind = unpack_from("=HH", data, offset)
        if length < 4:
            break
        end = min(offset + length, len(data))
        kind &= _NLA_TYPE_MASK
        if kind == _ATTR_IFINDEX and end - offset >= 8:
            interface = unpack_from("=I", data, offset + 4)[0]
        elif kind == _ATTR_SCAN_FREQUENCIES:
            # An attribute of eight bytes for each frequency, the last four the MHz.
            frequencies.update(
                unpack_from("=I", data, inner + 4)[0] for inner in range(offset + 4, end - 7, 8)
            )
        offset += (length + 3) & ~3
    if interface != index:
        return None
    return frozenset(frequencies) if data[_NLMSG_HEADER] == _SWEEP_DONE else frozenset()


def _sweep_finished(events, index, timeout):
    """ Wait up to `timeout` seconds for the kernel to say that a sweep is over
    on the interface of index `index`, and return the frequencies it covered,
    coming back at once: none of them when it is over and they cannot be told.
    None when no sweep finished meanwhile. Without a socket to hear it on, this
    only waits. """
    if events is None:
        sleep(timeout)
        return None
    if not select([events], [], [], timeout)[0]:
        return None
    try:
        data = events.recv(_NETLINK_BUFFER)
    except OSError:
        # The socket overran. Something happened, and reading the cache is how
        # to find out what.
        return frozenset()
    return _sweep_over(data, index)


class _Sweeps:
    """ One card's sweeps, listened to for as long as a scan is waited for, and
    the frequencies the finished ones covered.

    Opened before the scan is asked for, so that none of its sweeps can finish
    unheard, and closed when the wait is over. ``swept`` is what
    `WifiScan.swept` says, and None where the kernel cannot be listened to:
    with no card named, or no socket to be had. """

    def __init__(self, device):
        self.events, self.index = _scan_events(device) if device else (None, None)
        self._covered = set()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        if self.events is not None:
            self.events.close()

    def wait(self, timeout):
        """ `_sweep_finished` on this card, keeping what the sweep covered. """
        over = _sweep_finished(self.events, self.index, timeout)
        if over:
            self._covered |= over
        return over

    @property
    def swept(self):
        return None if self.events is None else frozenset(self._covered)


def _mbm_to_dbm(value):
    """ NL80211_BSS_SIGNAL_MBM is 100 * dBm; pyroute2 wraps it in a dict. """
    if isinstance(value, dict):
        value = value.get("VALUE")
    return round(value / 100) if isinstance(value, (int, float)) else None


def _ie_ssid(elements):
    """ The SSID from pyroute2's decoded information elements, if any. """
    if not isinstance(elements, dict):
        return None
    ssid = elements.get("SSID")
    if isinstance(ssid, (bytes, bytearray)):
        return bytes(ssid).decode("utf-8", "replace")
    return ssid if isinstance(ssid, str) else None


def _fill_from_kernel(access_points, kernel, now=None):
    """ Complete the frequency / dBm a backend left None from the kernel cache,
    matched by BSSID, and say how long before `now` the kernel heard each. """
    filled = []
    for ap in access_points:
        cached = kernel.get(ap.bssid.lower()) if ap.bssid else None
        if cached is None:
            filled.append(ap)
            continue
        filled.append(ap._replace(
            frequency=ap.frequency if ap.frequency is not None else cached.frequency,
            signal_dbm=ap.signal_dbm if ap.signal_dbm is not None else cached.signal_dbm,
            seen_ms_ago=_ms_ago(cached, now),
        ))
    return filled


def _connected_bssid(interface):
    """ BSSID of the access point `interface` is associated to, or None. """
    try:
        return (access_point_mac_address(interface) or "").lower() or None
    except Exception:
        return None


# --- iwd backend ------------------------------------------------------------

def _scan_iwd(conn, interface, fresh=False, frequencies=None):
    objects = _get_managed_objects(conn)
    station_path = _select_iwd_station(objects, interface)
    if station_path is None:
        # No station, no scan. It used to be a scan that heard nothing.
        raise NoWifiInterface("iwd", interface)
    device = _prop(objects.get(station_path, {}).get(f"{_IWD}.Device", {}), "Name")
    heard, swept = {}, None
    if fresh:
        # Chosen channels only on the debug interface, which a station has in
        # developer mode and not otherwise; without it, every channel.
        debug = f"{_IWD}.StationDebug" in objects.get(station_path, {})
        heard, swept = _iwd_request_scan(
            conn, station_path, device, frequencies if debug else None
        )
        objects = _get_managed_objects(conn)  # BSS objects are rebuilt after a scan
    if device:
        # And once at the end, scan or no scan: the cache as it stands, which
        # after a scan adds the card's own access point as it is heard now, and
        # whatever the kernel's announcements did not bring.
        _keep_best(heard, _kernel_scan_results(device))
    ordered = _get_ordered_networks(conn, station_path)
    access_points = _iwd_access_points(
        ordered,
        objects,
        _iwd_bss_by_network(objects),
        heard,
        _connected_bssid(device) if device else None,
        monotonic(),
    )
    return WifiScan(access_points, swept)


def _get_managed_objects(conn):
    manager = DBusAddress(
        "/", bus_name=_IWD, interface="org.freedesktop.DBus.ObjectManager"
    )
    return _call(conn, new_method_call(manager, "GetManagedObjects"))[0]


def _get_ordered_networks(conn, station_path):
    station = DBusAddress(station_path, bus_name=_IWD, interface=f"{_IWD}.Station")
    return _call(conn, new_method_call(station, "GetOrderedNetworks"))[0]


def _iwd_request_scan(conn, station_path, device=None, frequencies=None):
    """ Ask iwd to scan, wait until its Scanning flag drops, and return what the
    kernel heard on `device` meanwhile, {bssid: KernelBss}, with the frequencies
    it said were swept, as `WifiScan.swept` has them (best effort: a refused
    request or a timeout just means the current view is used).

    With `frequencies`, those only, through the scan of the debug interface:
    it raises the same Scanning flag and drops it the same way, and iwd keeps
    what earlier scans heard on the other channels.

    The cache is read each time the kernel says a sweep is over: it then holds
    that sweep whole, and goes on holding it until the next one is over. Where
    the kernel cannot be listened to, the cache is read at every poll of the
    flag instead. That still catches each sweep whole, so long as the one after
    it lasts longer than the wait between two polls, but not which channels it
    was of, so there the later of two readings is the one kept. """
    heard = {}
    station = DBusAddress(station_path, bus_name=_IWD, interface=f"{_IWD}.Station")
    if frequencies:
        debug = DBusAddress(station_path, bus_name=_IWD, interface=f"{_IWD}.StationDebug")
        request = new_method_call(debug, "Scan", "aq", (sorted(frequencies),))
    else:
        request = new_method_call(station, "Scan")
    with _Sweeps(device) as sweeps:
        try:
            _call(conn, request)
            deadline = monotonic() + _SCAN_TIMEOUT
            wait = _POLL_INTERVAL
            while _get_prop(conn, _IWD, station_path, f"{_IWD}.Station", "Scanning"):
                if monotonic() >= deadline:
                    break
                over = sweeps.wait(wait)
                if device and (over is not None or sweeps.events is None):
                    _keep_best(heard, _kernel_scan_results(device, over or ()))
                # iwd drops its flag a moment after the kernel announces the last
                # sweep, so after an announcement the flag is looked at again soon.
                wait = _POLL_INTERVAL if over is None else _SETTLE_INTERVAL
        except RuntimeError:
            pass
    return heard, sweeps.swept


def _select_iwd_station(objects, interface):
    for path, interfaces in objects.items():
        if f"{_IWD}.Station" not in interfaces:
            continue
        if interface is None:
            return path
        if _prop(interfaces.get(f"{_IWD}.Device", {}), "Name") == interface:
            return path
    return None


def _iwd_bss_by_network(objects):
    """ {network object path: [bssid, ...]} from iwd's BasicServiceSet objects,
    which live right under their network's object path. """
    result = {}
    for path, interfaces in objects.items():
        bss = interfaces.get(f"{_IWD}.BasicServiceSet")
        if bss is None:
            continue
        address = _prop(bss, "Address")
        if address:
            result.setdefault(path.rsplit("/", 1)[0], []).append(address.lower())
    return result


def _iwd_access_points(
    ordered, objects, bss_by_network=None, kernel=None, connected_bssid=None, now=None
):
    bss_by_network = bss_by_network or {}
    kernel = kernel or {}
    access_points = []
    for net_path, signal in ordered:
        net = objects.get(net_path, {}).get(f"{_IWD}.Network", {})
        network_dbm = round(signal / 100)  # iwd reports 100 * dBm, per network
        ssid = _prop(net, "Name", "")
        security = _prop(net, "Type", "")
        connected = _prop(net, "Connected", False)
        for bssid in bss_by_network.get(net_path) or [None]:
            cached = kernel.get(bssid) if bssid else None
            dbm = cached.signal_dbm if cached and cached.signal_dbm is not None else network_dbm
            # A connected network with several BSSs: only the associated one is "connected".
            this_one = connected_bssid is None or bssid is None or bssid == connected_bssid
            access_points.append(AccessPoint(
                ssid=ssid,
                bssid=bssid,
                frequency=cached.frequency if cached else None,
                signal_dbm=dbm,
                signal_percent=_dbm_to_percent(dbm),
                security=security,
                connected=connected and this_one,
                seen_ms_ago=_ms_ago(cached, now),
            ))
    return _strongest_first(access_points)


# --- NetworkManager backend -------------------------------------------------

def _scan_networkmanager(conn, interface, fresh=False):
    for dev_path in _nm_get_devices(conn):
        dev = _get_all_props(conn, _NM, dev_path, f"{_NM}.Device")
        if _prop(dev, "DeviceType") != _NM_DEVICE_TYPE_WIFI:
            continue
        name = _prop(dev, "Interface")
        if interface is not None and name != interface:
            continue
        swept = _nm_request_scan(conn, dev_path, name) if fresh else None
        wireless = _get_all_props(conn, _NM, dev_path, f"{_NM}.Device.Wireless")
        active = _prop(wireless, "ActiveAccessPoint")
        found = []
        paths = _nm_get_access_points(conn, dev_path)
        for ap_path, props in _props_of_each(conn, _NM, paths, f"{_NM}.AccessPoint"):
            found.append(_nm_access_point(props, ap_path == active))
        # One device, the one asked for or the first Wi-Fi one, as the iwd
        # backend does. Every device used to be read and their lists put
        # together, so with two cards each access point was there twice.
        kernel = _kernel_scan_results(name) if name else {}
        return WifiScan(_strongest_first(_fill_from_kernel(found, kernel, monotonic())), swept)
    raise NoWifiInterface("NetworkManager", interface)


def _nm_get_devices(conn):
    nm = DBusAddress(_NM_PATH, bus_name=_NM, interface=_NM)
    return _call(conn, new_method_call(nm, "GetDevices"))[0]


def _nm_wifi_interface(conn, interface):
    """ The Wi-Fi interface `_scan_networkmanager` would scan, the one asked
    for or the first, or None if NetworkManager has no such device. """
    for dev_path in _nm_get_devices(conn):
        dev = _get_all_props(conn, _NM, dev_path, f"{_NM}.Device")
        if _prop(dev, "DeviceType") != _NM_DEVICE_TYPE_WIFI:
            continue
        name = _prop(dev, "Interface")
        if interface is None or name == interface:
            return name
    return None


def _nm_get_access_points(conn, dev_path):
    wireless = DBusAddress(dev_path, bus_name=_NM, interface=f"{_NM}.Device.Wireless")
    return _call(conn, new_method_call(wireless, "GetAllAccessPoints"))[0]


def _nm_request_scan(conn, dev_path, device=None):
    """ Ask NetworkManager to scan the device and wait for LastScan to move
    (best effort: NM refuses scans requested too soon after the previous one),
    listening to the kernel meanwhile. Returns the frequencies it said were
    swept on `device`, as `WifiScan.swept` has them. """
    iface = f"{_NM}.Device.Wireless"
    wireless = DBusAddress(dev_path, bus_name=_NM, interface=iface)
    with _Sweeps(device) as sweeps:
        try:
            before = _get_prop(conn, _NM, dev_path, iface, "LastScan")
            _call(conn, new_method_call(wireless, "RequestScan", "a{sv}", ({},)))
            _wait_until(
                lambda: _get_prop(conn, _NM, dev_path, iface, "LastScan") != before,
                pause=sweeps.wait,
            )
        except RuntimeError:
            pass
    return sweeps.swept


def _nm_access_point(props, connected):
    """ Build an AccessPoint from NetworkManager AccessPoint properties. """
    bssid = _prop(props, "HwAddress")
    return AccessPoint(
        ssid=_decode_ssid(_prop(props, "Ssid", b"")),
        # NetworkManager writes an address in capitals. The other two backends
        # give it in lower case, and so does access_point_mac_address(): one
        # access point has to be one string whichever daemon saw it.
        bssid=bssid.lower() if bssid else None,
        frequency=_prop(props, "Frequency"),
        signal_dbm=None,  # NM only exposes a percentage; completed from the kernel cache
        signal_percent=int(_prop(props, "Strength", 0)),
        security=_nm_security(
            _prop(props, "Flags", 0), _prop(props, "WpaFlags", 0), _prop(props, "RsnFlags", 0)
        ),
        connected=connected,
    )


def _decode_ssid(raw):
    """ NM's Ssid is a byte array (`ay`); decode to text. """
    return bytes(raw).decode("utf-8", "replace")


def _format_mac(raw):
    """ Format a 6-byte MAC (jeepney `ay`) as a lowercase colon-separated string. """
    return ":".join(f"{b:02x}" for b in bytes(raw))


def _nm_security(flags, wpa_flags, rsn_flags):
    """ open / wep / psk / 8021x from an access point's Flags, WpaFlags and RsnFlags.

    WEP is in neither WpaFlags nor RsnFlags: an access point that asks for a key
    and speaks no WPA at all says so with the privacy bit of Flags and nothing
    else. Read without it, a WEP network was "open". And a network that offers
    only SAE, which is WPA3 with a passphrase, is "psk" like the WPA2 one it
    replaces, as the wpa_supplicant backend calls it. """
    security = wpa_flags | rsn_flags
    if security == 0:
        return "wep" if flags & _NM_AP_PRIVACY else "open"
    if security & (_NM_SEC_8021X | _NM_SEC_SUITE_B):
        return "8021x"
    if security & (_NM_SEC_PSK | _NM_SEC_SAE):
        return "psk"
    return "secured"


# --- wpa_supplicant backend -------------------------------------------------

def _scan_wpa_supplicant(conn, interface, fresh=False, frequencies=None):
    root = _get_all_props(conn, _WPAS, _WPAS_PATH, _WPAS)
    for iface_path in _prop(root, "Interfaces", []):
        iface = _get_all_props(conn, _WPAS, iface_path, f"{_WPAS}.Interface")
        name = _prop(iface, "Ifname")
        if interface is not None and name != interface:
            continue
        swept = None
        if fresh:
            swept = _wpas_request_scan(conn, iface_path, name, frequencies)
            iface = _get_all_props(conn, _WPAS, iface_path, f"{_WPAS}.Interface")  # BSSs refreshed
        current = _prop(iface, "CurrentBSS")
        access_points = []
        paths = _prop(iface, "BSSs", [])
        for bss_path, bss in _props_of_each(conn, _WPAS, paths, f"{_WPAS}.BSS"):
            access_points.append(_wpas_access_point(bss, bss_path == current))
        # wpa_supplicant reports the frequency and the dBm itself. The kernel
        # is asked only for when it heard each of them.
        kernel = _kernel_scan_results(name) if name else {}
        now = monotonic()
        access_points = [
            ap._replace(seen_ms_ago=_ms_ago(kernel.get(ap.bssid), now)) for ap in access_points
        ]
        # One interface, the one asked for or the first, as the other backends do.
        return WifiScan(_strongest_first(access_points), swept)
    raise NoWifiInterface("wpa_supplicant", interface)


def _wpas_interface(conn, interface):
    """ The interface `_scan_wpa_supplicant` would scan, the one asked for or
    the first, or None if wpa_supplicant has no such interface. """
    root = _get_all_props(conn, _WPAS, _WPAS_PATH, _WPAS)
    for iface_path in _prop(root, "Interfaces", []):
        iface = _get_all_props(conn, _WPAS, iface_path, f"{_WPAS}.Interface")
        name = _prop(iface, "Ifname")
        if interface is None or name == interface:
            return name
    return None


def _wpas_request_scan(conn, iface_path, device=None, frequencies=None):
    """ Ask wpa_supplicant for an active scan, of `frequencies` only if given,
    and wait for Scanning to drop (best effort: a refused request just means
    the current view is used), listening to the kernel meanwhile. Returns the
    frequencies it said were swept on `device`, as `WifiScan.swept` has them. """
    interface = f"{_WPAS}.Interface"
    iface = DBusAddress(iface_path, bus_name=_WPAS, interface=interface)
    options = {"Type": ("s", "active")}
    if frequencies:
        # A channel is asked for by its centre and its width, both in MHz.
        # wpa_supplicant 2.12 reads the centre and nothing else.
        options["Channels"] = ("a(uu)", [(one, _CHANNEL_WIDTH) for one in sorted(frequencies)])
    with _Sweeps(device) as sweeps:
        try:
            _call(conn, new_method_call(iface, "Scan", "a{sv}", (options,)))
            _wait_until(
                lambda: not _get_prop(conn, _WPAS, iface_path, interface, "Scanning"),
                pause=sweeps.wait,
            )
        except RuntimeError:
            pass
    return sweeps.swept


def _wpas_access_point(bss, connected):
    """ Build an AccessPoint from wpa_supplicant BSS properties (Signal is dBm). """
    dbm = _prop(bss, "Signal")
    dbm = int(dbm) if dbm is not None else None
    bssid = _prop(bss, "BSSID")
    return AccessPoint(
        ssid=_decode_ssid(_prop(bss, "SSID", b"")),
        bssid=_format_mac(bssid) if bssid is not None else None,
        frequency=_prop(bss, "Frequency"),
        signal_dbm=dbm,
        signal_percent=_dbm_to_percent(dbm) if dbm is not None else 0,
        security=_wpas_security(bss),
        connected=connected,
    )


def _wpas_security(bss):
    """ open / wep / psk / 8021x from the BSS's RSN/WPA KeyMgmt and Privacy. """
    key_mgmt = list(_prop(_prop(bss, "RSN", {}), "KeyMgmt", []))
    key_mgmt += list(_prop(_prop(bss, "WPA", {}), "KeyMgmt", []))
    joined = " ".join(key_mgmt).lower()
    if not key_mgmt:
        return "wep" if _prop(bss, "Privacy", False) else "open"
    if "eap" in joined:
        return "8021x"
    if "psk" in joined or "sae" in joined:
        return "psk"
    return "secured"
