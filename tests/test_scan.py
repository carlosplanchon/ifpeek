"""Tests for Wi-Fi scanning (iwd, NetworkManager and wpa_supplicant backends).

The D-Bus and netlink boundaries are mocked at the module's seams, so these run anywhere
jeepney is installed. The NetworkManager and wpa_supplicant backends are unit-tested
against their documented D-Bus shapes (no live daemon here). A skip-guarded smoke test
hits a live daemon if one is reachable.
"""

import asyncio
import errno
import pickle
import struct
import threading

import pytest

pytest.importorskip("jeepney")  # the `scan` extra

import ifpeek
from ifpeek import scan

from jeepney import MessageType
from jeepney.low_level import HeaderFields


class _Header:
    def __init__(self, message_type):
        self.message_type = message_type
        self.fields = {}


class _Reply:
    def __init__(self, body, message_type=MessageType.method_return):
        self.body = body
        self.header = _Header(message_type)


class _Conn:
    def __init__(self, reply=None):
        self._reply = reply
        self.timeouts = []

    def send_and_get_reply(self, msg, *, timeout=None):
        self.timeouts.append(timeout)
        return self._reply

    def close(self):
        pass


class _SeqConn:
    """A connection that answers successive calls from a list of replies. A
    reply that is an exception is raised instead, as a call nobody answered is."""

    def __init__(self, replies):
        self._replies = list(replies)
        self.sent = []

    def send_and_get_reply(self, msg, *, timeout=None):
        self.sent.append(msg)
        reply = self._replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def close(self):
        pass


class _Msg:
    """A stand-in for a pyroute2 netlink message / nested attribute."""

    def __init__(self, attrs):
        self._attrs = attrs

    def get_attr(self, name):
        return self._attrs.get(name)


class _Events:
    """The socket the kernel announces scans on: recv() hands out canned
    datagrams, an exception among them being raised instead."""

    def __init__(self, *datagrams):
        self._datagrams = list(datagrams)
        self.bound = self.joined = None
        self.closed = False

    def bind(self, address):
        self.bound = address

    def setsockopt(self, level, option, value):
        self.joined = (level, option, value)

    def recv(self, size):
        datagram = self._datagrams.pop(0)
        if isinstance(datagram, BaseException):
            raise datagram
        return datagram

    def close(self):
        self.closed = True


def _attribute(kind, payload):
    """One netlink attribute: its length, its type, and the payload padded to
    four bytes."""
    return struct.pack("=HH", 4 + len(payload), kind) + payload + bytes(-len(payload) % 4)


_TRIGGERED, _RESULTS, _ABORTED = 33, 34, 35  # NL80211_CMD_TRIGGER_SCAN, _NEW_SCAN_RESULTS, _SCAN_ABORTED
_NESTED = 0x8000  # NLA_F_NESTED, which a kernel may set on an attribute made of attributes


def _announcement(command, frequencies=(), index=4, nested=0):
    """What nl80211 sends its scan group when a sweep starts or ends, laid out
    as Linux 7.3 was watched sending it for a scan of iwd's: 16 bytes of netlink
    header, the command, a version and two reserved bytes, and then these seven
    attributes, in this order and with no flag on the two made of attributes."""
    swept = b"".join(
        _attribute(position, struct.pack("=I", frequency))
        for position, frequency in enumerate(frequencies)
    )
    return (
        bytes(16) + bytes([command, 1, 0, 0])
        + _attribute(1, struct.pack("=I", 0))            # NL80211_ATTR_WIPHY
        + _attribute(3, struct.pack("=I", index))        # NL80211_ATTR_IFINDEX
        + _attribute(153, struct.pack("=Q", 1))          # NL80211_ATTR_WDEV
        + _attribute(45 | nested, _attribute(0, b""))    # NL80211_ATTR_SCAN_SSIDS: any network
        + _attribute(44 | nested, swept)                 # NL80211_ATTR_SCAN_FREQUENCIES
        + _attribute(42, bytes(12))                      # NL80211_ATTR_IE
        + _attribute(158, struct.pack("=I", 0x4002))     # NL80211_ATTR_SCAN_FLAGS: flush, among them
    )


def _entry(bssid, frequency, dbm, ago, associated=False):
    """One BSS of a dump of the kernel's cache, as pyroute2 hands it over."""
    bss = {
        "NL80211_BSS_BSSID": bssid,
        "NL80211_BSS_FREQUENCY": frequency,
        "NL80211_BSS_SIGNAL_MBM": {"VALUE": dbm * 100},
        "NL80211_BSS_SEEN_MS_AGO": ago,
    }
    if associated:
        bss["NL80211_BSS_STATUS"] = 1  # NL80211_BSS_STATUS_ASSOCIATED
    return _Msg({"NL80211_ATTR_BSS": _Msg(bss)})


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(scan, "sleep", lambda seconds: None)


# --- backend dispatch / detection -------------------------------------------

class TestDispatch:
    def _detect(self, monkeypatch, iwd=False, nm=False, wpas=False):
        monkeypatch.setattr(scan, "open_dbus_connection", lambda bus=None: _Conn())
        owners = {scan._IWD: iwd, scan._NM: nm, scan._WPAS: wpas}
        monkeypatch.setattr(scan, "_name_has_owner", lambda conn, name: owners[name])

    def test_uses_iwd_when_present(self, monkeypatch):
        self._detect(monkeypatch, iwd=True)
        monkeypatch.setattr(
            scan,
            "_scan_iwd",
            lambda conn, iface, fresh=False, frequencies=None: scan.WifiScan(["iwd-result", fresh], None),
        )
        assert ifpeek.scan_access_points() == ["iwd-result", False]

    def test_passes_fresh_to_the_backend(self, monkeypatch):
        self._detect(monkeypatch, iwd=True)
        monkeypatch.setattr(
            scan,
            "_scan_iwd",
            lambda conn, iface, fresh=False, frequencies=None: scan.WifiScan([iface, fresh], None),
        )
        assert ifpeek.scan_access_points("wlan0", fresh=True) == ["wlan0", True]

    def test_passes_the_frequencies_chosen_to_the_daemons_that_can_be_told(self, monkeypatch):
        asked = []

        def backend(name):
            def scanned(conn, iface, fresh=False, frequencies=None):
                asked.append((name, frequencies))
                return scan.WifiScan([], None)

            return scanned

        for daemon in ("iwd", "nm", "wpas"):
            self._detect(monkeypatch, **{daemon: True})
            monkeypatch.setattr(scan, "_scan_iwd", backend("iwd"))
            monkeypatch.setattr(scan, "_scan_networkmanager", backend("nm"))
            monkeypatch.setattr(scan, "_scan_wpa_supplicant", backend("wpas"))
            ifpeek.wifi_scan("wlan0", fresh=True, frequencies=[5180, 2412, 2412])
        # NetworkManager cannot be told: it is not asked.
        chosen = frozenset({2412, 5180})
        assert asked == [("iwd", chosen), ("nm", None), ("wpas", chosen)]

    @pytest.mark.parametrize(
        ("fresh", "frequencies", "complaint"),
        [
            (False, [2412], "need fresh=True"),
            (True, [], "no frequency to sweep"),
            (True, [2412, True], "not a frequency"),
            (True, [0], "not a frequency"),
            (True, [65536], "not a frequency"),  # iwd's are 16-bit
            (True, [2412.0], "not a frequency"),
            (True, "2412", "not a frequency"),
        ],
    )
    def test_frequencies_are_checked_before_any_daemon_is_asked(self, monkeypatch, fresh, frequencies, complaint):
        monkeypatch.setattr(scan, "open_dbus_connection", lambda bus=None: pytest.fail("asked"))
        with pytest.raises(ValueError, match=complaint):
            ifpeek.wifi_scan("wlan0", fresh=fresh, frequencies=frequencies)

    def test_uses_networkmanager_when_iwd_absent(self, monkeypatch):
        self._detect(monkeypatch, iwd=False, nm=True)
        monkeypatch.setattr(
            scan, "_scan_networkmanager", lambda conn, iface, fresh=False: scan.WifiScan(["nm-result"], None)
        )
        assert ifpeek.scan_access_points() == ["nm-result"]

    def test_uses_wpa_supplicant_when_others_absent(self, monkeypatch):
        self._detect(monkeypatch, wpas=True)
        monkeypatch.setattr(
            scan,
            "_scan_wpa_supplicant",
            lambda conn, iface, fresh=False, frequencies=None: scan.WifiScan(["wpas-result"], None),
        )
        assert ifpeek.scan_access_points() == ["wpas-result"]

    def test_wifi_scan_says_what_its_scan_swept_as_well(self, monkeypatch):
        # The same scan as scan_access_points(), from whichever daemon answers,
        # with the frequencies swept beside the access points.
        found = scan.WifiScan(["wpas-result"], frozenset({2412, 5180}))
        self._detect(monkeypatch, wpas=True)
        monkeypatch.setattr(
            scan, "_scan_wpa_supplicant", lambda conn, iface, fresh=False, frequencies=None: found
        )
        assert ifpeek.wifi_scan("wlan0", fresh=True) == found
        assert ifpeek.wifi_scan("wlan0", fresh=True).swept == {2412, 5180}

    def test_raises_when_no_daemon(self, monkeypatch):
        self._detect(monkeypatch, iwd=False, nm=False)
        with pytest.raises(RuntimeError, match="Wi-Fi daemon on D-Bus"):
            ifpeek.scan_access_points()
        with pytest.raises(RuntimeError, match="Wi-Fi daemon on D-Bus"):
            ifpeek.wifi_scan()
        with pytest.raises(RuntimeError, match="Wi-Fi daemon on D-Bus"):
            ifpeek.wifi_daemon()


# --- which daemon answers, and whether it takes frequencies -----------------

class TestWifiDaemon:
    def _detect(self, monkeypatch, daemon):
        monkeypatch.setattr(scan, "open_dbus_connection", lambda bus=None: _Conn())
        monkeypatch.setattr(scan, "_name_has_owner", lambda conn, name: name == daemon)

    def test_iwd_takes_them_where_the_station_has_the_debug_interface(self, monkeypatch):
        self._detect(monkeypatch, scan._IWD)
        station = _IWD_OBJECTS["/iwd/0/4"]
        debug = {"/iwd/0/4": {**station, "net.connman.iwd.StationDebug": {}}}
        monkeypatch.setattr(scan, "_get_managed_objects", lambda conn: debug)
        assert ifpeek.wifi_daemon("wlan0") == ifpeek.WifiDaemon("iwd", "wlan0", True)
        assert ifpeek.wifi_daemon() == ifpeek.WifiDaemon("iwd", "wlan0", True)

    def test_iwd_otherwise_sweeps_every_channel(self, monkeypatch):
        self._detect(monkeypatch, scan._IWD)
        monkeypatch.setattr(scan, "_get_managed_objects", lambda conn: _IWD_OBJECTS)
        assert ifpeek.wifi_daemon("wlan0") == ifpeek.WifiDaemon("iwd", "wlan0", False)
        # And an interface it does not run as a station is none of its own.
        assert ifpeek.wifi_daemon("wlan1") == ifpeek.WifiDaemon("iwd", None, False)

    def test_networkmanager_never_takes_them(self, monkeypatch):
        self._detect(monkeypatch, scan._NM)
        TestNetworkManagerBackend()._patch(
            monkeypatch,
            devices=["/dev/eth0", "/dev/wlan0"],
            dev_props={
                "/dev/eth0": {"DeviceType": ("u", 1), "Interface": ("s", "eth0")},
                "/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")},
            },
            wireless_props={},
            ap_lists={},
            ap_props={},
        )
        assert ifpeek.wifi_daemon() == ifpeek.WifiDaemon("NetworkManager", "wlan0", False)
        assert ifpeek.wifi_daemon("wlan0") == ifpeek.WifiDaemon("NetworkManager", "wlan0", False)
        assert ifpeek.wifi_daemon("eth0") == ifpeek.WifiDaemon("NetworkManager", None, False)

    def test_wpa_supplicant_takes_them_on_an_interface_it_runs(self, monkeypatch):
        self._detect(monkeypatch, scan._WPAS)
        TestWpaSupplicantBackend()._patch(
            monkeypatch,
            root={"Interfaces": ("ao", ["/iface/0", "/iface/1"])},
            iface_props={
                "/iface/0": {"Ifname": ("s", "wlan0")},
                "/iface/1": {"Ifname": ("s", "wlan1")},
            },
            bss_props={},
        )
        assert ifpeek.wifi_daemon() == ifpeek.WifiDaemon("wpa_supplicant", "wlan0", True)
        assert ifpeek.wifi_daemon("wlan1") == ifpeek.WifiDaemon("wpa_supplicant", "wlan1", True)
        assert ifpeek.wifi_daemon("wlan2") == ifpeek.WifiDaemon("wpa_supplicant", None, False)

    def test_the_daemon_asked_is_the_one_wifi_scan_asks(self, monkeypatch):
        # NetworkManager and wpa_supplicant both on the bus: NetworkManager
        # answers, as it does for a scan, and it cannot be told.
        monkeypatch.setattr(scan, "open_dbus_connection", lambda bus=None: _Conn())
        monkeypatch.setattr(scan, "_name_has_owner", lambda conn, name: name != scan._IWD)
        monkeypatch.setattr(scan, "_nm_wifi_interface", lambda conn, interface: "wlan0")
        assert ifpeek.wifi_daemon("wlan0").name == "NetworkManager"


# --- an interface the daemon does not have ----------------------------------

_DAEMONS = [(scan._IWD, "iwd"), (scan._NM, "NetworkManager"), (scan._WPAS, "wpa_supplicant")]


class TestNoWifiInterface:
    def _daemon(self, monkeypatch, daemon, wifi=True):
        """ `daemon` on the bus, with wlan0 and nobody on the air, or with no
        Wi-Fi interface at all. """
        monkeypatch.setattr(scan, "open_dbus_connection", lambda bus=None: _Conn())
        monkeypatch.setattr(scan, "_name_has_owner", lambda conn, name: name == daemon)
        if daemon == scan._IWD:
            station = {"/iwd/0/4": _IWD_OBJECTS["/iwd/0/4"]} if wifi else {}
            TestIwdBackend()._patch(
                monkeypatch, objects={"/": {"org.freedesktop.DBus.ObjectManager": {}}, **station}, ordered=[]
            )
        elif daemon == scan._NM:
            cards = {"/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")}} if wifi else {}
            TestNetworkManagerBackend()._patch(
                monkeypatch,
                devices=["/dev/eth0", *cards],
                dev_props={"/dev/eth0": {"DeviceType": ("u", 1), "Interface": ("s", "eth0")}, **cards},
                wireless_props={},
                ap_lists={},
                ap_props={},
            )
        else:
            TestWpaSupplicantBackend()._patch(
                monkeypatch,
                root={"Interfaces": ("ao", ["/iface/0"] if wifi else [])},
                iface_props={"/iface/0": {"Ifname": ("s", "wlan0")}},
                bss_props={},
            )

    @pytest.mark.parametrize("daemon, name", _DAEMONS)
    def test_it_is_raised_where_no_access_points_used_to_be_the_answer(self, monkeypatch, daemon, name):
        # A daemon asked to scan with an interface it does not have was answered
        # for with no access points, which is what a street with no Wi-Fi on it
        # answers. A name typed wrong, or a card unplugged half way, read as a
        # place where nothing was heard, one scan after another.
        self._daemon(monkeypatch, daemon)
        for call in (ifpeek.wifi_scan, ifpeek.scan_access_points):
            with pytest.raises(ifpeek.NoWifiInterface) as raised:
                call("wlan9")
            assert (raised.value.daemon, raised.value.interface) == (name, "wlan9")
            assert str(raised.value) == f"{name} has no Wi-Fi interface named 'wlan9' to scan with"
        # Asked for a scan as well: there is nothing to ask one of.
        with pytest.raises(ifpeek.NoWifiInterface):
            ifpeek.wifi_scan("wlan9", fresh=True, frequencies=[2412])
        # An interface it has, with nobody on the air, is a scan that heard nothing.
        assert ifpeek.wifi_scan("wlan0") == ifpeek.WifiScan([], None)
        assert ifpeek.scan_access_points() == []
        # And asking first raises nothing, which is what wifi_daemon() is for.
        assert ifpeek.wifi_daemon("wlan9") == ifpeek.WifiDaemon(name, None, False)

    @pytest.mark.parametrize("daemon, name", _DAEMONS)
    def test_it_is_raised_where_the_daemon_has_no_wifi_interface_to_be_the_first(
        self, monkeypatch, daemon, name
    ):
        # "None uses the first one the daemon lists", and with none to list
        # nothing was scanned either.
        self._daemon(monkeypatch, daemon, wifi=False)
        for call in (ifpeek.wifi_scan, ifpeek.scan_access_points):
            with pytest.raises(ifpeek.NoWifiInterface) as raised:
                call()
            assert (raised.value.daemon, raised.value.interface) == (name, None)
            assert str(raised.value) == f"{name} has no Wi-Fi interface to scan with"
        assert ifpeek.wifi_daemon() == ifpeek.WifiDaemon(name, None, False)

    def test_it_is_a_runtime_error_as_the_rest_of_what_keeps_a_scan_from_being_made(self):
        # Whoever catches RuntimeError around a scan, as the README says to for
        # a daemon that does not answer, catches this too.
        error = ifpeek.NoWifiInterface("iwd", "wlan9")
        assert isinstance(error, RuntimeError)
        assert ifpeek.NoWifiInterface("iwd").interface is None
        assert "NoWifiInterface" in ifpeek.__all__ and ifpeek.NoWifiInterface is scan.NoWifiInterface
        # And it comes out of a pickle as it went in, which is how one raised in
        # another process gets here.
        back = pickle.loads(pickle.dumps(error))
        assert (type(back), back.daemon, back.interface) == (ifpeek.NoWifiInterface, "iwd", "wlan9")
        assert str(back) == str(error) == "iwd has no Wi-Fi interface named 'wlan9' to scan with"


# --- iwd backend ------------------------------------------------------------

_IWD_OBJECTS = {
    "/iwd/0/4": {
        "net.connman.iwd.Station": {},
        "net.connman.iwd.Device": {"Name": ("s", "wlan0")},
    },
    "/iwd/0/4/rupia": {
        "net.connman.iwd.Network": {
            "Name": ("s", "Rupia-5GHz"), "Type": ("s", "psk"), "Connected": ("b", True),
        },
    },
    "/iwd/0/4/redmi": {
        "net.connman.iwd.Network": {
            "Name": ("s", "Redmi"), "Type": ("s", "psk"), "Connected": ("b", False),
        },
    },
}
_IWD_ORDERED = [("/iwd/0/4/rupia", -2300), ("/iwd/0/4/redmi", -6300)]

# iwd >= 3.x also exposes one BasicServiceSet object per BSS, under the network's path.
_IWD_OBJECTS_BSS = {
    **_IWD_OBJECTS,
    "/iwd/0/4/rupia/aabbccddee01": {
        "net.connman.iwd.BasicServiceSet": {"Address": ("s", "AA:BB:CC:DD:EE:01")},
    },
    "/iwd/0/4/rupia/aabbccddee02": {
        "net.connman.iwd.BasicServiceSet": {"Address": ("s", "aa:bb:cc:dd:ee:02")},
    },
    "/iwd/0/4/redmi/broken": {"net.connman.iwd.BasicServiceSet": {}},  # no Address: ignored
}


class TestIwdBackend:
    def _patch(self, monkeypatch, objects=_IWD_OBJECTS, ordered=_IWD_ORDERED, kernel=None, connected=None):
        monkeypatch.setattr(scan, "_get_managed_objects", lambda conn: objects)
        monkeypatch.setattr(scan, "_get_ordered_networks", lambda conn, path: ordered)
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda iface: kernel or {})
        monkeypatch.setattr(scan, "_connected_bssid", lambda iface: connected)

    def test_parses_and_derives_percent(self, monkeypatch):
        self._patch(monkeypatch)
        # No scan asked for, so none whose sweeps could have been heard.
        assert scan._scan_iwd(None, None) == scan.WifiScan([
            scan.AccessPoint("Rupia-5GHz", None, None, -23, 100, "psk", True),
            scan.AccessPoint("Redmi", None, None, -63, 74, "psk", False),  # 2*(-63+100)
        ], None)

    def test_interface_filter(self, monkeypatch):
        self._patch(monkeypatch)
        assert len(scan._scan_iwd(None, "wlan0").access_points) == 2
        # One it does not run as a station is no scan, and not one that heard nothing.
        with pytest.raises(ifpeek.NoWifiInterface, match="iwd has no Wi-Fi interface named 'wlan9'"):
            scan._scan_iwd(None, "wlan9")

    def test_no_station(self, monkeypatch):
        self._patch(monkeypatch, objects={"/": {"org.freedesktop.DBus.ObjectManager": {}}})
        with pytest.raises(ifpeek.NoWifiInterface, match="iwd has no Wi-Fi interface to scan with"):
            scan._scan_iwd(None, None)

    def test_station_without_device_name(self, monkeypatch):
        self._patch(monkeypatch, objects={"/iwd/0/9": {"net.connman.iwd.Station": {}}}, ordered=[])
        assert scan._scan_iwd(None, None) == scan.WifiScan([], None)

    def test_one_access_point_per_bss(self, monkeypatch):
        self._patch(
            monkeypatch, objects=_IWD_OBJECTS_BSS,
            kernel={"aa:bb:cc:dd:ee:01": scan.KernelBss(5180, -30, "Rupia-5GHz")},
            connected="aa:bb:cc:dd:ee:01",
        )
        assert scan._scan_iwd(None, "wlan0").access_points == [
            # Second BSS of the same network, not in the cache: the network's signal, no frequency.
            # Both are at 100%, and -23 dBm is the stronger of the two readings.
            scan.AccessPoint("Rupia-5GHz", "aa:bb:cc:dd:ee:02", None, -23, 100, "psk", False),
            # BSS known to the kernel cache: its own frequency and dBm; the associated one.
            scan.AccessPoint("Rupia-5GHz", "aa:bb:cc:dd:ee:01", 5180, -30, 100, "psk", True),
            # Network without BSS objects: as before.
            scan.AccessPoint("Redmi", None, None, -63, 74, "psk", False),
        ]

    def test_unknown_associated_bssid_marks_every_bss_connected(self, monkeypatch):
        self._patch(monkeypatch, objects=_IWD_OBJECTS_BSS, connected=None)
        aps = scan._scan_iwd(None, None).access_points
        assert [ap.connected for ap in aps] == [True, True, False]

    def test_cached_bss_without_dbm_keeps_network_signal(self, monkeypatch):
        self._patch(
            monkeypatch, objects=_IWD_OBJECTS_BSS,
            kernel={"aa:bb:cc:dd:ee:02": scan.KernelBss(2412, None, None)},
        )
        second = scan._scan_iwd(None, None).access_points[1]
        assert (second.bssid, second.frequency, second.signal_dbm) == ("aa:bb:cc:dd:ee:02", 2412, -23)

    def test_request_scan_tolerates_a_daemon_that_does_not_answer(self, no_sleep):
        # Best effort, like a refusal: the current view is what gets read. And if
        # the daemon is not answering that either, that call is the one to raise.
        conn = _SeqConn([TimeoutError()])
        scan._iwd_request_scan(conn, "/iwd/0/4")
        assert len(conn.sent) == 1

    def _sweeps(self, monkeypatch, events, dumps):
        """A scan under way: `dumps` is what the cache holds each time it is
        read, as (the moment, its entries), and what was waited for and what
        each read was told had been swept are recorded."""
        waits, swept = [], []
        monkeypatch.setattr(scan, "_scan_events", lambda device: (events, 4 if events else None))
        monkeypatch.setattr(
            scan, "select", lambda r, w, x, timeout: waits.append(timeout) or (list(r), [], [])
        )

        def cache(device, frequencies=()):
            now, entries = dumps[len(swept)]
            swept.append(frequencies)
            return scan._parse_kernel_bss(entries, now, frequencies)

        monkeypatch.setattr(scan, "_kernel_scan_results", cache)
        return waits, swept

    def test_request_scan_keeps_for_each_bss_the_reading_taken_on_its_channel(self, monkeypatch):
        # Three sweeps, as iwd 3.12 was watched making them: channels 1, 6 and
        # 11, then 5 GHz, then the rest of 2.4 GHz. Each one, finishing, clears
        # from the cache what the one before it heard, so the cache never holds
        # the scan whole, and it is read each time the kernel says one is over.
        first, second, third = (2412, 2437, 2462), (5180, 5745), (2417, 2422, 2452, 2457)
        strong, low, far, own, last = (f"{n}{n}:00:00:00:00:0{n}" for n in range(1, 6))
        dumps = [
            (10.5, [_entry(strong, 2462, -57, 250),     # on its own channel
                    _entry(low, 2422, -80, 500),        # channel 3, heard from channel 1
                    _entry(own, 5745, -38, 0, associated=True)]),
            (13.75, [_entry(far, 5180, -70, 1750),
                     _entry(own, 5745, -38, 250, associated=True)]),
            (14.75, [_entry(strong, 2462, -93, 1000),   # heard again, from far off its channel
                     _entry(low, 2422, -61, 750),       # and this one on its own at last
                     _entry(own, 5745, -37, 250, associated=True),
                     _entry(last, 2452, -70, 250)]),
        ]
        events = _Events(
            _announcement(_TRIGGERED, first), _announcement(_RESULTS, first),
            _announcement(_TRIGGERED, second),
            _announcement(_RESULTS, (2412, 2437), index=7),  # another card's sweep: not this scan
            _announcement(_RESULTS, second),
            _announcement(_TRIGGERED, third), _announcement(_RESULTS, third),
        )
        waits, swept = self._sweeps(monkeypatch, events, dumps)
        scanning = [_Reply((("b", True),))] * 7 + [_Reply((("b", False),))]
        conn = _SeqConn([_Reply(()), *scanning])
        heard, covered = scan._iwd_request_scan(conn, "/iwd/0/4", "wlan0")
        # Every sweep of this card that finished, and not the other card's.
        assert covered == frozenset(first + second + third)
        assert heard == {
            # 36 dB apart, and the later reading is the wrong one: it is what
            # the cache held when the scan ended, and what used to be returned.
            strong: scan.KernelBss(2462, -57, None, heard=10.25, on_channel=True),
            # The other way round: off its channel first, and on it afterwards.
            low: scan.KernelBss(2422, -61, None, heard=14.0, on_channel=True),
            # Gone from the cache by the end, and kept.
            far: scan.KernelBss(5180, -70, None, heard=12.0, on_channel=True),
            # The card's own access point is never cleared, so its latest is its best.
            own: scan.KernelBss(5745, -37, None, heard=14.5, on_channel=True),
            last: scan.KernelBss(2452, -70, None, heard=14.5, on_channel=True),
        }
        assert swept == [frozenset(first), frozenset(second), frozenset(third)]
        # After a sweep is announced over the flag is looked at again at once,
        # since iwd drops it a moment after the last one, and otherwise at leisure.
        poll, soon = scan._POLL_INTERVAL, scan._SETTLE_INTERVAL
        assert waits == [poll, poll, soon, poll, poll, soon, poll]
        assert events.closed

    def test_request_scan_reads_on_every_poll_when_the_kernel_cannot_be_heard(
        self, monkeypatch, no_sleep
    ):
        # No socket to hear the announcements on: the cache is read each time
        # the flag is, and with nothing to say what was swept the later reading
        # of a BSS is the one kept.
        dumps = [
            (10.5, [_entry("aa:00:00:00:00:01", 2462, -57, 250)]),
            (14.75, [_entry("aa:00:00:00:00:01", 2462, -93, 1000),
                     _entry("bb:00:00:00:00:02", 5180, -60, 2750)]),
        ]
        waits, swept = self._sweeps(monkeypatch, None, dumps)
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", True),)),
                         _Reply((("b", False),))])
        # And nothing to say what was swept, either.
        assert scan._iwd_request_scan(conn, "/iwd/0/4", "wlan0") == ({
            "aa:00:00:00:00:01": scan.KernelBss(2462, -93, None, heard=13.75),
            "bb:00:00:00:00:02": scan.KernelBss(5180, -60, None, heard=12.0),
        }, None)
        assert swept == [(), ()] and waits == []

    def test_request_scan_claims_nothing_of_a_sweep_that_was_aborted(self, monkeypatch):
        # Aborted in the 5 GHz band. The kernel names the frequencies the sweep
        # was asked for and not how far it got: what it heard is read all the
        # same, and none of it as heard on its own channel, nor its frequencies
        # as swept.
        first, second = (2412, 2437, 2462), (5180, 5745)
        dumps = [
            (10.5, [_entry("aa:00:00:00:00:01", 2437, -60, 250)]),
            (12.0, [_entry("bb:00:00:00:00:02", 5180, -70, 500)]),
        ]
        events = _Events(
            _announcement(_TRIGGERED, first), _announcement(_RESULTS, first),
            _announcement(_TRIGGERED, second), _announcement(_ABORTED, second),
        )
        waits, swept = self._sweeps(monkeypatch, events, dumps)
        scanning = [_Reply((("b", True),))] * 4 + [_Reply((("b", False),))]
        conn = _SeqConn([_Reply(()), *scanning])
        assert scan._iwd_request_scan(conn, "/iwd/0/4", "wlan0") == ({
            "aa:00:00:00:00:01": scan.KernelBss(2437, -60, None, heard=10.25, on_channel=True),
            "bb:00:00:00:00:02": scan.KernelBss(5180, -70, None, heard=11.5),
        }, frozenset(first))
        assert swept == [frozenset(first), ()]

    def test_request_scan_without_a_device_only_waits(self, monkeypatch, no_sleep):
        monkeypatch.setattr(scan, "_scan_events", lambda device: pytest.fail("listened"))
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda *args: pytest.fail("read"))
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", False),))])
        assert scan._iwd_request_scan(conn, "/iwd/0/4") == ({}, None)

    def test_request_scan_gives_up_waiting_after_the_timeout(self, monkeypatch, no_sleep):
        monkeypatch.setattr(scan, "_scan_events", lambda device: (None, None))
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda device, swept=(): {})
        clock = iter([0.0, 1.0, 100.0])
        monkeypatch.setattr(scan, "monotonic", lambda: next(clock))
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", True),))])
        assert scan._iwd_request_scan(conn, "/iwd/0/4", "wlan0") == ({}, None)
        assert len(conn.sent) == 3  # the flag never dropped, and it stopped asking

    def test_request_scan_closes_its_socket_when_the_daemon_refuses(self, monkeypatch):
        events = _Events()
        monkeypatch.setattr(scan, "_scan_events", lambda device: (events, 4))
        conn = _SeqConn([_Reply(("net.connman.iwd.Busy",), MessageType.error)])
        # Listened to, and nothing swept: the view is the one from before.
        assert scan._iwd_request_scan(conn, "/iwd/0/4", "wlan0") == ({}, frozenset())
        assert events.closed

    def test_fresh_requests_a_scan_and_rereads_objects(self, monkeypatch):
        self._patch(monkeypatch)
        calls = []
        reads = []
        monkeypatch.setattr(
            scan, "_iwd_request_scan",
            lambda conn, path, device, frequencies: (
                calls.append((path, device, frequencies)) or ({}, frozenset({2412, 5180}))
            ),
        )
        monkeypatch.setattr(scan, "_get_managed_objects", lambda conn: reads.append(1) or _IWD_OBJECTS)
        found = scan._scan_iwd(None, None, fresh=True)
        assert len(found.access_points) == 2 and found.swept == {2412, 5180}
        assert calls == [("/iwd/0/4", "wlan0", None)] and len(reads) == 2

    def test_fresh_sweeps_chosen_frequencies_only_through_the_debug_interface(self, monkeypatch):
        # Which a station has when iwd runs in developer mode, and not otherwise:
        # without it every channel is swept, and what was swept says so.
        debug = {**_IWD_OBJECTS, "/iwd/0/4": {**_IWD_OBJECTS["/iwd/0/4"], "net.connman.iwd.StationDebug": {}}}
        calls = []
        monkeypatch.setattr(
            scan, "_iwd_request_scan",
            lambda conn, path, device, frequencies: calls.append(frequencies) or ({}, frozenset()),
        )
        chosen = frozenset({2412, 5180})
        for objects in (debug, _IWD_OBJECTS):
            self._patch(monkeypatch, objects=objects)
            scan._scan_iwd(None, "wlan0", fresh=True, frequencies=chosen)
        assert calls == [chosen, None]

    def test_request_scan_of_chosen_frequencies_asks_the_debug_interface(self, monkeypatch, no_sleep):
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", False),))])
        scan._iwd_request_scan(conn, "/iwd/0/4", None, frozenset({5180, 2412}))
        request = conn.sent[0]
        fields = request.header.fields
        assert (fields[HeaderFields.interface], fields[HeaderFields.member]) == (
            "net.connman.iwd.StationDebug", "Scan",
        )
        assert fields[HeaderFields.signature] == "aq" and request.body == ([2412, 5180],)
        assert request.serialise(serial=1)  # as jeepney will send it
        # And the flag waited on is the station's, which the debug scan raises too.
        assert conn.sent[1].header.fields[HeaderFields.member] == "Get"
        assert conn.sent[1].body == ("net.connman.iwd.Station", "Scanning")

    def test_fresh_without_station_does_not_scan(self, monkeypatch):
        self._patch(monkeypatch, objects={})
        monkeypatch.setattr(
            scan, "_iwd_request_scan", lambda conn, path, device, frequencies: pytest.fail("scan requested")
        )
        with pytest.raises(ifpeek.NoWifiInterface):
            scan._scan_iwd(None, None, fresh=True)

    def test_fresh_keeps_what_every_sweep_heard_and_says_when(self, monkeypatch):
        # iwd scans in sweeps, and each one, finishing, clears from the kernel's
        # cache what the one before it heard. Read once at the end, the cache
        # held the last sweep: on a real walk one sighting in seven came back
        # with a frequency, and the rest with the signal of their network,
        # which is one signal for all its access points. What the sweeps heard
        # along the way is kept, and the cache at the end is added to it.
        self._patch(monkeypatch, objects=_IWD_OBJECTS_BSS, connected="aa:bb:cc:dd:ee:02")
        during = {
            "aa:bb:cc:dd:ee:01": scan.KernelBss(2462, -57, "Rupia-5GHz", heard=96.5, on_channel=True),
            "aa:bb:cc:dd:ee:02": scan.KernelBss(5180, -30, "Rupia-5GHz", heard=98.0, on_channel=True),
        }
        at_the_end = {
            # Heard again from off its channel since, 36 dB down: not that one.
            "aa:bb:cc:dd:ee:01": scan.KernelBss(2462, -93, "Rupia-5GHz", heard=99.5),
            # The card's own access point, heard a moment ago: that one.
            "aa:bb:cc:dd:ee:02": scan.KernelBss(5180, -31, "Rupia-5GHz", heard=99.75, on_channel=True),
        }
        monkeypatch.setattr(
            scan,
            "_iwd_request_scan",
            lambda conn, path, device, frequencies: (dict(during), frozenset({2462, 5180})),
        )
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda iface: at_the_end)
        monkeypatch.setattr(scan, "monotonic", lambda: 100.0)
        found = scan._scan_iwd(None, "wlan0", fresh=True)
        assert found.swept == {2462, 5180}
        assert found.access_points == [
            scan.AccessPoint("Rupia-5GHz", "aa:bb:cc:dd:ee:02", 5180, -31, 100, "psk", True, 250),
            # Each BSS of the network at its own signal and not at the network's
            # -23, and this one as its own channel's sweep heard it, three and a
            # half seconds before the answer.
            scan.AccessPoint("Rupia-5GHz", "aa:bb:cc:dd:ee:01", 2462, -57, 86, "psk", False, 3500),
            # A network the kernel has no reading of: as it was, and no age.
            scan.AccessPoint("Redmi", None, None, -63, 74, "psk", False, None),
        ]

    def test_the_view_as_it_is_says_how_old_each_reading_is(self, monkeypatch):
        self._patch(
            monkeypatch, objects=_IWD_OBJECTS_BSS,
            kernel={"aa:bb:cc:dd:ee:01": scan.KernelBss(5180, -30, "Rupia-5GHz", heard=58.0)},
        )
        monkeypatch.setattr(scan, "monotonic", lambda: 100.0)
        ages = {ap.bssid: ap.seen_ms_ago for ap in scan._scan_iwd(None, "wlan0").access_points}
        assert ages == {"aa:bb:cc:dd:ee:01": 42000, "aa:bb:cc:dd:ee:02": None, None: None}

    def test_bss_by_network(self):
        assert scan._iwd_bss_by_network(_IWD_OBJECTS_BSS) == {
            "/iwd/0/4/rupia": ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"],
        }

    def test_request_scan_waits_for_scanning_to_drop(self, no_sleep):
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", False),))])
        scan._iwd_request_scan(conn, "/iwd/0/4")
        assert len(conn.sent) == 3

    def test_request_scan_tolerates_a_refusal(self, no_sleep):
        conn = _SeqConn([_Reply(("net.connman.iwd.Busy",), MessageType.error)])
        assert scan._iwd_request_scan(conn, "/iwd/0/4") == ({}, None)
        assert len(conn.sent) == 1


# --- NetworkManager backend (documented D-Bus shapes; no live NM here) ------

class TestNetworkManagerBackend:
    def _patch(self, monkeypatch, devices, dev_props, wireless_props, ap_lists, ap_props, kernel=None):
        monkeypatch.setattr(scan, "_nm_get_devices", lambda conn: devices)
        monkeypatch.setattr(scan, "_nm_get_access_points", lambda conn, dev: ap_lists.get(dev, []))
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda iface: kernel or {})

        def fake_get_all(conn, bus, path, iface):
            if iface == f"{scan._NM}.Device":
                return dev_props.get(path, {})
            if iface == f"{scan._NM}.Device.Wireless":
                return wireless_props.get(path, {})
            if iface == f"{scan._NM}.AccessPoint":
                return ap_props.get(path, {})
            return {}

        monkeypatch.setattr(scan, "_get_all_props", fake_get_all)

    def test_lists_orders_and_labels(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0", "/dev/eth0"],
            dev_props={
                "/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")},
                "/dev/eth0": {"DeviceType": ("u", 1), "Interface": ("s", "eth0")},
            },
            wireless_props={"/dev/wlan0": {"ActiveAccessPoint": ("o", "/ap/strong")}},
            ap_lists={"/dev/wlan0": ["/ap/weak", "/ap/strong"]},
            ap_props={
                "/ap/strong": {"Ssid": ("ay", b"MyNet"), "Strength": ("y", 80),
                               "HwAddress": ("s", "aa:bb:cc:dd:ee:ff"), "Frequency": ("u", 5200),
                               "WpaFlags": ("u", 0), "RsnFlags": ("u", 0x100)},
                "/ap/weak": {"Ssid": ("ay", b"Far"), "Strength": ("y", 20),
                             "HwAddress": ("s", "11:22:33:44:55:66"), "Frequency": ("u", 2412),
                             "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)},
            },
        )
        # eth0 skipped (not wifi); ordered by percent desc; strong is the active AP.
        # No scan asked for, so nothing said of what was swept.
        assert scan._scan_networkmanager(None, None) == scan.WifiScan([
            scan.AccessPoint("MyNet", "aa:bb:cc:dd:ee:ff", 5200, None, 80, "psk", True),
            scan.AccessPoint("Far", "11:22:33:44:55:66", 2412, None, 20, "open", False),
        ], None)

    @pytest.mark.parametrize("error, disappears", [
        ("UnknownMethod", True),
        ("UnknownObject", True),
        ("AccessDenied", False),
    ])
    def test_ap_removed_between_listing_and_get_all(self, monkeypatch, error, disappears):
        reply = _Reply(("AP property request failed",), MessageType.error)
        reply.header.fields = {HeaderFields.error_name: f"org.freedesktop.DBus.Error.{error}"}
        conn = _SeqConn([
            _Reply((False,)),  # iwd has no owner
            _Reply((True,)),   # NetworkManager owns its name
            _Reply((["/device"],)),
            _Reply(({"DeviceType": ("u", 2), "Interface": ("s", "wlan0")},)),
            _Reply(({"ActiveAccessPoint": ("o", "/")},)),
            _Reply((["/gone", "/hidden"],)),
            reply,
            _Reply(({"Ssid": ("ay", b""), "HwAddress": ("s", "AA:BB:CC:DD:EE:FF"),
                     "Strength": ("y", 70), "Frequency": ("u", 2412)},)),
        ])
        monkeypatch.setattr(scan, "open_dbus_connection", lambda **kwargs: conn)
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda interface: {})
        if disappears:
            assert ifpeek.scan_access_points("wlan0") == [
                scan.AccessPoint("", "aa:bb:cc:dd:ee:ff", 2412, None, 70, "open", False),
            ]
        else:
            with pytest.raises(RuntimeError, match="AP property request failed"):
                ifpeek.scan_access_points("wlan0")

    def test_interface_filter_excludes_non_matching(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0"],
            dev_props={"/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")}},
            wireless_props={"/dev/wlan0": {"ActiveAccessPoint": ("o", "/x")}},
            ap_lists={"/dev/wlan0": ["/ap/a"]},
            ap_props={"/ap/a": {"Ssid": ("ay", b"A"), "Strength": ("y", 50),
                                "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)}},
        )
        # A device it does not have is no scan, and not one that heard nothing.
        with pytest.raises(
            ifpeek.NoWifiInterface, match="NetworkManager has no Wi-Fi interface named 'wlan9'"
        ):
            scan._scan_networkmanager(None, "wlan9")
        assert len(scan._scan_networkmanager(None, "wlan0").access_points) == 1

    def test_kernel_cache_completes_dbm(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0"],
            dev_props={"/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")}},
            wireless_props={"/dev/wlan0": {"ActiveAccessPoint": ("o", "/x")}},
            ap_lists={"/dev/wlan0": ["/ap/a"]},
            ap_props={"/ap/a": {"Ssid": ("ay", b"A"), "Strength": ("y", 50), "HwAddress": ("s", "AA:BB:CC:DD:EE:FF"),
                                "Frequency": ("u", 2412), "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)}},
            kernel={"aa:bb:cc:dd:ee:ff": scan.KernelBss(2412, -67, "A")},
        )
        # NetworkManager writes the address in capitals. It comes out in lower
        # case, as from the other two backends: one access point is one string.
        assert scan._scan_networkmanager(None, None).access_points == [
            scan.AccessPoint("A", "aa:bb:cc:dd:ee:ff", 2412, -67, 50, "open", False),
        ]

    def test_kernel_cache_says_when_each_was_heard(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0"],
            dev_props={"/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")}},
            wireless_props={"/dev/wlan0": {"ActiveAccessPoint": ("o", "/x")}},
            ap_lists={"/dev/wlan0": ["/ap/a", "/ap/b"]},
            ap_props={
                "/ap/a": {"Ssid": ("ay", b"A"), "Strength": ("y", 50), "HwAddress": ("s", "AA:BB:CC:DD:EE:FF"),
                          "Frequency": ("u", 2412), "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)},
                "/ap/b": {"Ssid": ("ay", b"B"), "Strength": ("y", 40), "HwAddress": ("s", "11:22:33:44:55:66"),
                          "Frequency": ("u", 2437), "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)},
            },
            kernel={"aa:bb:cc:dd:ee:ff": scan.KernelBss(2412, -67, "A", heard=98.8)},
        )
        monkeypatch.setattr(scan, "monotonic", lambda: 100.0)
        found = scan._scan_networkmanager(None, None).access_points
        assert [(ap.ssid, ap.seen_ms_ago) for ap in found] == [("A", 1200), ("B", None)]

    def test_a_wep_network_is_not_an_open_one(self, monkeypatch):
        # WEP is in neither WpaFlags nor RsnFlags, only in the privacy bit of
        # Flags, which was never read: a network that asks for a key was listed
        # as one anybody could join.
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0"],
            dev_props={"/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")}},
            wireless_props={"/dev/wlan0": {"ActiveAccessPoint": ("o", "/")}},
            ap_lists={"/dev/wlan0": ["/ap/wep", "/ap/open", "/ap/sae"]},
            ap_props={
                "/ap/wep": {"Ssid": ("ay", b"Vieja"), "Strength": ("y", 60), "Flags": ("u", 0x1),
                            "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)},
                "/ap/open": {"Ssid": ("ay", b"Plaza"), "Strength": ("y", 50), "Flags": ("u", 0),
                             "WpaFlags": ("u", 0), "RsnFlags": ("u", 0)},
                "/ap/sae": {"Ssid": ("ay", b"Nueva"), "Strength": ("y", 40), "Flags": ("u", 0x1),
                            "WpaFlags": ("u", 0), "RsnFlags": ("u", 0x8 | 0x80 | 0x400)},
            },
        )
        found = {ap.ssid: ap.security for ap in scan._scan_networkmanager(None, None).access_points}
        assert found == {"Vieja": "wep", "Plaza": "open", "Nueva": "psk"}

    def test_none_reads_the_first_wifi_device_and_only_that_one(self, monkeypatch):
        # "None uses the first one", and it read every card and put the lists
        # together, so with two cards each access point was there twice.
        ap = {"Ssid": ("ay", b"Casa"), "HwAddress": ("s", "AA:BB:CC:00:00:03"),
              "WpaFlags": ("u", 0), "RsnFlags": ("u", 0x100)}
        self._patch(
            monkeypatch,
            devices=["/dev/eth0", "/dev/wlan0", "/dev/wlan1"],
            dev_props={
                "/dev/eth0": {"DeviceType": ("u", 1), "Interface": ("s", "eth0")},
                "/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")},
                "/dev/wlan1": {"DeviceType": ("u", 2), "Interface": ("s", "wlan1")},
            },
            wireless_props={},
            ap_lists={"/dev/wlan0": ["/ap/0"], "/dev/wlan1": ["/ap/1"]},
            ap_props={"/ap/0": {**ap, "Strength": ("y", 70)}, "/ap/1": {**ap, "Strength": ("y", 60)}},
        )
        assert [a.signal_percent for a in scan._scan_networkmanager(None, None).access_points] == [70]
        assert [a.signal_percent for a in scan._scan_networkmanager(None, "wlan1").access_points] == [60]

    def test_device_without_interface_name(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/x"],
            dev_props={"/dev/x": {"DeviceType": ("u", 2)}},
            wireless_props={"/dev/x": {}},
            ap_lists={"/dev/x": []},
            ap_props={},
        )
        assert scan._scan_networkmanager(None, None) == scan.WifiScan([], None)

    def test_fresh_requests_a_scan_of_the_wifi_device_it_reads(self, monkeypatch):
        self._patch(
            monkeypatch,
            devices=["/dev/wlan0", "/dev/eth0"],
            dev_props={
                "/dev/wlan0": {"DeviceType": ("u", 2), "Interface": ("s", "wlan0")},
                "/dev/eth0": {"DeviceType": ("u", 1), "Interface": ("s", "eth0")},
            },
            wireless_props={"/dev/wlan0": {}},
            ap_lists={},
            ap_props={},
        )
        calls = []
        monkeypatch.setattr(
            scan, "_nm_request_scan",
            lambda conn, dev, device: calls.append((dev, device)) or frozenset({2412, 5180}),
        )
        assert scan._scan_networkmanager(None, None, fresh=True) == scan.WifiScan(
            [], frozenset({2412, 5180})
        )
        assert calls == [("/dev/wlan0", "wlan0")]

    def test_request_scan_waits_for_last_scan_to_move(self, no_sleep):
        conn = _SeqConn([
            _Reply((("x", 10),)),   # LastScan before
            _Reply(()),             # RequestScan
            _Reply((("x", 10),)),   # unchanged
            _Reply((("x", 11),)),   # moved
        ])
        # No card to listen on, so nothing to say what was swept.
        assert scan._nm_request_scan(conn, "/dev/wlan0") is None
        assert len(conn.sent) == 4

    def test_request_scan_says_what_the_kernel_swept_meanwhile(self, monkeypatch):
        # Under NetworkManager it is wpa_supplicant that scans, every channel in
        # one go, and the kernel announces it as it does any other sweep.
        events = _Events(
            _announcement(_TRIGGERED, (2412, 5180)), _announcement(_RESULTS, (2412, 5180)),
        )
        monkeypatch.setattr(scan, "_scan_events", lambda device: (events, 4))
        monkeypatch.setattr(scan, "select", lambda r, w, x, timeout: (list(r), [], []))
        conn = _SeqConn([
            _Reply((("x", 10),)),   # LastScan before
            _Reply(()),             # RequestScan
            _Reply((("x", 10),)),   # unchanged: the sweep begins
            _Reply((("x", 10),)),   # unchanged: the sweep is over
            _Reply((("x", 11),)),   # moved
        ])
        assert scan._nm_request_scan(conn, "/dev/wlan0", "wlan0") == {2412, 5180}
        assert events.closed

    def test_request_scan_tolerates_a_refusal(self, no_sleep):
        conn = _SeqConn([_Reply(("nope",), MessageType.error)])
        scan._nm_request_scan(conn, "/dev/wlan0")
        assert len(conn.sent) == 1


# --- wpa_supplicant backend (documented D-Bus shapes; no live wpa_supplicant here) --

class TestWpaSupplicantBackend:
    def _patch(self, monkeypatch, root, iface_props, bss_props, kernel=None):
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda iface: kernel or {})

        def fake_get_all(conn, bus, path, iface):
            if iface == scan._WPAS:
                return root
            if iface == f"{scan._WPAS}.Interface":
                return iface_props.get(path, {})
            if iface == f"{scan._WPAS}.BSS":
                return bss_props.get(path, {})
            return {}

        monkeypatch.setattr(scan, "_get_all_props", fake_get_all)

    def test_lists_orders_and_labels(self, monkeypatch):
        self._patch(
            monkeypatch,
            root={"Interfaces": ("ao", ["/iface/0"])},
            iface_props={"/iface/0": {
                "Ifname": ("s", "wlan0"),
                "CurrentBSS": ("o", "/bss/strong"),
                "BSSs": ("ao", ["/bss/weak", "/bss/strong"]),
            }},
            bss_props={
                "/bss/strong": {"SSID": ("ay", b"MyNet"), "Signal": ("n", -40),
                                "BSSID": ("ay", b"\xaa\xbb\xcc\xdd\xee\xff"), "Frequency": ("q", 5200),
                                "RSN": ("a{sv}", {"KeyMgmt": ("as", ["wpa-psk"])}),
                                "WPA": ("a{sv}", {}), "Privacy": ("b", True)},
                "/bss/weak": {"SSID": ("ay", b"Open"), "Signal": ("n", -80),
                              "BSSID": ("ay", b"\x11\x22\x33\x44\x55\x66"), "Frequency": ("q", 2412),
                              "RSN": ("a{sv}", {}), "WPA": ("a{sv}", {}), "Privacy": ("b", False)},
            },
        )
        # Signal is dBm (like iwd): -40 -> 100%, -80 -> 40%. Strong is CurrentBSS.
        # No scan asked for, so nothing said of what was swept.
        assert scan._scan_wpa_supplicant(None, None) == scan.WifiScan([
            scan.AccessPoint("MyNet", "aa:bb:cc:dd:ee:ff", 5200, -40, 100, "psk", True),
            scan.AccessPoint("Open", "11:22:33:44:55:66", 2412, -80, 40, "open", False),
        ], None)

    def test_the_kernel_says_when_each_was_heard_and_nothing_else(self, monkeypatch):
        # wpa_supplicant gives the frequency and the dBm itself, and those stay
        # its own. Only the age comes from the kernel's cache.
        self._patch(
            monkeypatch,
            root={"Interfaces": ("ao", ["/iface/0"])},
            iface_props={"/iface/0": {
                "Ifname": ("s", "wlan0"), "CurrentBSS": ("o", "/"),
                "BSSs": ("ao", ["/bss/a", "/bss/b", "/bss/c"]),
            }},
            bss_props={
                "/bss/a": {"SSID": ("ay", b"MyNet"), "Signal": ("n", -40),
                           "BSSID": ("ay", b"\xaa\xbb\xcc\xdd\xee\xff"), "Frequency": ("q", 5200),
                           "RSN": ("a{sv}", {}), "WPA": ("a{sv}", {}), "Privacy": ("b", False)},
                # No signal from the daemon: none is put there from the kernel's
                # either, which would be a dBm beside a percentage of nothing.
                "/bss/b": {"SSID": ("ay", b"Mute"), "BSSID": ("ay", b"\x11\x22\x33\x44\x55\x66"),
                           "Frequency": ("q", 2412),
                           "RSN": ("a{sv}", {}), "WPA": ("a{sv}", {}), "Privacy": ("b", False)},
                # One the daemon remembers and the kernel no longer holds: no age.
                "/bss/c": {"SSID": ("ay", b"Gone"), "Signal": ("n", -80),
                           "BSSID": ("ay", b"\x77\x88\x99\xaa\xbb\xcc"), "Frequency": ("q", 2437),
                           "RSN": ("a{sv}", {}), "WPA": ("a{sv}", {}), "Privacy": ("b", False)},
            },
            kernel={
                "aa:bb:cc:dd:ee:ff": scan.KernelBss(5180, -55, "MyNet", heard=99.0),
                "11:22:33:44:55:66": scan.KernelBss(2412, -60, "Mute", heard=97.5),
            },
        )
        monkeypatch.setattr(scan, "monotonic", lambda: 100.0)
        assert scan._scan_wpa_supplicant(None, None).access_points == [
            scan.AccessPoint("MyNet", "aa:bb:cc:dd:ee:ff", 5200, -40, 100, "open", False, 1000),
            scan.AccessPoint("Gone", "77:88:99:aa:bb:cc", 2437, -80, 40, "open", False, None),
            scan.AccessPoint("Mute", "11:22:33:44:55:66", 2412, None, 0, "open", False, 2500),
        ]

    def test_interface_filter_and_eap(self, monkeypatch):
        self._patch(
            monkeypatch,
            root={"Interfaces": ("ao", ["/iface/0"])},
            iface_props={"/iface/0": {
                "Ifname": ("s", "wlan0"),
                "CurrentBSS": ("o", "/"),  # disconnected
                "BSSs": ("ao", ["/bss/corp"]),
            }},
            bss_props={"/bss/corp": {"SSID": ("ay", b"Corp"), "Signal": ("n", -55),
                                     "RSN": ("a{sv}", {"KeyMgmt": ("as", ["wpa-eap"])}),
                                     "WPA": ("a{sv}", {}), "Privacy": ("b", True)}},
        )
        # No matching interface: no scan, and not one that heard nothing.
        with pytest.raises(
            ifpeek.NoWifiInterface, match="wpa_supplicant has no Wi-Fi interface named 'wlan9'"
        ):
            scan._scan_wpa_supplicant(None, "wlan9")
        assert scan._scan_wpa_supplicant(None, "wlan0").access_points == [
            scan.AccessPoint("Corp", None, None, -55, 90, "8021x", False),
        ]

    def test_fresh_requests_a_scan_and_rereads_the_interface(self, monkeypatch):
        reads = []
        root = {"Interfaces": ("ao", ["/iface/0"])}
        iface_props = {"/iface/0": {"Ifname": ("s", "wlan0"), "CurrentBSS": ("o", "/"), "BSSs": ("ao", [])}}

        def fake_get_all(conn, bus, path, iface):
            reads.append(iface)
            return root if iface == scan._WPAS else iface_props.get(path, {})

        monkeypatch.setattr(scan, "_get_all_props", fake_get_all)
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda iface: {})
        calls = []
        monkeypatch.setattr(
            scan, "_wpas_request_scan",
            lambda conn, path, device, frequencies: (
                calls.append((path, device, frequencies)) or frozenset({2412})
            ),
        )
        assert scan._scan_wpa_supplicant(None, None, fresh=True) == scan.WifiScan([], frozenset({2412}))
        assert scan._scan_wpa_supplicant(None, None, True, frozenset({2412})).swept == {2412}
        assert calls == [("/iface/0", "wlan0", None), ("/iface/0", "wlan0", frozenset({2412}))]
        assert reads.count(f"{scan._WPAS}.Interface") == 4

    def test_none_reads_the_first_interface_and_only_that_one(self, monkeypatch):
        def bss(ssid, dbm):
            return {"SSID": ("ay", ssid), "Signal": ("n", dbm), "RSN": ("a{sv}", {}),
                    "WPA": ("a{sv}", {}), "Privacy": ("b", False)}

        self._patch(
            monkeypatch,
            root={"Interfaces": ("ao", ["/iface/0", "/iface/1"])},
            iface_props={
                "/iface/0": {"Ifname": ("s", "wlan0"), "CurrentBSS": ("o", "/"), "BSSs": ("ao", ["/bss/0"])},
                "/iface/1": {"Ifname": ("s", "wlan1"), "CurrentBSS": ("o", "/"), "BSSs": ("ao", ["/bss/1"])},
            },
            bss_props={"/bss/0": bss(b"Casa", -60), "/bss/1": bss(b"Casa", -70)},
        )
        assert [a.signal_dbm for a in scan._scan_wpa_supplicant(None, None).access_points] == [-60]
        assert [a.signal_dbm for a in scan._scan_wpa_supplicant(None, "wlan1").access_points] == [-70]

    @pytest.mark.parametrize("error, gone", [
        ("UnknownMethod", True),  # what wpa_supplicant 2.12 answers
        ("UnknownObject", True),
        ("AccessDenied", False),
    ])
    def test_a_bss_gone_by_the_time_it_is_read(self, monkeypatch, error, gone):
        reply = _Reply(("BSS property request failed",), MessageType.error)
        reply.header.fields = {HeaderFields.error_name: f"org.freedesktop.DBus.Error.{error}"}
        conn = _SeqConn([
            _Reply(({"Interfaces": ("ao", ["/iface/0"])},)),
            _Reply(({"Ifname": ("s", "wlan0"), "CurrentBSS": ("o", "/bss/here"),
                     "BSSs": ("ao", ["/bss/gone", "/bss/here"])},)),
            reply,
            _Reply(({"SSID": ("ay", b"MyNet"), "Signal": ("n", -40), "Frequency": ("q", 2412),
                     "BSSID": ("ay", b"\xaa\xbb\xcc\xdd\xee\xff")},)),
        ])
        monkeypatch.setattr(scan, "_kernel_scan_results", lambda interface: {})
        if gone:
            # The other is there all the same, and still the one connected to.
            assert scan._scan_wpa_supplicant(conn, "wlan0").access_points == [
                scan.AccessPoint("MyNet", "aa:bb:cc:dd:ee:ff", 2412, -40, 100, "open", True),
            ]
        else:
            with pytest.raises(RuntimeError, match="BSS property request failed"):
                scan._scan_wpa_supplicant(conn, "wlan0")

    def test_request_scan_waits_for_scanning_to_drop(self, no_sleep):
        conn = _SeqConn([_Reply(()), _Reply((("b", True),)), _Reply((("b", False),))])
        # No card to listen on, so nothing to say what was swept.
        assert scan._wpas_request_scan(conn, "/iface/0") is None
        assert len(conn.sent) == 3
        # Every channel, when none were chosen: the options say only what kind of scan.
        assert conn.sent[0].body == ({"Type": ("s", "active")},)

    def test_request_scan_of_chosen_frequencies_names_their_channels(self, no_sleep):
        conn = _SeqConn([_Reply(()), _Reply((("b", False),))])
        scan._wpas_request_scan(conn, "/iface/0", None, frozenset({5180, 2412}))
        request = conn.sent[0]
        assert request.header.fields[HeaderFields.member] == "Scan"
        assert request.body == ({
            "Type": ("s", "active"),
            "Channels": ("a(uu)", [(2412, 20), (5180, 20)]),  # centre and width, in MHz
        },)
        assert request.serialise(serial=1)  # as jeepney will send it

    def test_request_scan_says_what_the_kernel_swept_meanwhile(self, monkeypatch):
        # A scan of some channels only, which wpa_supplicant can be asked for:
        # the kernel names those, and only those are swept.
        events = _Events(_announcement(_TRIGGERED, (2412, 2462)), _announcement(_RESULTS, (2412, 2462)))
        monkeypatch.setattr(scan, "_scan_events", lambda device: (events, 4))
        monkeypatch.setattr(scan, "select", lambda r, w, x, timeout: (list(r), [], []))
        conn = _SeqConn([
            _Reply(()),               # Scan
            _Reply((("b", True),)),   # the sweep begins
            _Reply((("b", True),)),   # the sweep is over
            _Reply((("b", False),)),  # and the flag drops
        ])
        assert scan._wpas_request_scan(conn, "/iface/0", "wlan0") == {2412, 2462}
        assert events.closed

    def test_request_scan_tolerates_a_refusal(self, monkeypatch):
        events = _Events()
        monkeypatch.setattr(scan, "_scan_events", lambda device: (events, 4))
        conn = _SeqConn([_Reply(("busy",), MessageType.error)])
        # Listened to, and nothing swept: the view is the one from before.
        assert scan._wpas_request_scan(conn, "/iface/0", "wlan0") == frozenset()
        assert len(conn.sent) == 1 and events.closed


# --- pure helpers & thin D-Bus adapters -------------------------------------

class TestHelpers:
    def test_nm_security(self):
        # (Flags, WpaFlags, RsnFlags), the values networkmanager.dev lists.
        privacy, ccmp = 0x1, 0x8 | 0x80
        assert scan._nm_security(0, 0, 0) == "open"
        assert scan._nm_security(privacy, 0, 0) == "wep"
        assert scan._nm_security(privacy, 0, ccmp | 0x100) == "psk"
        assert scan._nm_security(privacy, ccmp | 0x200, 0) == "8021x"
        assert scan._nm_security(privacy, 0, ccmp | 0x400) == "psk"            # SAE alone: WPA3-Personal
        assert scan._nm_security(privacy, 0, ccmp | 0x100 | 0x400) == "psk"    # WPA2/WPA3 mixed
        assert scan._nm_security(privacy, 0, 0x2000) == "8021x"                # WPA3-Enterprise 192-bit
        assert scan._nm_security(privacy, 0x1, 0) == "secured"                 # ciphers and no key management
        assert scan._nm_security(0, 0, ccmp | 0x800) == "secured"              # OWE: encrypted, no credentials

    def test_wpas_security(self):
        def bss(rsn=None, wpa=None, privacy=False):
            d = {"Privacy": ("b", privacy)}
            if rsn is not None:
                d["RSN"] = ("a{sv}", {"KeyMgmt": ("as", rsn)})
            if wpa is not None:
                d["WPA"] = ("a{sv}", {"KeyMgmt": ("as", wpa)})
            return d

        assert scan._wpas_security(bss()) == "open"
        assert scan._wpas_security(bss(privacy=True)) == "wep"
        assert scan._wpas_security(bss(rsn=["wpa-psk"])) == "psk"
        assert scan._wpas_security(bss(rsn=["sae"])) == "psk"
        assert scan._wpas_security(bss(rsn=["wpa-eap"])) == "8021x"
        assert scan._wpas_security(bss(rsn=["unknown-x"])) == "secured"

    def test_wpas_access_point_without_signal(self):
        bss = {"SSID": ("ay", b"X"), "RSN": ("a{sv}", {}), "WPA": ("a{sv}", {}), "Privacy": ("b", False)}
        ap = scan._wpas_access_point(bss, False)
        assert ap.signal_dbm is None and ap.signal_percent == 0
        assert ap.bssid is None and ap.frequency is None

    def test_format_mac(self):
        assert scan._format_mac(b"\xaa\xbb\xcc\xdd\xee\xff") == "aa:bb:cc:dd:ee:ff"
        assert scan._format_mac([1, 2, 3, 4, 5, 6]) == "01:02:03:04:05:06"

    def test_decode_ssid(self):
        assert scan._decode_ssid(b"MyNet") == "MyNet"
        assert scan._decode_ssid([104, 105]) == "hi"

    def test_dbm_to_percent(self):
        assert scan._dbm_to_percent(-50) == 100
        assert scan._dbm_to_percent(-100) == 0
        assert scan._dbm_to_percent(-75) == 50

    def test_call_raises_on_dbus_error(self):
        conn = _Conn(_Reply(("boom",), MessageType.error))
        with pytest.raises(RuntimeError, match="D-Bus call failed"):
            scan._call(conn, None)

    def test_every_call_has_a_deadline(self):
        # jeepney waits without limit unless told otherwise, so a daemon that
        # hung held whoever asked for a scan for as long as it stayed hung.
        conn = _Conn(_Reply((True,)))
        scan._name_has_owner(conn, scan._IWD)
        scan._get_all_props(conn, "org.x", "/p", "iface")
        scan._get_prop(conn, "org.x", "/p", "iface", "Scanning")
        assert conn.timeouts == [scan._DBUS_TIMEOUT] * 3 and scan._DBUS_TIMEOUT > 0

    def test_a_daemon_that_does_not_answer_is_an_error_and_not_a_wait(self):
        conn = _SeqConn([TimeoutError()])
        with pytest.raises(RuntimeError, match="no answer from the daemon in 10 s"):
            scan._get_managed_objects(conn)

    def test_strongest_first_among_the_strong_ones_too(self):
        # The percentage is full from -50 dBm up, so by the percentage alone
        # -49, -30 and -45 were a tie and stayed in the order the daemon gave.
        def ap(dbm, percent=None):
            shown = scan._dbm_to_percent(dbm) if percent is None else percent
            return scan.AccessPoint(str(dbm), None, None, dbm, shown, "psk", False)

        ordered = scan._strongest_first([ap(-49), ap(-30), ap(-70), ap(-45), ap(None, 100), ap(None, 80)])
        assert [a.signal_dbm for a in ordered] == [-30, -45, -49, None, None, -70]
        assert [a.signal_percent for a in ordered] == [100, 100, 100, 100, 80, 60]

    def test_name_has_owner(self):
        assert scan._name_has_owner(_Conn(_Reply((True,))), scan._IWD) is True

    def test_get_all_props(self):
        conn = _Conn(_Reply(({"Strength": ("y", 80)},)))
        assert scan._get_all_props(conn, "org.x", "/p", "iface") == {"Strength": ("y", 80)}

    def test_iwd_and_nm_thin_getters(self):
        assert scan._get_managed_objects(_Conn(_Reply(({"/p": {}},)))) == {"/p": {}}
        assert scan._get_ordered_networks(_Conn(_Reply(([("/n", -2300)],))), "/s") == [("/n", -2300)]
        assert scan._nm_get_devices(_Conn(_Reply((["/d"],)))) == ["/d"]
        assert scan._nm_get_access_points(_Conn(_Reply((["/a"],))), "/d") == ["/a"]

    def test_get_prop_unwraps_the_variant(self):
        assert scan._get_prop(_Conn(_Reply((("b", True),))), "org.x", "/p", "iface", "Scanning") is True
        assert scan._get_prop(_Conn(_Reply((7,))), "org.x", "/p", "iface", "Raw") == 7

    def test_wait_until(self, monkeypatch, no_sleep):
        assert scan._wait_until(lambda: True) is True
        clock = iter([0.0, 0.0, 0.1, 100.0])
        monkeypatch.setattr(scan, "monotonic", lambda: next(clock))
        assert scan._wait_until(lambda: False, timeout=1.0) is False

    def test_wait_until_spends_the_wait_as_it_is_told(self, monkeypatch):
        monkeypatch.setattr(scan, "sleep", lambda seconds: pytest.fail("slept"))
        clock = iter([0.0, 0.0, 100.0])
        monkeypatch.setattr(scan, "monotonic", lambda: next(clock))
        pauses = []
        assert scan._wait_until(lambda: False, timeout=1.0, pause=pauses.append) is False
        assert pauses == [scan._POLL_INTERVAL]

    def test_connected_bssid(self, monkeypatch):
        monkeypatch.setattr(scan, "access_point_mac_address", lambda iface: "AA:BB:CC:DD:EE:FF")
        assert scan._connected_bssid("wlan0") == "aa:bb:cc:dd:ee:ff"
        monkeypatch.setattr(scan, "access_point_mac_address", lambda iface: None)
        assert scan._connected_bssid("wlan0") is None

        def boom(iface):
            raise OSError("no nl80211")

        monkeypatch.setattr(scan, "access_point_mac_address", boom)
        assert scan._connected_bssid("wlan0") is None

    def test_fill_from_kernel(self):
        kernel = {"aa:bb:cc:dd:ee:ff": scan.KernelBss(5180, -40, "X")}
        aps = [
            scan.AccessPoint("X", "AA:BB:CC:DD:EE:FF", None, None, 80, "psk", False),
            scan.AccessPoint("Y", "11:22:33:44:55:66", 2412, None, 20, "open", False),
            scan.AccessPoint("Z", None, None, None, 0, "open", False),
        ]
        filled = scan._fill_from_kernel(aps, kernel)
        assert filled[0] == scan.AccessPoint("X", "AA:BB:CC:DD:EE:FF", 5180, -40, 80, "psk", False)
        assert filled[1:] == aps[1:]
        kept = scan._fill_from_kernel([aps[0]._replace(frequency=2462, signal_dbm=-50)], kernel)[0]
        assert (kept.frequency, kept.signal_dbm) == (2462, -50)
        # And when it was heard, where the cache knows and the moment is given.
        timed = {"aa:bb:cc:dd:ee:ff": scan.KernelBss(5180, -40, "X", heard=7.5)}
        assert scan._fill_from_kernel(aps, timed, now=10.0)[0].seen_ms_ago == 2500
        assert scan._fill_from_kernel(aps, timed)[0].seen_ms_ago is None


class TestKernelScanCache:
    def test_mbm_to_dbm(self):
        assert scan._mbm_to_dbm({"VALUE": -3300}) == -33
        assert scan._mbm_to_dbm(-3000) == -30
        assert scan._mbm_to_dbm({"VALUE": None}) is None
        assert scan._mbm_to_dbm(None) is None
        assert scan._mbm_to_dbm("x") is None

    def test_ie_ssid(self):
        assert scan._ie_ssid({"SSID": b"Rupia"}) == "Rupia"
        assert scan._ie_ssid({"SSID": bytearray(b"R")}) == "R"
        assert scan._ie_ssid({"SSID": "text"}) == "text"
        assert scan._ie_ssid({"SSID": 5}) is None
        assert scan._ie_ssid({}) is None
        assert scan._ie_ssid(b"\x00\x05Rupia") is None

    def test_parse_kernel_bss(self):
        messages = [
            _Msg({"NL80211_ATTR_BSS": _Msg({
                "NL80211_BSS_BSSID": "FC:40:09:C3:4D:01", "NL80211_BSS_FREQUENCY": 5180,
                "NL80211_BSS_SIGNAL_MBM": {"VALUE": -3300},
                "NL80211_BSS_INFORMATION_ELEMENTS": {"SSID": b"Rupia"},
            })}),
            _Msg({}),                                          # no BSS attribute
            _Msg({"NL80211_ATTR_BSS": _Msg({"NL80211_BSS_BSSID": None})}),  # no BSSID
        ]
        assert scan._parse_kernel_bss(messages) == {
            "fc:40:09:c3:4d:01": scan.KernelBss(5180, -33, "Rupia"),
        }

    def test_parse_kernel_bss_turns_an_age_into_a_moment(self):
        # The kernel says how long ago, as of the dump. The cache is read more
        # than once in a scan, so what is kept is when, on one clock.
        def entry(bssid, ago):
            return _Msg({"NL80211_ATTR_BSS": _Msg({"NL80211_BSS_BSSID": bssid, "NL80211_BSS_SEEN_MS_AGO": ago})})

        parsed = scan._parse_kernel_bss(
            [entry("aa:00:00:00:00:01", 1500), entry("aa:00:00:00:00:02", 0), entry("aa:00:00:00:00:03", None)],
            now=20.0,
        )
        assert [one.heard for one in parsed.values()] == [18.5, 20.0, None]
        # Without the moment of the dump an age says nothing.
        assert scan._parse_kernel_bss([entry("aa:00:00:00:00:01", 1500)])["aa:00:00:00:00:01"].heard is None

    def test_parse_kernel_bss_marks_what_was_measured_on_its_own_channel(self):
        parsed = scan._parse_kernel_bss(
            [_entry("aa:00:00:00:00:01", 2462, -57, 0),
             _entry("aa:00:00:00:00:02", 2422, -80, 0),
             _entry("aa:00:00:00:00:03", 5745, -38, 0, associated=True)],
            now=20.0, swept=frozenset({2412, 2437, 2462}),
        )
        # On a frequency of the sweep; not on one; and the card's own access
        # point, whose entry the kernel never rebuilds, so whatever was swept.
        assert [one.on_channel for one in parsed.values()] == [True, False, True]
        # With no sweep to go by, only the last of those is known to be.
        loose = scan._parse_kernel_bss(
            [_entry("aa:00:00:00:00:01", 2462, -57, 0),
             _entry("aa:00:00:00:00:03", 5745, -38, 0, associated=True)],
            now=20.0,
        )
        assert [one.on_channel for one in loose.values()] == [False, True]

    def test_keep_best(self):
        def bss(dbm, heard, on_channel=False):
            return scan.KernelBss(2412, dbm, "X", heard=heard, on_channel=on_channel)

        heard = {}
        scan._keep_best(heard, {
            "a": bss(-40, 10.0), "b": bss(-50, 10.0), "c": bss(-60, None),
            "e": bss(-57, 10.0, True), "f": bss(-80, 10.0), "g": bss(-30, 10.0, True),
        })
        scan._keep_best(heard, {
            "a": bss(-45, 12.0),        # heard again since: the newer reading
            "b": bss(-55, 9.0),         # an older reading than the one kept: not that one
            "c": bss(-65, 11.0),        # the kept one has no moment: anything dated replaces it
            "d": bss(-70, None),        # new
            "e": bss(-93, 14.0),        # later, but not on its channel: the one that was stays
            "f": bss(-61, 14.0, True),  # on its channel at last: that one, over the one that was not
            "g": bss(-31, 14.0, True),  # both on it: the later
        })
        scan._keep_best(heard, {"a": bss(-99, None), "d": bss(-75, None)})  # undated: only over undated
        assert {key: one.signal_dbm for key, one in heard.items()} == {
            "a": -45, "b": -50, "c": -65, "d": -75, "e": -57, "f": -61, "g": -31,
        }
        scan._keep_best(heard, {})  # a sweep that cleared the cache takes nothing away
        assert len(heard) == 7

    def test_ms_ago(self):
        assert scan._ms_ago(scan.KernelBss(2412, -40, "X", heard=7.5), 10.0) == 2500
        assert scan._ms_ago(scan.KernelBss(2412, -40, "X", heard=10.004), 10.0) == 0  # never in the future
        assert scan._ms_ago(scan.KernelBss(2412, -40, "X"), 10.0) is None
        assert scan._ms_ago(scan.KernelBss(2412, -40, "X", heard=7.5), None) is None
        assert scan._ms_ago(None, 10.0) is None

    def test_kernel_scan_dump(self, monkeypatch):
        class FakeIPRoute:
            def __init__(self, indexes):
                self._indexes = indexes

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def link_lookup(self, ifname):
                return self._indexes if ifname == "wlan0" else []

        class FakeNL:
            prid = 42
            instances = []

            def __init__(self):
                self.bound = self.closed = False
                self.requests = []
                FakeNL.instances.append(self)

            def bind(self):
                self.bound = True

            def nlm_request(self, msg, msg_type, msg_flags):
                self.requests.append((msg["cmd"], msg["attrs"], msg_type, msg_flags))
                return iter(["m1", "m2"])

            def close(self):
                self.closed = True

        monkeypatch.setattr(scan, "IPRoute", lambda: FakeIPRoute([4]))
        monkeypatch.setattr(scan, "NL80211", FakeNL)
        assert scan._kernel_scan_dump("wlan0") == ["m1", "m2"]
        nl = FakeNL.instances[-1]
        assert nl.bound and nl.closed
        assert nl.requests == [(
            scan.NL80211_NAMES["NL80211_CMD_GET_SCAN"], [["NL80211_ATTR_IFINDEX", 4]],
            42, scan.NLM_F_REQUEST | scan.NLM_F_DUMP,
        )]
        assert scan._kernel_scan_dump("nope0") == []
        assert len(FakeNL.instances) == 1  # unknown interface: no netlink socket opened

    def test_kernel_scan_dump_works_from_inside_an_event_loop(self, monkeypatch):
        # pyroute2 0.9 cannot start its own event loop in a thread that is
        # running one, so from a coroutine the dump is made in another thread.
        used = []

        class FakeIPRoute:
            def __enter__(self):
                used.append(threading.get_ident())
                return self

            def __exit__(self, *exc):
                return False

            def link_lookup(self, ifname):
                return []

        monkeypatch.setattr(scan, "IPRoute", FakeIPRoute)

        async def main():
            return scan._kernel_scan_dump("wlan0"), threading.get_ident()

        dump, loop_thread = asyncio.run(main())
        assert dump == [] and used and used[0] != loop_thread

    def test_kernel_scan_results(self, monkeypatch):
        monkeypatch.setattr(scan, "_kernel_scan_dump", lambda iface: [
            _Msg({"NL80211_ATTR_BSS": _Msg({"NL80211_BSS_BSSID": "aa:bb:cc:dd:ee:ff"})}),
        ])
        assert scan._kernel_scan_results("wlan0") == {"aa:bb:cc:dd:ee:ff": scan.KernelBss(None, None, None)}
        monkeypatch.setattr(scan, "_kernel_scan_dump", lambda iface: [
            _Msg({"NL80211_ATTR_BSS": _Msg({"NL80211_BSS_BSSID": "aa:bb:cc:dd:ee:ff",
                                             "NL80211_BSS_SEEN_MS_AGO": 250})}),
        ])
        monkeypatch.setattr(scan, "monotonic", lambda: 50.0)
        assert scan._kernel_scan_results("wlan0")["aa:bb:cc:dd:ee:ff"].heard == 49.75

        def boom(iface):
            raise PermissionError("netlink")

        monkeypatch.setattr(scan, "_kernel_scan_dump", boom)
        assert scan._kernel_scan_results("wlan0") == {}


# --- hearing the kernel announce its scans ------------------------------------

class TestScanAnnouncements:
    def test_sweep_over_reads_what_was_swept_and_on_which_card(self):
        swept = (2412, 2437, 2462)
        assert scan._sweep_over(_announcement(_RESULTS, swept), 4) == frozenset(swept)
        # Aborted: over, and what it heard is in the cache all the same, but the
        # frequencies named are the ones it was asked to sweep and not the ones
        # it got to, so none of them is claimed.
        assert scan._sweep_over(_announcement(_ABORTED, swept), 4) == frozenset()
        assert scan._sweep_over(_announcement(_ABORTED, swept, index=7), 4) is None
        # A kernel that flags an attribute made of attributes says the same.
        assert scan._sweep_over(_announcement(_RESULTS, swept, nested=_NESTED), 4) == frozenset(swept)
        # A sweep starting is not one finishing, and another card's is not this one's.
        assert scan._sweep_over(_announcement(_TRIGGERED, swept), 4) is None
        assert scan._sweep_over(_announcement(_RESULTS, swept, index=7), 4) is None

    def test_sweep_over_takes_a_datagram_as_it_comes(self):
        start = bytes(16) + bytes([_RESULTS, 1, 0, 0])
        ours = _attribute(3, struct.pack("=I", 4))
        swept = _attribute(44, _attribute(0, struct.pack("=I", 2412)) + _attribute(1, struct.pack("=I", 2437)))
        # An attribute of a length that is no multiple of four is followed by padding.
        assert scan._sweep_over(start + _attribute(52, b"abcde") + ours + swept, 4) == {2412, 2437}
        # Over, on this card, and no saying what was swept: nothing is claimed.
        assert scan._sweep_over(start + ours, 4) == frozenset()
        # Nothing that says which card: not known to be this one's.
        assert scan._sweep_over(start + swept, 4) is None
        assert scan._sweep_over(start + _attribute(3, b"\x04") + swept, 4) is None
        # Cut short, or not attributes at all: what could be read, and no error.
        assert scan._sweep_over(start + ours + swept[:-4], 4) == {2412}
        assert scan._sweep_over(start + ours + bytes(8) + swept, 4) == frozenset()
        assert scan._sweep_over(start + ours + b"\x00", 4) == frozenset()
        assert scan._sweep_over(bytes(16), 4) is None
        assert scan._sweep_over(b"", 4) is None

    def test_sweep_finished(self, monkeypatch):
        readable = []
        monkeypatch.setattr(scan, "select", lambda r, w, x, timeout: (list(r) if readable else [], [], []))
        events = _Events(
            _announcement(_RESULTS, (5180, 5745)), _announcement(_TRIGGERED, (2412,)),
            _announcement(_RESULTS, (2412,), index=7),
            OSError(errno.ENOBUFS, "No buffer space available"),
        )
        assert scan._sweep_finished(events, 4, 0.2) is None  # nothing arrived in time
        readable.append(True)
        assert scan._sweep_finished(events, 4, 0.2) == {5180, 5745}
        assert scan._sweep_finished(events, 4, 0.2) is None  # a sweep starting
        assert scan._sweep_finished(events, 4, 0.2) is None  # another card's
        # An overrun: something was missed, so the cache is to be looked at,
        # with nothing known of what was swept.
        assert scan._sweep_finished(events, 4, 0.2) == frozenset()

    def test_sweep_finished_only_waits_without_a_socket(self, monkeypatch):
        slept = []
        monkeypatch.setattr(scan, "sleep", slept.append)
        assert scan._sweep_finished(None, None, 0.2) is None and slept == [0.2]

    def test_scan_events_joins_the_scan_group_on_a_socket_of_its_own(self, monkeypatch):
        made = []

        def socket(family, kind, protocol):
            made.append((family, kind, protocol, _Events()))
            return made[-1][3]

        monkeypatch.setattr(scan, "socket", socket)
        monkeypatch.setattr(scan, "_scan_group", lambda: 24)
        monkeypatch.setattr(scan, "if_nametoindex", {"wlan0": 4}.__getitem__)
        events, index = scan._scan_events("wlan0")
        family, kind, protocol, sock = made[0]
        assert events is sock and not sock.closed and index == 4
        assert (family, kind, protocol) == (scan.AF_NETLINK, scan.SOCK_RAW, scan.NETLINK_GENERIC)
        assert sock.bound == (0, 0)
        assert sock.joined == (scan.SOL_NETLINK, scan.NETLINK_ADD_MEMBERSHIP, 24)

    def test_scan_events_are_not_to_be_had_without_nl80211_or_the_interface(self, monkeypatch):
        def absent():
            raise OSError("no such family")

        monkeypatch.setattr(scan, "socket", lambda *args: pytest.fail("a socket for nothing"))
        monkeypatch.setattr(scan, "if_nametoindex", lambda name: 4)
        monkeypatch.setattr(scan, "_scan_group", absent)
        assert scan._scan_events("wlan0") == (None, None)

        def unknown(name):
            raise OSError(errno.ENODEV, "No such device")

        monkeypatch.setattr(scan, "_scan_group", lambda: 24)
        monkeypatch.setattr(scan, "if_nametoindex", unknown)
        assert scan._scan_events("wlan9") == (None, None)

    def test_scan_events_closes_a_socket_it_could_not_join_with(self, monkeypatch):
        class Refused(_Events):
            def setsockopt(self, level, option, value):
                raise PermissionError("not allowed")

        sock = Refused()
        monkeypatch.setattr(scan, "socket", lambda family, kind, protocol: sock)
        monkeypatch.setattr(scan, "_scan_group", lambda: 24)
        monkeypatch.setattr(scan, "if_nametoindex", lambda name: 4)
        assert scan._scan_events("wlan0") == (None, None) and sock.closed

    def test_scan_group(self, monkeypatch):
        class FakeNL:
            closed = False
            mcast_groups = {"config": 23, "scan": 24}

            def bind(self):
                self.bound = True

            def close(self):
                FakeNL.closed = True

        monkeypatch.setattr(scan, "NL80211", FakeNL)
        assert scan._scan_group() == 24 and FakeNL.closed
        assert hasattr(scan._scan_group, "__wrapped__")  # pyroute2: not inside a running loop

    def test_scan_events_against_this_machine(self):
        # Real, wherever there is a Wi-Fi card to listen to: no privilege is needed.
        cards = ifpeek.get_wifi_interfaces()
        events, index = scan._scan_events(cards[0]) if cards else (None, None)
        if events is None:
            pytest.skip("no nl80211 to listen to here")
        try:
            assert events.fileno() >= 0 and index > 0
        finally:
            events.close()


# --- real, skip-guarded smoke -----------------------------------------------

class TestScanRealSmoke:
    def test_scan_against_live_daemon(self):
        try:
            aps = ifpeek.scan_access_points()
        except Exception:
            pytest.skip("no reachable Wi-Fi daemon")
        assert isinstance(aps, list)
        for ap in aps:
            assert isinstance(ap.ssid, str)
            assert isinstance(ap.signal_percent, int)
            assert ap.signal_dbm is None or isinstance(ap.signal_dbm, int)
            assert ap.seen_ms_ago is None or ap.seen_ms_ago >= 0

    def test_the_view_as_it_stands_says_nothing_of_what_was_swept(self):
        # No scan is asked for, so there is none whose sweeps could be heard.
        try:
            found = ifpeek.wifi_scan()
        except Exception:
            pytest.skip("no reachable Wi-Fi daemon")
        assert isinstance(found.access_points, list) and found.swept is None

    def test_an_interface_no_machine_has_is_no_scan_that_heard_nothing(self):
        try:
            daemon = ifpeek.wifi_daemon()
        except Exception:
            pytest.skip("no reachable Wi-Fi daemon")
        # A name is fifteen bytes at most to the kernel, so no interface is called this.
        nowhere = "no-such-interface"
        with pytest.raises(ifpeek.NoWifiInterface) as raised:
            ifpeek.wifi_scan(nowhere)
        assert (raised.value.daemon, raised.value.interface) == (daemon.name, nowhere)
        assert ifpeek.wifi_daemon(nowhere) == ifpeek.WifiDaemon(daemon.name, None, False)
