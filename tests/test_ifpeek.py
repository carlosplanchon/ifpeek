"""Tests for ifpeek.

The OS/kernel boundary (pyroute2 IPRoute/IW, and the netlink socket of watch())
is mocked so these run anywhere. A separate class (TestLoopbackSmoke) exercises
the always-present `lo` interface for real, and tests/test_kernel.py builds real
interfaces, addresses and routes in a network namespace of its own, to anchor the
mocks to actual kernel/pyroute2 behavior.
"""

import asyncio
import errno
import re
import threading
from itertools import islice

import pytest
from pyroute2.netlink.exceptions import NetlinkError

import ifpeek
from ifpeek import ifpeek as mod  # the implementation module, for monkeypatching


# --- fakes that mimic pyroute2 messages BY ATTRIBUTE NAME ---------------------

class FakeMsg:
    """A pyroute2-like netlink message. ``get_attr(name)`` resolves attributes by
    name; header fields (``index``, ``family``, ...) are read via subscription.
    Subscripting ``["attrs"]`` raises, so any regression to the old
    ``["attrs"][20][1]`` positional-attr access fails loudly."""

    def __init__(self, fields=None, **attrs):
        self._fields = fields or {}
        self._attrs = attrs

    def get_attr(self, name):
        return self._attrs.get(name)

    def get(self, key, default=None):
        return self._fields.get(key, default)

    def __getitem__(self, key):
        if key == "attrs":  # pragma: no cover - only hit on a regression
            raise AssertionError(
                "positional ['attrs'][..] access used instead of get_attr()"
            )
        return self._fields[key]


class FakeIPRoute:
    """A pyroute2.IPRoute answering from canned messages.

    ``link("get", ifname=...)`` and ``link("get", index=...)`` are how one
    interface is asked for, and they raise NetlinkError (ENODEV) when there is
    none, as the kernel does. ``get_links()`` is the dump of all of them. A link
    that carries no name, or no index, answers to any: most tests have one link
    and do not care what it is called. ``asked`` and ``dumps`` record which of
    the two ways was used."""

    def __init__(self, link=None, links=None, ifindex=None, addrs=None, routes=None):
        if links is None:
            if link is None and ifindex is not None:
                link = FakeMsg(fields={"index": ifindex})
            links = [link] if link is not None else []
        self._links = links
        self._addrs = addrs or []
        self._routes = routes or []
        self.asked = []
        self.dumps = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_links(self):
        self.dumps += 1
        return list(self._links)

    def link(self, command, ifname=None, index=None):
        assert command == "get", command
        self.asked.append(ifname if ifname is not None else index)
        for one in self._links:
            if ifname is not None and one.get_attr("IFLA_IFNAME") in (None, ifname):
                return [one]
            if index is not None and one.get("index") in (None, index):
                return [one]
        raise NetlinkError(19, "No such device")

    def get_addr(self):
        return self._addrs

    def get_default_routes(self):
        return self._routes


class FakeIW:
    def __init__(self, *devices, stations=()):
        self._devices = devices
        self._stations = stations

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def list_dev(self):
        return iter(self._devices)

    def get_stations(self, ifindex):
        return iter(self._stations)


class FakeSocket:
    """The netlink socket watch() opens. recv() hands out the canned datagrams
    in turn and then keeps repeating the last one, like a monitor that never
    goes quiet; a datagram that is an exception is raised instead. """

    def __init__(self, *datagrams):
        self._datagrams = list(datagrams)
        self.bound = None
        self.closed = False

    def bind(self, address):
        self.bound = address

    def recv(self, size):
        datagram = self._datagrams.pop(0) if len(self._datagrams) > 1 else self._datagrams[0]
        if isinstance(datagram, BaseException):
            raise datagram
        return datagram

    def close(self):
        self.closed = True


class FakeMarshal:
    """Stands in for pyroute2's rtnetlink parser: a canned "datagram" is
    already the list of messages it would decode to."""

    def parse(self, data):
        return data


class FakeIWError:
    """An IW whose station dump raises (e.g. a non-wireless interface)."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_stations(self, ifindex):
        raise OSError("not a wireless interface")


class FakeIWAbsent:
    """An IW that cannot even be opened: a machine with no wireless stack loaded
    has no nl80211 netlink family, and binding to it is what raises."""

    def __init__(self):
        raise NetlinkError(2, "No such file or directory")


# --- interface discovery -----------------------------------------------------

class TestDiscovery:
    def _patch(self, monkeypatch, types):
        """Links of the given {name: type}, and the IPRoute objects opened."""
        links = []
        for name, kind in types.items():
            attrs = {"IFLA_IFNAME": name}
            if kind not in ("loopback", "ethernet", "wifi"):
                attrs["IFLA_LINKINFO"] = FakeMsg(IFLA_INFO_KIND=kind)
            links.append(FakeMsg(fields={"ifi_type": 772 if kind == "loopback" else 1}, **attrs))
        opened = []

        def iproute():
            opened.append(FakeIPRoute(links=links))
            return opened[-1]

        monkeypatch.setattr(mod, "IPRoute", iproute)
        monkeypatch.setattr(mod, "__is_wireless", lambda name: types[name] == "wifi")
        return opened

    def test_loopback(self, monkeypatch):
        self._patch(monkeypatch, {"lo": "loopback", "enp0s31f6": "ethernet", "wlan0": "wifi"})
        assert ifpeek.get_loopback_interface() == ["lo"]

    def test_ethernet_excludes_virtual(self, monkeypatch):
        # docker0 (bridge) must not count as ethernet: the point of type-based discovery.
        self._patch(monkeypatch, {"lo": "loopback", "enp0s31f6": "ethernet",
                                  "wlan0": "wifi", "docker0": "bridge"})
        assert ifpeek.get_eth_interfaces() == ["enp0s31f6"]

    def test_wifi(self, monkeypatch):
        self._patch(monkeypatch, {"wlan0": "wifi", "wlan1": "wifi", "eth0": "ethernet"})
        assert ifpeek.get_wifi_interfaces() == ["wlan0", "wlan1"]

    def test_absent_class_is_empty_list(self, monkeypatch):
        self._patch(monkeypatch, {"lo": "loopback"})
        assert ifpeek.get_eth_interfaces() == []
        assert ifpeek.get_wifi_interfaces() == []

    def test_the_interfaces_are_classified_from_one_dump(self, monkeypatch):
        # One socket and one dump, however many interfaces there are. It used to
        # be a socket and a dump of every link for each interface, so a host with
        # two hundred of them (containers) took half a minute to say which was
        # the Wi-Fi card.
        types = {f"veth{n}": "veth" for n in range(40)} | {"lo": "loopback", "wlan0": "wifi"}
        opened = self._patch(monkeypatch, types)
        assert ifpeek.get_wifi_interfaces() == ["wlan0"]
        assert len(opened) == 1
        assert (opened[0].dumps, opened[0].asked) == (1, [])


# --- attributes resolved BY NAME (regression for the positional-index bug) ---

class TestInterfaceAttributes:
    def test_mac_address_via_get_attr(self, monkeypatch):
        link = FakeMsg(IFLA_ADDRESS="de:ad:be:ef:00:01")
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=link))
        assert ifpeek.interface_mac_address("eth0") == "de:ad:be:ef:00:01"

    def test_recv_and_sent_bytes_from_stats64(self, monkeypatch):
        link = FakeMsg(IFLA_STATS64={"rx_bytes": 123, "tx_bytes": 456})
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=link))
        assert ifpeek.interface_recv_bytes("eth0") == 123
        assert ifpeek.interface_sent_bytes("eth0") == 456

    def test_stats_fall_back_to_ifla_stats(self, monkeypatch):
        # Older kernels expose IFLA_STATS (32-bit) but not IFLA_STATS64.
        link = FakeMsg(IFLA_STATS={"rx_bytes": 7, "tx_bytes": 8})
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=link))
        assert ifpeek.interface_recv_bytes("eth0") == 7
        assert ifpeek.interface_sent_bytes("eth0") == 8

    def test_attribute_order_is_irrelevant(self, monkeypatch):
        # FakeMsg raises on positional access, so this passing proves the code
        # never indexes attrs by position (the original bug).
        link = FakeMsg(
            IFLA_ADDRESS="00:11:22:33:44:55",
            IFLA_STATS64={"rx_bytes": 1, "tx_bytes": 2},
        )
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=link))
        assert ifpeek.interface_mac_address("eth0") == "00:11:22:33:44:55"
        assert ifpeek.interface_sent_bytes("eth0") == 2

    def test_unknown_interface_returns_none(self, monkeypatch):
        # Consistent with the rest of the library: unknown interface -> None (not IndexError).
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[]))
        assert ifpeek.interface_mac_address("nope0") is None
        assert ifpeek.interface_recv_bytes("nope0") is None
        assert ifpeek.interface_sent_bytes("nope0") is None

    def test_one_interface_is_asked_for_by_name_and_nothing_is_dumped(self, monkeypatch):
        # `get_links(ifname=...)` dumps every link of the machine and keeps one.
        # The kernel is asked for the one instead, among others that are there.
        links = [FakeMsg(IFLA_IFNAME=name, IFLA_MTU=mtu)
                 for name, mtu in (("lo", 65536), ("eth0", 1500), ("wg0", 1420))]
        fake = FakeIPRoute(links=links)
        monkeypatch.setattr(mod, "IPRoute", lambda: fake)
        assert ifpeek.interface_mtu("wg0") == 1420
        assert (fake.asked, fake.dumps) == (["wg0"], 0)


class TestOperstate:
    def _patch(self, monkeypatch, link):
        links = [link] if link is not None else []
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=links))

    def test_up(self, monkeypatch):
        self._patch(monkeypatch, FakeMsg(IFLA_OPERSTATE="UP"))
        assert ifpeek.interface_operstate("eth0") == "UP"

    def test_down(self, monkeypatch):
        self._patch(monkeypatch, FakeMsg(IFLA_OPERSTATE="DOWN"))
        assert ifpeek.interface_operstate("eth0") == "DOWN"

    def test_dormant(self, monkeypatch):
        # A Wi-Fi association in progress: the state the UP/DOWN-only
        # implementation could not report.
        self._patch(monkeypatch, FakeMsg(IFLA_OPERSTATE="DORMANT"))
        assert ifpeek.interface_operstate("wlan0") == "DORMANT"

    def test_unknown_interface_returns_none(self, monkeypatch):
        # get_links(ifname=...) -> [] means the interface does not exist.
        self._patch(monkeypatch, None)
        assert ifpeek.interface_operstate("nope0") is None


# --- rfkill ------------------------------------------------------------------

class TestRfkill:
    """rfkill answers the one question operstate and carrier cannot: is the radio on?"""

    def _sysfs(self, monkeypatch, tmp_path, hard="0", soft="0",
               under_phy=True, phy_name="phy0", switch="rfkill0"):
        net = tmp_path / "net"
        phy = net / "wlan0" / "phy80211"
        phy.mkdir(parents=True)
        (phy / "name").write_text(f"{phy_name}\n")
        rfkill = tmp_path / "rfkill"
        rfkill.mkdir()
        if switch:
            where = (phy if under_phy else rfkill) / switch
            where.mkdir()
            (where / "hard").write_text(f"{hard}\n")
            (where / "soft").write_text(f"{soft}\n")
            if not under_phy:
                (where / "name").write_text(f"{phy_name}\n")
        monkeypatch.setattr(mod, "_SYSFS_NET", str(net))
        monkeypatch.setattr(mod, "_SYSFS_RFKILL", str(rfkill))

    def test_a_radio_nothing_is_blocking(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path)
        assert ifpeek.interface_rfkill("wlan0") is None

    def test_a_soft_block(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, soft="1")
        assert ifpeek.interface_rfkill("wlan0") == "soft"

    def test_a_hard_block(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, hard="1")
        assert ifpeek.interface_rfkill("wlan0") == "hard"

    def test_hard_wins_over_soft(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, hard="1", soft="1")
        assert ifpeek.interface_rfkill("wlan0") == "hard"

    def test_a_switch_registered_under_the_phy_name_instead(self, monkeypatch, tmp_path):
        # Some drivers do not link the switch under phy80211; it is found by the
        # phy's own name in /sys/class/rfkill.
        self._sysfs(monkeypatch, tmp_path, soft="1", under_phy=False)
        assert ifpeek.interface_rfkill("wlan0") == "soft"

    def test_a_switch_belonging_to_another_radio_is_not_ours(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, soft="1", under_phy=False, phy_name="phy0")
        rfkill = tmp_path / "rfkill" / "rfkill0"
        (rfkill / "name").write_text("hci0\n")  # the Bluetooth radio, blocked
        assert ifpeek.interface_rfkill("wlan0") is None

    def test_no_switch_at_all_is_not_a_block(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, switch=None)
        assert ifpeek.interface_rfkill("wlan0") is None

    def test_an_interface_sysfs_has_never_heard_of(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path)
        assert ifpeek.interface_rfkill("nope0") is None

    def test_an_unreadable_switch_is_not_a_block(self, monkeypatch, tmp_path):
        self._sysfs(monkeypatch, tmp_path, soft="1")
        (tmp_path / "net" / "wlan0" / "phy80211" / "rfkill0" / "soft").unlink()
        assert ifpeek.interface_rfkill("wlan0") is None


# --- interface typing --------------------------------------------------------

class TestInterfaceType:
    def _link(self, ifi_type, kind=None):
        attrs = {}
        if kind is not None:
            attrs["IFLA_LINKINFO"] = FakeMsg(IFLA_INFO_KIND=kind)
        return FakeMsg(fields={"ifi_type": ifi_type}, **attrs)

    def _patch(self, monkeypatch, link, wireless=False):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[link]))
        monkeypatch.setattr(mod, "__is_wireless", lambda i: wireless)

    def test_loopback(self, monkeypatch):
        self._patch(monkeypatch, self._link(772))
        assert ifpeek.interface_type("lo") == "loopback"

    def test_ethernet(self, monkeypatch):
        self._patch(monkeypatch, self._link(1), wireless=False)
        assert ifpeek.interface_type("eth0") == "ethernet"

    def test_wifi(self, monkeypatch):
        self._patch(monkeypatch, self._link(1), wireless=True)
        assert ifpeek.interface_type("wlan0") == "wifi"

    def test_virtual_kind_wins(self, monkeypatch):
        self._patch(monkeypatch, self._link(1, kind="bridge"))
        assert ifpeek.interface_type("docker0") == "bridge"

    def test_unknown_hardware_type(self, monkeypatch):
        self._patch(monkeypatch, self._link(99))
        assert ifpeek.interface_type("weird0") == "unknown"

    def test_unknown_interface(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[]))
        assert ifpeek.interface_type("nope0") == "unknown"

    def test_is_wireless_helper(self):
        # getattr avoids name-mangling of `mod.__is_wireless` inside this class.
        is_wireless = getattr(mod, "__is_wireless")
        assert is_wireless("lo") is False  # lo is never wireless (real sysfs)


class TestInterfaceExtras:
    def test_mtu(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=FakeMsg(IFLA_MTU=1500)))
        assert ifpeek.interface_mtu("eth0") == 1500

    def test_mtu_unknown_interface(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[]))
        assert ifpeek.interface_mtu("nope0") is None

    def test_has_carrier(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=FakeMsg(IFLA_CARRIER=1)))
        assert ifpeek.interface_has_carrier("eth0") is True
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=FakeMsg(IFLA_CARRIER=0)))
        assert ifpeek.interface_has_carrier("eth0") is False

    def test_has_carrier_none_when_absent(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=FakeMsg()))
        assert ifpeek.interface_has_carrier("eth0") is None
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[]))
        assert ifpeek.interface_has_carrier("nope0") is None

    def test_stats(self, monkeypatch):
        link = FakeMsg(IFLA_STATS64={
            "rx_bytes": 1, "tx_bytes": 2, "rx_packets": 3, "tx_packets": 4,
            "rx_errors": 5, "tx_errors": 6, "rx_dropped": 7, "tx_dropped": 8})
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=link))
        assert ifpeek.interface_stats("eth0") == ifpeek.InterfaceStats(1, 2, 3, 4, 5, 6, 7, 8)

    def test_stats_none_when_absent(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(link=FakeMsg()))
        assert ifpeek.interface_stats("eth0") is None

    def test_stats_unknown_interface(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=[]))
        assert ifpeek.interface_stats("nope0") is None


class TestInterfaceRate:
    def _stats(self, rx, tx):
        return ifpeek.InterfaceStats(rx, tx, 0, 0, 0, 0, 0, 0)

    def test_rate(self, monkeypatch):
        samples = iter([self._stats(1000, 2000), self._stats(3000, 2500)])
        monkeypatch.setattr(mod, "interface_stats", lambda i: next(samples))
        monkeypatch.setattr(mod, "monotonic", iter([10.0, 12.0]).__next__)  # elapsed 2s
        monkeypatch.setattr(mod, "sleep", lambda s: None)
        assert ifpeek.interface_rate("eth0", 2.0) == ifpeek.InterfaceRate(1000.0, 250.0)

    def test_none_when_first_sample_fails(self, monkeypatch):
        monkeypatch.setattr(mod, "interface_stats", lambda i: None)
        monkeypatch.setattr(mod, "monotonic", lambda: 0.0)
        monkeypatch.setattr(mod, "sleep", lambda s: None)
        assert ifpeek.interface_rate("eth0") is None

    def test_none_when_second_sample_fails(self, monkeypatch):
        samples = iter([self._stats(1, 1), None])
        monkeypatch.setattr(mod, "interface_stats", lambda i: next(samples))
        monkeypatch.setattr(mod, "monotonic", iter([0.0, 1.0]).__next__)
        monkeypatch.setattr(mod, "sleep", lambda s: None)
        assert ifpeek.interface_rate("eth0") is None

    def test_none_when_no_elapsed(self, monkeypatch):
        samples = iter([self._stats(1, 1), self._stats(2, 2)])
        monkeypatch.setattr(mod, "interface_stats", lambda i: next(samples))
        monkeypatch.setattr(mod, "monotonic", iter([5.0, 5.0]).__next__)  # elapsed 0
        monkeypatch.setattr(mod, "sleep", lambda s: None)
        assert ifpeek.interface_rate("eth0") is None


# --- access point: ESSID (nl80211 interface info) ---------------------------

class TestEssid:
    def test_essid(self, monkeypatch):
        dev = FakeMsg(NL80211_ATTR_IFNAME="wlan0", NL80211_ATTR_SSID="MyNet")
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(dev))
        assert ifpeek.access_point_essid("wlan0") == "MyNet"

    def test_essid_not_associated(self, monkeypatch):
        dev = FakeMsg(NL80211_ATTR_IFNAME="wlan0")  # no SSID attr
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(dev))
        assert ifpeek.access_point_essid("wlan0") is None

    def test_essid_interface_absent(self, monkeypatch):
        monkeypatch.setattr(mod, "IW", lambda: FakeIW())
        assert ifpeek.access_point_essid("wlan0") is None

    def test_a_name_that_is_not_utf8_is_still_text(self, monkeypatch):
        # pyroute2 hands the raw bytes back when a name does not decode, so
        # this returned bytes where it promises str, and a name the scan gave as
        # "Caf\ufffd" was b"Caf\xe9" here: the same network, never equal.
        dev = FakeMsg(NL80211_ATTR_IFNAME="wlan0", NL80211_ATTR_SSID=b"Caf\xe9")
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(dev))
        assert ifpeek.access_point_essid("wlan0") == "Caf\ufffd"

    def test_no_wireless_stack_at_all_is_not_a_wifi_interface(self, monkeypatch):
        # Without nl80211 the socket cannot be opened. The getters that read the
        # station already answered None to that; these two raised NetlinkError.
        monkeypatch.setattr(mod, "IW", FakeIWAbsent)
        assert ifpeek.access_point_essid("eth0") is None
        assert ifpeek.access_point_frequency("eth0") is None


# --- access point: BSSID and signal from the associated nl80211 station ------

class TestAccessPointStation:
    """In managed mode the single station is the AP: its MAC is the BSSID and
    its signal is the AP signal. No external tools, no root."""

    def _patch(self, monkeypatch, station=None, raises=False):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4))
        if raises:
            monkeypatch.setattr(mod, "IW", lambda: FakeIWError())
        else:
            stations = [station] if station is not None else []
            monkeypatch.setattr(mod, "IW", lambda: FakeIW(stations=stations))

    def test_bssid(self, monkeypatch):
        self._patch(monkeypatch, FakeMsg(NL80211_ATTR_MAC="FC:40:09:C3:4D:01"))
        assert ifpeek.access_point_mac_address("wlan0") == "fc:40:09:c3:4d:01"
        # station has no STA_INFO -> signal is None (covers that branch)
        assert ifpeek.access_point_signal_dbm("wlan0") is None

    def test_signal_dbm(self, monkeypatch):
        station = FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(NL80211_STA_INFO_SIGNAL=-31))
        self._patch(monkeypatch, station)
        assert ifpeek.access_point_signal_dbm("wlan0") == -31
        # station has no MAC -> bssid is None (covers that branch)
        assert ifpeek.access_point_mac_address("wlan0") is None

    def test_signal_percent_derived_from_dbm(self, monkeypatch):
        station = FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(NL80211_STA_INFO_SIGNAL=-60))
        self._patch(monkeypatch, station)
        assert ifpeek.access_point_signal_percent("wlan0") == 80  # 2 * (-60 + 100)

    def test_signal_percent_is_clamped(self, monkeypatch):
        station = FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(NL80211_STA_INFO_SIGNAL=-20))
        self._patch(monkeypatch, station)
        assert ifpeek.access_point_signal_percent("wlan0") == 100  # clamped at 100

    def test_not_associated_returns_none(self, monkeypatch):
        self._patch(monkeypatch, station=None)  # no stations
        assert ifpeek.access_point_mac_address("wlan0") is None
        assert ifpeek.access_point_signal_dbm("wlan0") is None
        assert ifpeek.access_point_signal_percent("wlan0") is None

    def test_non_wireless_interface_returns_none(self, monkeypatch):
        self._patch(monkeypatch, raises=True)  # get_stations raises
        assert ifpeek.access_point_mac_address("eth0") is None
        assert ifpeek.access_point_signal_dbm("eth0") is None

    def test_unknown_interface_returns_none(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=None))
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(stations=[]))
        assert ifpeek.access_point_mac_address("nope0") is None


class TestAccessPointRadio:
    def test_frequency(self, monkeypatch):
        dev = FakeMsg(NL80211_ATTR_IFNAME="wlan0", NL80211_ATTR_WIPHY_FREQ=5280)
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(dev))
        assert ifpeek.access_point_frequency("wlan0") == 5280

    def test_frequency_none_when_not_associated(self, monkeypatch):
        monkeypatch.setattr(mod, "IW", lambda: FakeIW())  # no device
        assert ifpeek.access_point_frequency("wlan0") is None

    def test_bitrate_prefers_32bit(self, monkeypatch):
        station = FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(
            NL80211_STA_INFO_TX_BITRATE=FakeMsg(NL80211_RATE_INFO_BITRATE32=8667)))
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4))
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(stations=[station]))
        assert ifpeek.access_point_bitrate("wlan0") == 866.7  # 8667 * 100kbps -> Mbps

    def test_bitrate_falls_back_to_16bit(self, monkeypatch):
        station = FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(
            NL80211_STA_INFO_TX_BITRATE=FakeMsg(NL80211_RATE_INFO_BITRATE=1300)))
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4))
        monkeypatch.setattr(mod, "IW", lambda: FakeIW(stations=[station]))
        assert ifpeek.access_point_bitrate("wlan0") == 130.0

    def test_bitrate_none_cases(self, monkeypatch):
        def patch(station):
            monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4))
            monkeypatch.setattr(mod, "IW", lambda: FakeIW(stations=[station] if station else []))

        patch(None)                                                  # no station
        assert ifpeek.access_point_bitrate("wlan0") is None
        patch(FakeMsg())                                             # station, no STA_INFO
        assert ifpeek.access_point_bitrate("wlan0") is None
        patch(FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg()))              # STA_INFO, no TX_BITRATE
        assert ifpeek.access_point_bitrate("wlan0") is None
        patch(FakeMsg(NL80211_ATTR_STA_INFO=FakeMsg(NL80211_STA_INFO_TX_BITRATE=FakeMsg())))  # no rate
        assert ifpeek.access_point_bitrate("wlan0") is None


# --- IP addresses, default gateway and DNS ----------------------------------

class TestInterfaceIpAddresses:
    def test_ipv4(self, monkeypatch):
        addrs = [
            FakeMsg(fields={"index": 4, "family": 2}, IFA_ADDRESS="192.168.1.16"),
            FakeMsg(fields={"index": 1, "family": 2}, IFA_ADDRESS="127.0.0.1"),
            FakeMsg(fields={"index": 4, "family": 10}, IFA_ADDRESS="fe80::1"),
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4, addrs=addrs))
        assert ifpeek.interface_ipv4_addresses("wlan0") == ["192.168.1.16"]

    def test_ipv6(self, monkeypatch):
        addrs = [
            FakeMsg(fields={"index": 4, "family": 10}, IFA_ADDRESS="2800::1"),
            FakeMsg(fields={"index": 4, "family": 10}, IFA_ADDRESS="fe80::1"),
            FakeMsg(fields={"index": 4, "family": 2}, IFA_ADDRESS="192.168.1.16"),
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=4, addrs=addrs))
        assert ifpeek.interface_ipv6_addresses("wlan0") == ["2800::1", "fe80::1"]

    def test_unknown_interface_is_empty(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=None))
        assert ifpeek.interface_ipv4_addresses("nope0") == []

    def test_a_point_to_point_address_is_the_local_one_not_the_peers(self, monkeypatch):
        # `ip addr add 10.9.0.1 peer 10.9.0.2 dev ppp0`: IFA_ADDRESS is the far
        # end there and IFA_LOCAL is ours. Reading the first reported the
        # provider's address as this machine's.
        addrs = [
            FakeMsg(fields={"index": 7, "family": 2}, IFA_ADDRESS="10.9.0.2", IFA_LOCAL="10.9.0.1"),
            FakeMsg(fields={"index": 7, "family": 10}, IFA_ADDRESS="fd00:9::2", IFA_LOCAL="fd00:9::1"),
            FakeMsg(fields={"index": 7, "family": 10}, IFA_ADDRESS="fe80::1"),  # no IFA_LOCAL: as before
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(ifindex=7, addrs=addrs))
        assert ifpeek.interface_ipv4_addresses("ppp0") == ["10.9.0.1"]
        assert ifpeek.interface_ipv6_addresses("ppp0") == ["fd00:9::1", "fe80::1"]


class TestDefaultGateway:
    def test_ipv4(self, monkeypatch):
        routes = [
            FakeMsg(fields={"family": 10}, RTA_GATEWAY="fe80::1"),
            FakeMsg(fields={"family": 2}, RTA_GATEWAY="192.168.1.1"),
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_gateway_ipv4() == "192.168.1.1"

    def test_ipv6(self, monkeypatch):
        routes = [FakeMsg(fields={"family": 10}, RTA_GATEWAY="fe80::1")]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_gateway_ipv6() == "fe80::1"

    def test_none_when_no_default_route(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=[]))
        assert ifpeek.default_gateway_ipv4() is None

    def test_a_default_route_of_another_table_is_not_the_default_route(self, monkeypatch):
        # A second uplink kept in a table of its own, for packets from its own
        # address. pyroute2 0.9.7 lists every table's default routes, and the
        # tables are dumped in an order that puts this one first: the machine's
        # default gateway came out as an uplink its packets do not leave by.
        routes = [
            default_route(table=100, RTA_TABLE=100, RTA_GATEWAY="10.2.0.1", RTA_OIF=3),
            default_route(RTA_TABLE=254, RTA_GATEWAY="10.1.0.1", RTA_OIF=2),
        ]
        links = [FakeMsg(fields={"index": 2}, IFLA_IFNAME="lan0"),
                 FakeMsg(fields={"index": 3}, IFLA_IFNAME="wan0")]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes, links=links))
        assert ifpeek.default_gateway_ipv4() == "10.1.0.1"
        assert ifpeek.default_interface() == "lan0"

    def test_the_lowest_metric_is_the_route_in_use(self, monkeypatch):
        routes = [
            default_route(RTA_GATEWAY="10.1.0.1", RTA_OIF=2, RTA_PRIORITY=600),
            default_route(RTA_GATEWAY="10.2.0.1", RTA_OIF=3, RTA_PRIORITY=100),
            default_route(family=10, RTA_GATEWAY="fe80::2", RTA_PRIORITY=1024),
            default_route(family=10, RTA_GATEWAY="fe80::1", RTA_PRIORITY=256),
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_gateway_ipv4() == "10.2.0.1"
        assert ifpeek.default_gateway_ipv6() == "fe80::1"

    def test_a_route_with_no_metric_is_metric_nought(self, monkeypatch):
        routes = [
            default_route(RTA_GATEWAY="10.1.0.1", RTA_PRIORITY=600),
            default_route(RTA_GATEWAY="10.2.0.1"),  # no RTA_PRIORITY: the kernel leaves 0 out
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_gateway_ipv4() == "10.2.0.1"

    def test_a_route_out_of_a_device_has_no_gateway_and_borrows_none(self, monkeypatch):
        # `default dev vpn0 metric 50` over `default via 10.1.0.1 dev lan0 metric
        # 600`. The route in use has no gateway, and the answer used to be the
        # spare route's: a gateway on one interface beside a default interface
        # that was the other.
        routes = [
            default_route(RTA_OIF=5, RTA_PRIORITY=50),
            default_route(RTA_GATEWAY="10.1.0.1", RTA_OIF=2, RTA_PRIORITY=600),
        ]
        links = [FakeMsg(fields={"index": 2}, IFLA_IFNAME="lan0"),
                 FakeMsg(fields={"index": 5}, IFLA_IFNAME="vpn0")]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes, links=links))
        assert ifpeek.default_gateway_ipv4() is None
        assert ifpeek.default_interface() == "vpn0"

    def test_a_multipath_route_gives_its_first_next_hop(self, monkeypatch):
        # `default nexthop via 10.1.0.1 dev lan0 nexthop via 10.2.0.1 dev wan0`:
        # the gateways and interfaces are inside RTA_MULTIPATH, and a machine
        # with two uplinks balanced like this was told it had no default route.
        hops = [FakeMsg(fields={"oif": 2}, RTA_GATEWAY="10.1.0.1"),
                FakeMsg(fields={"oif": 3}, RTA_GATEWAY="10.2.0.1")]
        routes = [default_route(RTA_MULTIPATH=hops)]
        links = [FakeMsg(fields={"index": 2}, IFLA_IFNAME="lan0"),
                 FakeMsg(fields={"index": 3}, IFLA_IFNAME="wan0")]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes, links=links))
        assert ifpeek.default_gateway_ipv4() == "10.1.0.1"
        assert ifpeek.default_interface() == "lan0"

    def test_a_cached_copy_of_a_route_is_not_a_route(self, monkeypatch):
        routes = [
            default_route(flags=0x200, RTA_GATEWAY="10.9.9.9"),  # RTM_F_CLONED
            default_route(RTA_GATEWAY="10.1.0.1"),
        ]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_gateway_ipv4() == "10.1.0.1"


def default_route(family=2, table=254, flags=0, **attrs):
    """A default route as a dump lists it: its table and flags are header fields."""
    return FakeMsg(fields={"family": family, "table": table, "flags": flags}, **attrs)


class TestDnsServers:
    def test_prefers_systemd_resolved(self, monkeypatch, tmp_path):
        run = tmp_path / "run-resolv.conf"
        run.write_text("# comment\nnameserver 192.168.1.1\nnameserver fe80::1%4\nsearch .\n")
        etc = tmp_path / "etc-resolv.conf"
        etc.write_text("nameserver 127.0.0.53\n")
        monkeypatch.setattr(mod, "_RESOLV_CONF_PATHS", (str(run), str(etc)))
        assert ifpeek.dns_servers() == ["192.168.1.1", "fe80::1%4"]

    def test_falls_back_to_etc(self, monkeypatch, tmp_path):
        missing = tmp_path / "absent.conf"
        etc = tmp_path / "etc-resolv.conf"
        etc.write_text("nameserver 8.8.8.8\n")
        monkeypatch.setattr(mod, "_RESOLV_CONF_PATHS", (str(missing), str(etc)))
        assert ifpeek.dns_servers() == ["8.8.8.8"]

    def test_empty_when_no_nameservers(self, monkeypatch, tmp_path):
        empty = tmp_path / "empty.conf"
        empty.write_text("# nothing here\nsearch example.com\n")
        monkeypatch.setattr(mod, "_RESOLV_CONF_PATHS", (str(empty),))
        assert ifpeek.dns_servers() == []


class TestDefaultInterface:
    def test_returns_default_route_interface(self, monkeypatch):
        routes = [FakeMsg(fields={"family": 2}, RTA_OIF=4)]
        monkeypatch.setattr(
            mod, "IPRoute",
            lambda: FakeIPRoute(routes=routes, link=FakeMsg(IFLA_IFNAME="wlan0")),
        )
        assert ifpeek.default_interface() == "wlan0"

    def test_prefers_ipv4_over_ipv6(self, monkeypatch):
        routes = [FakeMsg(fields={"family": 10}, RTA_OIF=9),
                  FakeMsg(fields={"family": 2}, RTA_OIF=4)]
        monkeypatch.setattr(
            mod, "IPRoute",
            lambda: FakeIPRoute(routes=routes, link=FakeMsg(IFLA_IFNAME="wlan0")),
        )
        assert ifpeek.default_interface() == "wlan0"

    def test_none_when_no_default_route(self, monkeypatch):
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=[]))
        assert ifpeek.default_interface() is None

    def test_none_when_default_route_has_no_oif(self, monkeypatch):
        routes = [FakeMsg(fields={"family": 2})]  # family matches but no RTA_OIF
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes))
        assert ifpeek.default_interface() is None

    def test_ipv6_when_there_is_no_ipv4_default_route(self, monkeypatch):
        routes = [default_route(family=10, RTA_GATEWAY="fe80::1", RTA_OIF=9)]
        monkeypatch.setattr(
            mod, "IPRoute",
            lambda: FakeIPRoute(routes=routes, link=FakeMsg(IFLA_IFNAME="eth0")),
        )
        assert ifpeek.default_interface() == "eth0"

    def test_none_when_the_interface_went_away_meanwhile(self, monkeypatch):
        # The route names an index, and by the time its name is asked for the
        # interface may be gone: that is no interface, not an IndexError.
        routes = [default_route(RTA_GATEWAY="10.1.0.1", RTA_OIF=4)]
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(routes=routes, links=[]))
        assert ifpeek.default_interface() is None


# --- network event stream (watch) -------------------------------------------

class TestNetworkEventTranslation:
    def _translate(self, msg):
        return getattr(mod, "__to_network_event")(msg)  # getattr avoids name mangling

    def test_link_new(self):
        msg = FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                      IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP")
        assert self._translate(msg) == ifpeek.NetworkEvent(
            "link", "new", "wlan0", 4, {"operstate": "UP"})

    def test_link_del(self):
        msg = FakeMsg(fields={"event": "RTM_DELLINK", "index": 5}, IFLA_IFNAME="eth0")
        e = self._translate(msg)
        assert (e.kind, e.action, e.interface) == ("link", "del", "eth0")

    def test_address_new_v4(self):
        msg = FakeMsg(fields={"event": "RTM_NEWADDR", "index": 4, "family": 2},
                      IFA_LABEL="wlan0", IFA_ADDRESS="192.168.1.16")
        assert self._translate(msg) == ifpeek.NetworkEvent(
            "address", "new", "wlan0", 4, {"address": "192.168.1.16", "family": "inet"})

    def test_address_del_v6_without_label(self):
        msg = FakeMsg(fields={"event": "RTM_DELADDR", "index": 4, "family": 10},
                      IFA_ADDRESS="fe80::1")
        e = self._translate(msg)
        assert (e.kind, e.action, e.interface) == ("address", "del", None)
        assert e.detail == {"address": "fe80::1", "family": "inet6"}

    def test_address_on_a_point_to_point_link_is_the_local_one(self):
        msg = FakeMsg(fields={"event": "RTM_NEWADDR", "index": 7, "family": 2},
                      IFA_LABEL="ppp0", IFA_ADDRESS="10.9.0.2", IFA_LOCAL="10.9.0.1")
        assert self._translate(msg).detail == {"address": "10.9.0.1", "family": "inet"}

    def test_route_new(self):
        msg = FakeMsg(fields={"event": "RTM_NEWROUTE", "family": 2, "dst_len": 0},
                      RTA_OIF=4, RTA_GATEWAY="192.168.1.1")
        assert self._translate(msg) == ifpeek.NetworkEvent(
            "route", "new", None, 4,
            {"gateway": "192.168.1.1", "dst_len": 0, "family": "inet"})

    def test_route_del_without_oif(self):
        e = self._translate(FakeMsg(fields={"event": "RTM_DELROUTE", "family": 10}))
        assert (e.kind, e.action, e.index) == ("route", "del", 0)

    def test_unknown_event_is_skipped(self):
        assert self._translate(FakeMsg(fields={"event": "RTM_NEWNEIGH"})) is None


class TestWatch:
    def _watch(self, monkeypatch, *datagrams, links=()):
        """Stand a canned socket in for the netlink one, and return it."""
        sock = FakeSocket(*datagrams)
        monkeypatch.setattr(mod, "socket", lambda family, kind, protocol: sock)
        monkeypatch.setattr(mod, "MarshalRtnl", FakeMarshal)
        monkeypatch.setattr(mod, "IPRoute", lambda: FakeIPRoute(links=list(links)))
        return sock

    def test_yields_events_skipping_noise(self, monkeypatch):
        batch = [
            FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                    IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP"),
            FakeMsg(fields={"event": "RTM_NEWNEIGH"}),  # noise -> skipped
            FakeMsg(fields={"event": "RTM_NEWADDR", "index": 4, "family": 2},
                    IFA_LABEL="wlan0", IFA_ADDRESS="192.168.1.16"),
        ]
        self._watch(monkeypatch, batch)
        assert [e.kind for e in islice(ifpeek.watch(), 2)] == ["link", "address"]

    def test_interface_filter(self, monkeypatch):
        batch = [
            FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                    IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP"),
            FakeMsg(fields={"event": "RTM_NEWLINK", "index": 5},
                    IFLA_IFNAME="eth0", IFLA_OPERSTATE="DOWN"),  # filtered out
            FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                    IFLA_IFNAME="wlan0", IFLA_OPERSTATE="DOWN"),
        ]
        self._watch(monkeypatch, batch)
        events = list(islice(ifpeek.watch("wlan0"), 2))
        assert len(events) == 2 and all(e.interface == "wlan0" for e in events)

    def test_interface_filter_keeps_route_and_ipv6_events(self, monkeypatch):
        # Route events (interface=None) and IPv6 address events (no IFA_LABEL)
        # must survive the filter: they are matched by interface index.
        batch = [
            FakeMsg(fields={"event": "RTM_NEWROUTE", "family": 2, "dst_len": 0},
                    RTA_OIF=4, RTA_GATEWAY="192.168.1.1"),
            FakeMsg(fields={"event": "RTM_DELADDR", "index": 4, "family": 10},
                    IFA_ADDRESS="fe80::1"),
            FakeMsg(fields={"event": "RTM_NEWROUTE", "family": 2, "dst_len": 0},
                    RTA_OIF=9),  # another interface -> filtered out
        ]
        self._watch(monkeypatch, batch, links=[FakeMsg(fields={"index": 4}, IFLA_IFNAME="wlan0")])
        events = list(islice(ifpeek.watch("wlan0"), 2))
        assert [e.kind for e in events] == ["route", "address"]
        assert all(e.index == 4 for e in events)

    def test_an_interface_that_appears_after_the_watch_began_is_followed(self, monkeypatch):
        # A dongle not plugged in yet. Its index was looked up once, at the
        # start, and found nothing, so its link and IPv4 address events came
        # through by name and its route and IPv6 address events never did. The
        # link event says which index the name has now.
        route = FakeMsg(fields={"event": "RTM_NEWROUTE", "family": 2, "dst_len": 0},
                        RTA_OIF=7, RTA_GATEWAY="192.168.1.1")
        address = FakeMsg(fields={"event": "RTM_NEWADDR", "index": 7, "family": 10},
                          IFA_ADDRESS="fe80::7")
        appears = FakeMsg(fields={"event": "RTM_NEWLINK", "index": 7},
                          IFLA_IFNAME="wlan0", IFLA_OPERSTATE="DOWN")
        self._watch(monkeypatch, [route], [appears], [route, address])  # no such link at first
        events = list(islice(ifpeek.watch("wlan0"), 3))
        # The first route is index 7's before anything said index 7 was wlan0.
        assert [(e.kind, e.index) for e in events] == [("link", 7), ("route", 7), ("address", 7)]

    def test_an_interface_that_is_removed_and_comes_back_has_a_new_index(self, monkeypatch):
        gone = FakeMsg(fields={"event": "RTM_DELLINK", "index": 4}, IFLA_IFNAME="wlan0")
        stale = FakeMsg(fields={"event": "RTM_NEWROUTE", "family": 2, "dst_len": 0}, RTA_OIF=4)
        back = FakeMsg(fields={"event": "RTM_NEWLINK", "index": 9},
                       IFLA_IFNAME="wlan0", IFLA_OPERSTATE="DOWN")
        address = FakeMsg(fields={"event": "RTM_NEWADDR", "index": 9, "family": 10},
                          IFA_ADDRESS="fe80::9")
        self._watch(monkeypatch, [gone, stale], [back], [address],
                    links=[FakeMsg(fields={"index": 4}, IFLA_IFNAME="wlan0")])
        events = list(islice(ifpeek.watch("wlan0"), 3))
        # Index 4 is nobody's once the link is gone: whatever takes that number
        # next is another interface, and its route is not ours.
        assert [(e.kind, e.action, e.index) for e in events] == [
            ("link", "del", 4), ("link", "new", 9), ("address", "new", 9),
        ]

    def test_subscribed_by_the_call_and_closed_with_the_generator(self, monkeypatch):
        # Nothing was subscribed until the first next(), so whatever happened
        # between calling watch() and iterating it was lost.
        sock = self._watch(monkeypatch, [])
        events = ifpeek.watch()
        assert sock.bound == (0, mod._WATCH_GROUPS)
        assert not sock.closed
        events.close()
        assert sock.closed

    def test_timeout_yields_none_on_idle(self, monkeypatch):
        batch = [FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                         IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP")]
        sock = self._watch(monkeypatch, batch)
        waits = []
        selects = iter([([], [], []), ([sock], [], [])])  # idle, then readable

        def select(readers, writers, errors, wait):
            waits.append((readers, wait))
            return next(selects)

        monkeypatch.setattr(mod, "select", select)
        events = list(islice(ifpeek.watch(timeout=0.1), 2))
        assert events[0] is None  # idle tick
        assert events[1].kind == "link"
        # It is our own socket that is waited on, for no longer than the timeout.
        assert all(readers == [sock] and 0 <= wait <= 0.1 for readers, wait in waits)

    def test_without_timeout_select_is_not_used(self, monkeypatch):
        batch = [FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                         IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP")]
        self._watch(monkeypatch, batch)

        def unexpected_select(*args):
            raise AssertionError("select() must not be called without timeout")

        monkeypatch.setattr(mod, "select", unexpected_select)
        assert next(iter(ifpeek.watch())).kind == "link"

    def test_the_idle_tick_comes_even_while_other_interfaces_are_busy(self, monkeypatch):
        # The timeout was a wait on the socket, so anything arriving, for any
        # interface, started it again: on a machine where containers come and go
        # the periodic work of a watch(interface=..., timeout=...) never ran.
        other = [FakeMsg(fields={"event": "RTM_NEWLINK", "index": 5},
                         IFLA_IFNAME="veth1", IFLA_OPERSTATE="UP")]
        sock = self._watch(monkeypatch, other)
        monkeypatch.setattr(mod, "select", lambda r, w, x, t: ([sock], [], []))  # never idle
        clock = iter(range(1000))
        monkeypatch.setattr(mod, "monotonic", lambda: float(next(clock)))  # a second a look
        assert list(islice(ifpeek.watch("wlan0", timeout=5.0), 2)) == [None, None]

    def test_events_the_kernel_dropped_are_reported_and_the_stream_goes_on(self, monkeypatch):
        # A consumer that falls behind fills the socket's buffer, the kernel
        # drops what does not fit and says so once, with ENOBUFS. That used to
        # end the generator with an OSError and take the events still queued
        # with it. Now the loss is an event of its own, and the rest follows.
        link = FakeMsg(fields={"event": "RTM_NEWLINK", "index": 4},
                       IFLA_IFNAME="wlan0", IFLA_OPERSTATE="UP")
        overrun = OSError(errno.ENOBUFS, "No buffer space available")
        self._watch(monkeypatch, overrun, [link])
        events = ifpeek.watch()
        assert next(events) == ifpeek.NetworkEvent("overrun", "lost", None, 0, {})
        assert next(events).kind == "link"  # what was still queued follows

        # It concerns every interface, so a filter does not hide it.
        sock = self._watch(monkeypatch, overrun, [link])
        monkeypatch.setattr(mod, "select", lambda r, w, x, t: ([sock], [], []))
        assert next(ifpeek.watch("eth0", timeout=30.0)).kind == "overrun"

    def test_any_other_socket_error_ends_the_watch_and_closes_the_socket(self, monkeypatch):
        sock = self._watch(monkeypatch, OSError(errno.EBADF, "Bad file descriptor"))
        events = ifpeek.watch()
        with pytest.raises(OSError, match="Bad file descriptor"):
            next(events)
        assert sock.closed


# --- inside a running event loop ------------------------------------------------

class TestInsideAnEventLoop:
    """pyroute2 0.9 runs its sockets on an event loop of its own, which Python
    will not start in a thread that is already running one."""

    def _recording(self, monkeypatch, **fake):
        threads = []

        def iproute():
            threads.append(threading.get_ident())
            return FakeIPRoute(**fake)

        monkeypatch.setattr(mod, "IPRoute", iproute)
        return threads

    def test_a_call_from_a_coroutine_is_made_in_a_thread_of_its_own(self, monkeypatch):
        threads = self._recording(monkeypatch, link=FakeMsg(IFLA_OPERSTATE="UP"))

        async def main():
            return ifpeek.interface_operstate("eth0"), threading.get_ident()

        state, loop_thread = asyncio.run(main())
        assert state == "UP"
        assert threads and all(used != loop_thread for used in threads)

    def test_a_call_from_anywhere_else_stays_where_it_is(self, monkeypatch):
        threads = self._recording(monkeypatch, link=FakeMsg(IFLA_OPERSTATE="UP"))
        assert ifpeek.interface_operstate("eth0") == "UP"
        assert threads == [threading.get_ident()]

    def test_what_the_call_raises_reaches_the_coroutine(self, monkeypatch):
        def broken():
            raise OSError("netlink is not available")

        monkeypatch.setattr(mod, "IPRoute", broken)

        async def main():
            return ifpeek.interface_mtu("eth0")

        with pytest.raises(OSError, match="netlink is not available"):
            asyncio.run(main())

    def test_every_netlink_helper_is_wrapped(self):
        # The ones that open a pyroute2 socket. A helper added without the
        # wrapper works everywhere except inside a loop, where nothing tests it.
        for name in ("__get_links", "__get_link", "__get_associated_station",
                     "__winterface_name_to_device_dict", "__interface_addresses",
                     "__default_route"):
            assert hasattr(getattr(mod, name), "__wrapped__"), name


# --- real, unmocked calls against the loopback interface --------------------

class TestLoopbackSmoke:
    """Anchors the mocked tests to real kernel/pyroute2 behavior. `lo` always
    exists on Linux (including CI runners)."""

    def test_lo_is_discovered(self):
        assert "lo" in ifpeek.get_loopback_interface()

    def test_lo_operstate(self):
        assert ifpeek.interface_operstate("lo") in {
            "UP", "DOWN", "DORMANT", "LOWERLAYERDOWN",
            "NOTPRESENT", "TESTING", "UNKNOWN",
        }

    def test_watch_timeout_yields_idle_tick(self):
        # Real bind + select: on an idle system the first item is the None
        # tick after ~50 ms; if an event happens to arrive first, that is
        # fine too.
        item = next(ifpeek.watch(timeout=0.05))
        assert item is None or isinstance(item, ifpeek.NetworkEvent)

    def test_lo_mac_is_a_mac_string(self):
        mac = ifpeek.interface_mac_address("lo")
        assert isinstance(mac, str)
        assert re.fullmatch(r"[0-9a-fA-F:]{17}", mac)

    def test_lo_counters_are_non_negative_ints(self):
        assert isinstance(ifpeek.interface_recv_bytes("lo"), int)
        assert isinstance(ifpeek.interface_sent_bytes("lo"), int)
        assert ifpeek.interface_recv_bytes("lo") >= 0

    def test_lo_has_loopback_ipv4(self):
        assert "127.0.0.1" in ifpeek.interface_ipv4_addresses("lo")

    def test_dns_servers_is_a_list(self):
        assert isinstance(ifpeek.dns_servers(), list)

    def test_default_gateway_ipv4_is_str_or_none(self):
        gw = ifpeek.default_gateway_ipv4()
        assert gw is None or isinstance(gw, str)

    def test_lo_type_is_loopback(self):
        assert ifpeek.interface_type("lo") == "loopback"

    def test_lo_mtu_is_int(self):
        assert isinstance(ifpeek.interface_mtu("lo"), int)

    def test_lo_stats(self):
        st = ifpeek.interface_stats("lo")
        assert st is None or isinstance(st.rx_packets, int)

    def test_default_interface_is_str_or_none(self):
        di = ifpeek.default_interface()
        assert di is None or isinstance(di, str)

    def test_lo_rate(self):
        r = ifpeek.interface_rate("lo", 0.01)
        assert r is None or isinstance(r.rx_bytes_per_sec, float)
