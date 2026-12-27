# ifpeek

![ifpeek](https://raw.githubusercontent.com/carlosplanchon/ifpeek/master/assets/banner.jpg)

[![CI](https://github.com/carlosplanchon/ifpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosplanchon/ifpeek/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/ifpeek.svg)](https://pypi.org/project/ifpeek/)
[![Python versions](https://img.shields.io/pypi/pyversions/ifpeek.svg)](https://pypi.org/project/ifpeek/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-0394de.svg?labelColor=1e1b1b)](https://deepwiki.com/carlosplanchon/ifpeek)

*Inspect Linux network interfaces, Wi-Fi state, routes, DNS, and network events from Python.*

> **Linux only.** ifpeek relies on `pyroute2` (netlink), its single runtime dependency.

## Installation

Requires **Python 3.11+** on **Linux**. Install with [uv](https://docs.astral.sh/uv/):

```bash
uv add ifpeek            # core (only dependency: pyroute2)
uv add "ifpeek[scan]"    # + nearby Wi-Fi scanning (iwd / NetworkManager / wpa_supplicant)
```

The package ships its type annotations (`py.typed`).

## Features

Core facts (interfaces, Wi-Fi, routes, events) come from the kernel via `pyroute2` (netlink / nl80211):
no external tools, no root. DNS is read from `resolv.conf`, and the optional Wi-Fi scan uses the running Wi-Fi daemon's D-Bus API plus the kernel's scan cache (nl80211).

**Interfaces**
- List loopback / ethernet / wifi interfaces (classified by kernel type, not by name).
- Per interface: type, operational state, MAC, MTU, carrier, IPv4 / IPv6 addresses, traffic counters (bytes / packets / errors / drops), and throughput rate.
- Whether rfkill has a radio switched off (`"hard"` / `"soft"`). Operational state and carrier cannot answer that: both are about the association, so an interface joined to no network reads `DOWN` with no carrier while its radio is on and hearing everything nearby.

**Access point (Wi-Fi)**
- ESSID, BSSID, signal (dBm + %), plus the frequency and current bitrate of the associated AP.

**Host network**
- The default interface, default gateway (IPv4 / IPv6), and the configured DNS servers. The default route is the one in the main routing table with the lowest metric, and the interface and the gateway are always read from that same route.

**Nearby Wi-Fi scan** *(optional, requires `ifpeek[scan]` + a running Wi-Fi daemon)*
- List nearby access points (SSID, BSSID, frequency, signal, security, and how long ago each was heard) via **iwd, NetworkManager, or wpa_supplicant** over D-Bus, without root. `fresh=True` asks the daemon to scan first; per-BSS details the daemon does not report are completed from the kernel's scan cache (nl80211, no root either), which is read while the scan goes on, so that what it heard early is not lost by the end. `wifi_scan()` also says which frequencies the scan swept, so that an access point missing from the list can be told apart from one on a channel nobody listened to, and can be asked to sweep some channels only, where the daemon can be told which (wpa_supplicant, and iwd in developer mode, as `wifi_daemon()` says).

**Events**
- `watch()`: a live stream of link / address / route changes (netlink, no root), to react instead of poll.

## Usage

```python
import ifpeek

# --- interfaces ---
ifpeek.get_wifi_interfaces()               # ['wlan0']
ifpeek.interface_type("docker0")           # 'bridge'
ifpeek.interface_operstate("wlan0")        # 'UP'
ifpeek.interface_mac_address("wlan0")      # 'a1:b2:c3:d4:e5:f6'
ifpeek.interface_mtu("wlan0")              # 1500
ifpeek.interface_rfkill("wlan0")           # None  ("soft" or "hard" when blocked)
ifpeek.interface_ipv4_addresses("wlan0")   # ['192.168.1.42']
ifpeek.interface_stats("wlan0").rx_packets # 51702404
ifpeek.interface_rate("wlan0")             # InterfaceRate(rx_bytes_per_sec=…, tx_bytes_per_sec=…)

# --- access point (Wi-Fi) ---
ifpeek.access_point_essid("wlan0")         # 'MyNetwork'
ifpeek.access_point_mac_address("wlan0")   # 'aa:bb:cc:dd:ee:ff'  (BSSID)
ifpeek.access_point_signal_dbm("wlan0")    # -47
ifpeek.access_point_frequency("wlan0")     # 5280   (MHz)
ifpeek.access_point_bitrate("wlan0")       # 866.7  (Mbps)

# --- host network ---
ifpeek.default_interface()                 # 'wlan0'
ifpeek.default_gateway_ipv4()              # '192.168.1.1'
ifpeek.dns_servers()                       # ['192.168.1.1']
```

A few things worth knowing about what these answer:

- **Addresses** are the interface's own. On a point-to-point interface (PPP, many VPNs) the
  kernel also keeps the address of the other end, and that one is not what is returned.
- **The default route** is the main routing table's, the one `ip route` lists first. A route
  straight out of a device, as a VPN sets, has no gateway, so `default_gateway_ipv4()` is `None`
  while `default_interface()` names the device; a multipath route answers with its first next
  hop. Rules that send traffic through other tables (policy routing) are not followed.
- **From async code** every function can be called as it is, inside a running event loop too.
  It blocks for as long as it takes, which is a few milliseconds, as any synchronous call does.

### Nearby Wi-Fi scan (optional)

Requires the `scan` extra and a running Wi-Fi daemon: [iwd](https://iwd.wiki.kernel.org/),
[NetworkManager](https://networkmanager.dev/), or [wpa_supplicant](https://w1.fi/wpa_supplicant/),
auto-detected. The caller must be allowed on the daemon's D-Bus (e.g. be in the `wheel` / `network` group):

```bash
uv add "ifpeek[scan]"
```

```python
import ifpeek

for ap in ifpeek.scan_access_points():          # the daemon's current view, strongest signal first
    print(ap.ssid, ap.bssid, ap.frequency, ap.signal_dbm, ap.security)
# AccessPoint(ssid='MyNetwork', bssid='aa:bb:cc:dd:ee:ff', frequency=5180,
#             signal_dbm=-47, signal_percent=100, security='psk', connected=True,
#             seen_ms_ago=1730)

ifpeek.scan_access_points("wlan0", fresh=True)  # ask the daemon to scan first (waits up to 15 s)

scan = ifpeek.wifi_scan("wlan0", fresh=True)    # the same, and the frequencies the scan swept
scan.access_points                               # [AccessPoint(...), ...]
sorted(scan.swept)                               # [2412, 2417, ..., 5805, 5825]

ifpeek.wifi_scan("wlan0", fresh=True, frequencies=[2412, 2437, 2462])  # those channels only
ifpeek.wifi_daemon("wlan0")  # WifiDaemon(name='iwd', interface='wlan0', takes_frequencies=False)

ifpeek.wifi_scan("wlan9")    # NoWifiInterface: iwd has no Wi-Fi interface named 'wlan9' to scan with
```

Whichever daemon answers, the result reads the same. Without an interface, the first Wi-Fi
interface the daemon lists is the one read. `bssid` is in lower case, `security` is one of
`open`, `wep`, `psk` (WPA2 and WPA3 with a passphrase), `8021x` or `secured`, and the order is
by signal: by `signal_percent`, and by `signal_dbm` among those the percentage cannot tell
apart, since it is full from -50 dBm up. A daemon that stops answering is given 10 s for each
call and then `RuntimeError` is raised, rather than the caller being held for good.

An interface the daemon does not have raises `NoWifiInterface`, and so does naming none where the
daemon has no Wi-Fi interface at all. It is a `RuntimeError` too, with the `daemon` that was asked
and the `interface` asked for on it. An empty list is a scan that heard nothing, and it used to be
the answer here as well: a name typed wrong, or a card unplugged half way, read as a place with no
Wi-Fi in it, one scan after another. The interface may well be there, since what a daemon lacks is
one it runs, which for iwd is one it runs as a station. `wifi_daemon()` says so beforehand, by an
`interface` of `None`, and raises nothing for it.

One `AccessPoint` per BSS. `signal_percent` (0-100) is always present; `bssid`, `frequency` and
`signal_dbm` are filled whenever the daemon or the kernel knows them:

- **iwd** reports one signal per network and no frequency. The BSSIDs come from its `BasicServiceSet`
  objects, and the per-BSS frequency and dBm from the kernel's scan cache, which holds what the last
  scan saw (about 30 s). While connected iwd rarely scans, so pass `fresh=True` to get them; otherwise
  `frequency` is `None` and `signal_dbm` is the network's signal.
- **NetworkManager** reports no dBm; it is completed from the kernel cache by BSSID.
- **wpa_supplicant** reports everything itself.

With `fresh=True` on iwd the kernel's cache is read while the scan goes on, and not once at the end.
iwd scans in several sweeps (the 2.4 GHz channels most used, the 5 GHz band, the rest of 2.4 GHz),
and each sweep, finishing, clears from the cache what the one before it heard: at the end it holds
the last sweep and little else, and every access point of the others would come back with no
frequency and with its network's signal. So the cache is read each time the kernel announces a
sweep over, and each access point keeps the reading taken while its own channel was being swept.
That last part matters: a strong access point is also heard while the card is tuned to other
channels, far weaker (one measured -57 dBm on its channel and -93 dBm from others, seconds later),
and the kernel files that frame under the access point's own frequency all the same.

`seen_ms_ago` is how long before the call returned the kernel heard that BSS, in milliseconds: the
age of the frequency and the dBm beside it. A scan takes seconds and sweeps its channels one after
another, so the access points of one result were not all heard at one moment, and whoever is moving
was in a different place for each. It is `None` when the kernel has no reading of that BSS, which
after `fresh=True` is an access point the scan did not hear and the daemon lists from an earlier
one. An age longer than the call took is likewise a reading from before the scan.

`wifi_scan()` returns the same access points with the frequencies, in MHz, the scan swept beside
them (`swept`), which the kernel names as each sweep finishes. An access point on one of them that is
not in the list was listened for and not heard. One on a frequency that is not in it was not
listened for at all: a scan of some channels only, or a card with no 5 GHz, hears nothing on the
others, and an access point missing from its list is then no sign of one gone. Nothing is in `swept`
that was not swept: a sweep that was aborted adds nothing, since the kernel names the frequencies
it was asked to sweep and not how far it got, so `swept` can fall short and never goes over. It is
`None` without `fresh=True`, where no scan is asked for and the daemon's view comes from scans the
call did not see, and where the kernel cannot be listened to. An empty set is a scan that swept
nothing, which is what a refused one is: the daemon answers with its view from before.

`frequencies`, with `fresh=True`, asks for a scan of those frequencies only, in MHz, which is shorter
by every channel it leaves out, at about a tenth of a second each. It is the daemon that has to be
told, and two can be: wpa_supplicant, and iwd started in developer mode (`iwd -E`), through the
`StationDebug` interface the mode adds. Developer mode also stops iwd joining networks by itself,
each time it starts and each time the card comes back on, until that interface's `AutoConnect` is
set back to true. NetworkManager cannot be told, nor iwd otherwise: there every channel is swept,
and `swept` says so. `wifi_daemon()` says beforehand which daemon answers for an interface and
whether it can be told, and scans nothing. The access points are still the daemon's whole view,
and on a channel the scan left out they are what an earlier scan heard: under iwd, which has the
kernel let go of whatever a scan did not hear, with `seen_ms_ago` at `None`; under wpa_supplicant
with an age longer than the call took, or `None` once the kernel has let them go too. Either way,
what this scan heard is the access points whose `seen_ms_ago` is no longer than the call took.

> **Backend status:** the **iwd** backend, `fresh=True` on iwd, the kernel-cache completion, the ages
> and the frequencies swept are verified against a live daemon. The **NetworkManager** and
> **wpa_supplicant** backends, including their `fresh=True` and what it swept, are implemented against
> their documented D-Bus APIs and unit-tested. NetworkManager has also completed a `fresh=True` scan on
> Ubuntu 26.04 as a regular user, as reported in [#3](https://github.com/carlosplanchon/ifpeek/pull/3);
> what it swept has not been checked. wpa_supplicant has not been exercised against a live daemon yet,
> and neither has `frequencies`, written from wpa_supplicant's D-Bus documentation and from iwd 3.12's
> source for its developer mode. `NoWifiInterface` has been raised by a live iwd, and is unit-tested
> for the other two. Bug reports welcome.

### Watch for changes (event stream)

```python
import ifpeek

for event in ifpeek.watch():          # blocks; yields as things change
    print(event.kind, event.action, event.interface, event.detail)
# NetworkEvent(kind='link', action='new', interface='wlan0', index=4, detail={'operstate': 'DOWN'})
```

The subscription is made by `watch()` itself, so nothing that happens after it
returns is missed, whenever the iteration starts. With `interface=...` only that
interface's events are yielded (matched by interface index, so route and IPv6
address events are included); the interface may appear after the watch began,
or be removed and come back, and it is still followed. With `timeout=...` the
iterator yields `None` whenever that many seconds pass without an event being
yielded, however busy other interfaces are, so periodic work can share the
thread:

```python
for event in ifpeek.watch(interface="wlan0", timeout=30.0):
    if event is None:
        run_periodic_health_check()   # idle tick, every <= 30 s
    elif event.kind == "overrun":
        read_the_state_again()        # the kernel dropped events: see below
    else:
        react_to(event)
```

A consumer that falls far behind makes the kernel drop events for it. That is
reported rather than hidden: an event with `kind="overrun"` and `action="lost"`
is yielded as soon as the kernel says so, the events it still held follow, and
the stream carries on. What was lost is not known, so whatever state is being
tracked should be read again.

## Acknowledgements

- [@guicod3r](https://github.com/guicod3r): fixed NetworkManager scans failing altogether when an access point disappeared partway through ([#3](https://github.com/carlosplanchon/ifpeek/pull/3)).
