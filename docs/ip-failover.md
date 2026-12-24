# Spare IPs: replacing a banned address

[Русская версия](ip-failover.ru.md)

Each node has a list of IPs its clients may connect to. The hub checks them from Russia the way the TSPU / IP bans tab does. When the IP in the Remnawave hosts is banned, the hub writes the next IP of the list that gets through into those hosts.

## What it needs

1. **Points in Russia**: a home line (an agent) and a mobile proxy. Every point with the country Russia counts, except the nodes themselves: a datacenter is filtered less than users are. Choose another set in the page's settings.
2. **A Remnawave token with rights to list and update hosts.** Without the right to update, the switch fails, and you find out only at the next ban. Test it first: move the hosts to a spare and back with the *Use* button.
3. **An IP in the hosts, not a domain.** The hub changes only hosts whose address is an IP of the list. Hosts with a domain are left alone.
4. **An inbound that listens on every IP of the node** (`listen` empty or `0.0.0.0`) and firewall rules that open the port on each.

### A point through a bought proxy

An agent is not required: *Servers & probes → Add server → Through a proxy*, a link like `socks5://user:pass@host:port` or `http://…`, the country Russia, *Mobile / residential proxy* on. `host:port:login:password`, the way sellers often hand proxies out, works too and is taken for SOCKS5.

Press **Check the proxy**: the hub opens a site through it and shows the exit IP, its country and provider, or why it did not work. It is the hub that connects to the proxy, so if the seller ties access to an IP, add the hub's IP there, not your computer's.

- Take a proxy on a **home or mobile provider's** network. A "residential" IP that really sits in a datacenter may not be filtered and will show a banned address as alive.
- Pin the provider (city and operator) and keep the session long. If the exit changes with every connection, the checks contradict each other.
- The proxy must let you reach the node's IP and port, and `ya.ru:443`. If it does not open `ya.ru`, the point's vote does not count: set another site in the page's settings.
- Test the point on an IP that is surely banned: it must say *Banned*.
- By default the proxy also gets every other check of the hub that has no points chosen. To save traffic set *Checks at most every* on the probe, or choose points in the checks.

## Setting up

*Spare IPs → Set IPs* on the node. *Take from Remnawave* fills in the node's address and the IPs the panel lists for it (INBOUND and RESERVE first). The current IP belongs in the list too. The order matters: the replacement is the next one after the banned IP.

The port and SNI come from the node's hosts, or from the inbound when the hosts have none. UDP (Hysteria2, QUIC, mKCP) cannot be checked this way: if a node has only such hosts, set a TCP port under *What to check with*.

## How it decides

- The IP in use is checked every 5 minutes, the spares every 30. The check goes all the way: TCP, TLS with a browser's fingerprint, an answer past 16 KB. So it sees an IP ban, a cut handshake and the freeze.
- An IP is banned when it fails from **more than half** of the points that answered. With two points that is both. The settings also offer "every point" and "at least one point".
- A ban is confirmed by a second check a minute later. Before the switch the banned IP and all spares are checked once more, together.
- A spare is taken if it is not banned and more points get through to it than to the current IP. If none qualifies, the hosts stay as they are: the server or the points are likely at fault.
- A point that reaches none of the IPs and cannot open the site `ya.ru` has lost its internet. Its vote does not count.
- An IP that was put in place stays for at least 10 minutes, so the hosts do not flap.
- An unban changes nothing by itself: the old IP becomes a spare again.

From a ban to the switch usually takes up to 7–8 minutes.

## What users see

The IP itself changes in the host, so a client learns of it **when it updates the subscription**. Until then it knocks on the banned address. The shorter the update interval in the subscription settings, the sooner people are back.

## Notifications

They go where TSPU bans go (*Notifications → Telegram*): replaced, nothing to replace with, the server seems down, the panel refused the change, the IP gets through again, no working spares left, the panel does not list its hosts. Each problem is reported once.

## Traffic

One check downloads about 40 KB per point. With the defaults that is about 12 MB a day for the IP in use and 2 MB for each spare. If the mobile proxy's traffic is expensive, make the intervals longer.
