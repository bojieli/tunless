# Questions people ask

*Audience: anyone deciding whether to run this, or trying to work out what it
just did.*

Most of these came from someone using tunless and asking. They are answered in
the order they tend to come up.

## Does this replace mihomo or sing-box?

No, and it would be a bad idea if it did. Your proxy is where the interesting
work happens — nodes, subscriptions, rule sets, the routing you have tuned over
months. `tunless` replaces exactly one piece of it: the part that decides which
connections your proxy gets to see. Everything downstream of that stays yours.

## Do I lose my routing rules?

Almost none of them.

`tunless` hands your proxy a normal SOCKS5 request with the hostname in it, so
domain rules, rule sets, GEOIP, node selection and subscriptions match exactly
the way they do now. If anything a TUN gives your rules *less* to work with,
because by the time a packet reaches a TUN the name is gone and the proxy is
matching on an address it had to fabricate.

The one rule type that stops working is `PROCESS-NAME`. SOCKS5 has nowhere to
put process identity, so every captured flow arrives at the proxy looking like
it came from `tunless`. You do not lose the ability to select by application,
though — see the next question.

## Does it work with my nodes — VMess, Hysteria2, WireGuard?

They are not affected, because `tunless` never sees them.

It speaks exactly one protocol, SOCKS5, to a listener on loopback. What your
proxy does on the far side of that listener — the node protocol, whether that is
VMess, VLESS, Trojan, Shadowsocks, Hysteria2, TUIC or WireGuard, along with
REALITY, multiplexing, load balancing, health checks and subscription updates —
happens after the handoff and is untouched. `tunless` replaces the inbound, not
the outbound.

That is also why it is not Clash-specific. Any local SOCKS5 listener works:
mihomo, sing-box, Xray. `--preset clash-verge` is shorthand for two process
exclusions and a default port, not an integration; the command it expands to in
full is under [running](MACOS.md#running).

What the handoff does constrain is the shape of what reaches the listener. TCP
arrives as SOCKS5 CONNECT and UDP as UDP ASSOCIATE, so an upstream that refuses
UDP ASSOCIATE — or a node that carries no UDP — fails captured UDP while TCP
keeps working. QUIC and HTTP/3 are where you notice. `check` reports both
transports before you commit to the deployment, and TUN mode hid this class of
problem because mihomo handled UDP inside itself rather than relaying it to
anybody.

Your proxy's system-proxy toggle is orthogonal to all of this and can stay
however you like it. An application that honors `HTTPS_PROXY` dials
`127.0.0.1:7897` itself, and loopback is reserved from capture, so that
connection reaches your proxy directly rather than being captured and handed
back to it. Nothing is proxied twice.

## Can a local proxy transport stay outside capture without an exclusion?

Yes, on macOS, if its outer sockets explicitly bind to a network interface.
This is the composable contract for proxy chains: Network Extension marks each
such flow with `isBound` and supplies the chosen interface, and Tunless declines
that flow so the kernel continues it directly on the application's interface.
No process name, server address, Clash preset, or Tunless API is involved. The
choice is per socket, so a process can keep transport sockets on `en0` while its
ordinary unbound sockets remain eligible for capture. Port-53 flows are the one
exception while the DNS override is on: the macOS system resolver binds every
query to its resolver's interface, so the bit carries no intent there, and a
transport's own plain-DNS sockets need a process exclusion (as `--preset
clash-verge` already provides for Mihomo).

Source address is not the contract. An unbound browser connection that the
routing table sends through en0 has the same source address as one deliberately
bound there. Bypassing either every en0 flow or every flow with en0's current IP
would turn ordinary traffic into a leak. Tunless therefore requires macOS's
explicit bound bit, produced by facilities such as `IP_BOUND_IF`,
`IPV6_BOUND_IF`, or a Network.framework required interface. A program that
merely resolves `if:en0` to its current IP and binds that IP has not necessarily
made the same request to the kernel. `Tunless telemetry` exposes
`interfaceName`, `isBound`, and `event: "bypass:bound-interface"` to make the
difference visible.

Honoring the bit is also an intentional opt-out: any selected application can
use it to go direct. If Tunless is being used as an enforcement boundary rather
than a composable router, start it with `--capture-bound-flows` (or set
`TUNLESS_CAPTURE_BOUND_FLOWS=true`). The interface choice then cannot survive
the SOCKS handoff, because SOCKS5 has no standard field for it; the downstream
proxy owns routing as usual.

## Can I proxy only some applications?

Yes, and this is the part that gets better rather than worse.

On macOS, name them:

```console
Tunless start --preset clash-verge --upstream 127.0.0.1:7897 \
  --include-process /usr/bin/curl \
  --include-process com.apple.Safari
```

Patterns match a signing identifier, a full executable path, or just the file
name. Paths matter more than you would think: binaries built without a bundle —
most Homebrew tools, plenty of Go and Rust programs — report a generic
identifier that they share with unrelated software. `--exclude-process a.out`
is a shotgun. `--exclude-process '/opt/homebrew/*/xray'` is not.

On Linux the selection is the capture scope. Put the applications you want
proxied in one cgroup and point `--cgroup` at it.

Either way, anything you did not select never reaches your proxy at all. It goes
out normally, with no rules evaluated. That is the opposite of TUN mode, where
everything arrives at the proxy and gets sorted once it is already inside.

If you want different applications on different nodes, run one `tunless` per
group against its own listener on the proxy, and keep the per-listener rules
downstream.

## Should I turn my proxy's TUN mode off?

You can leave it on — they coexist — but if you are running `tunless` there is
not much left for the TUN to do, and a few reasons to switch it off.

**It will not make anything faster.** Capture happens at the socket layer,
before the routing table, so a flow `tunless` takes never reaches the route that
points at the TUN. Measured on the TUN interface's own byte counters: a captured
20 MB transfer put 3,798 bytes across the TUN, and the same transfer excluded
from capture put 42 MB. Throughput either way sat inside the run-to-run spread
of the link. Performance is not the reason to choose.

The reasons are fake IP and the routing table. With the TUN off, nothing hands
out addresses from `198.18.0.0/15`, so nothing caches one, logs one, or trips
over one after its mapping has expired. And nothing rewrites your default route
with an entry that no process owns.

**Turning the TUN off is two changes, not one.** The `tun` block and the `dns`
block are independent. Disabling the TUN stops the route hijack and the port-53
hijack, but `enhanced-mode: fake-ip` keeps minting `198.18.0.0/15` answers for
anything that still reaches that resolver, and an application holding one from
before the change keeps it. Switch the mode to `redir-host` at the same time —
the diff is in [migrate from mihomo TUN](../README.md#migrate-from-mihomo-tun)
— and discard what already cached a fake address, which on macOS means `sudo
killall mDNSResponder` and restarting the applications holding one. A fake
address that outlives the TUN giving it meaning still connects successfully and
then transfers nothing, so this failure arrives looking like a broken network
rather than a stale answer.

The reason to keep it is leak containment after capture itself disappears. If
the extension process stops, is uninstalled, or the operator stops its session,
macOS has no provider left to claim new connections and they use the ordinary
route. An upstream outage while Tunless is alive now fails closed instead of
standing aside. With a TUN underneath, traffic created after the extension has
gone is still proxied. If your requirement is that nothing ever leaves
unproxied, keep the TUN and accept fake IP as the price.

Details and the measurement:
[should the upstream keep its TUN device?](MACOS.md#should-the-upstream-keep-its-tun-device)

## I turned the TUN off and some things stopped working

Then those flows were never captured, and the TUN was covering for it.

Anything outside the configured capture scope is handed back to the kernel and
uses the route it would have used if Tunless were not installed. With a TUN
underneath, "excluded" still meant "proxied", so a scope gap cost you nothing
and showed you nothing. Upstream degradation is not such a gap: eligible flows
remain claimed and fail closed. Turning the TUN off exposes only intentional or
misconfigured exclusions. Reproduce the failure while watching `--telemetry` on
macOS, or the debug flow logs on Linux
(`--log-level debug`, read with `journalctl -u tunless`). On macOS, read the
route first and the recovered hostname second:

- **No flow record.** The flow was never claimed, so the fault is in capture.
- **A record whose `route` is `direct`.** The provider intentionally used a
  bound-interface, reserved, resolver-loop, or split-horizon local route;
  `event` names which.
- **A record whose `route` is `dropped`.** Traffic stayed captured, but a
  datagram could not yet use its transport or a TCP stream was refused at the
  concurrency ceiling. It did not go direct.
- **A record carrying a hostname.** The flow was claimed and handed over by
  name, so the fault is downstream in your proxy.
- **A record whose `hostname` is null.** The flow was claimed, but tunless had
  no name to hand over and passed on whatever address the application had
  already resolved. If that address came from a resolver that answered falsely,
  your proxy is faithfully relaying the lie. See
  [why does a browser fail when curl works?](#why-does-a-browser-fail-when-curl-works)

The aggregate counters at `/v1/status` deliberately carry no destinations, so
they tell you whether capture is claiming flows, not which ones.

For a flow that was never claimed, these are the reasons, most common first.

**A fake address that outlived its TUN.** Covered in the previous question, and
the likeliest cause if what you see is a connection that opens and then
transfers nothing.

**Capture is not actually running.** `status` can say `connected` while the
datapath is degraded, so the `capture` field is the one that answers both
questions. `capturing (degraded: ...)` still means eligible flows are claimed;
`disconnected`, `not-configured`, or no capture report means they are not. Check
the upstream port while you are there: the Linux unit
defaults to `127.0.0.1:7890`, which is mihomo's default rather than Clash Verge
Rev's `7897`, and an upstream nothing is listening on fails every captured flow
while leaving everything else working.

**It only carries TCP and UDP.** ESP, GRE, SCTP and raw ICMP go direct,
unmodified — the eBPF hooks return early on them and `NEAppProxyFlow` is never
handed one. This is deliberate: `ping` and `traceroute` report reality rather
than a synthesized reply, which a TUN cannot offer. It does mean a TUN that was
answering ICMP for an unreachable destination was telling you something untrue,
and turning it off replaces a false success with a true failure.

**UDP has to be relayed, and frequently is not.** Upstreams commonly relay DNS
over TCP while refusing SOCKS5 UDP ASSOCIATE, and a node that carries no UDP
does the same to QUIC and HTTP/3. `check` reports it as `dns.udpRelayWorks`
before you commit to the deployment. TUN mode hid this because mihomo handled
UDP inside itself rather than relaying it to anyone.

**The flow was outside the capture scope.** On Linux the scope is the cgroup, so
the default `/sys/fs/cgroup/user.slice` leaves system services, containers, and
other slices direct. On macOS it is the process filters, and `--preset
clash-verge` excludes the upstream itself by design. Anything not selected never
reaches the proxy at all.

**The application explicitly bound the socket to an interface.** That is a
per-flow opt-out on macOS and telemetry reports
`event: "bypass:bound-interface"`. Use `--capture-bound-flows` only when strict
capture is more important than preserving the route the application requested.

**The destination is one that nothing captures.** Loopback, multicast and
broadcast are reserved by the capture path itself, and the private, CGNAT and
`198.18.0.0/15` ranges are excluded by default. A destination you genuinely want
proxied inside those ranges needs `--include-destination`; the reserved set
cannot be overridden at all. See
[destinations that are never captured](OPERATIONS.md#destinations-that-are-never-captured).

Port 53 is the exception, and it is exempt because the rule asks the wrong
question there. A resolver's address is not a destination the application chose
to reach; it is a resolver the network handed out, and replacing it is what the
DNS override is for. So while a DNS override is configured, a port-53 flow is
captured whatever the destination rules say — including to a resolver on the LAN,
which is what a home router hands out and what `192.168.0.0/16` would otherwise
exclude. Process rules and the reserved set still apply to it.

**It came from a virtual machine.** Guest socket calls happen in the guest
kernel, where no host cgroup hook or Network Extension can see them, so Docker
Desktop, UTM and Parallels traffic is packet forwarding by the time it reaches
the host. Install `tunless` inside the guest, or keep the TUN for that traffic —
whole-VM transparency is honestly a packet-layer problem. See
[boundaries](CONTAINERS.md#boundaries).

The last three are the ones worth keeping a TUN underneath for, if you need
them proxied and cannot move them into scope. The rest are configuration.

## Why does a browser fail when curl works?

Because they resolve names differently, and until the name is what reaches your
proxy, the difference decides where the connection goes.

`curl` resolves through the system resolver. macOS notices that and attaches the
name to the flow, so tunless hands your proxy `www.google.com:443` and the
address the resolver returned is never dialled. A browser resolves names with its
own DNS client — every Chromium browser, Firefox, anything with a built-in
resolver — so the operating system has no name to attach, the flow arrives as a
bare address, and every rule your proxy has that is written about names is lost.

On a network that answers DNS falsely, that is not just lost precision. The
address in the flow is whatever the network said, and relaying it faithfully
relays the lie: the browser connects, to somebody else's server, and the
handshake hangs. `curl` never notices, because its address was discarded.

Two things close it, and both are on by default:

- **The query is captured.** A port-53 flow is exempt from destination rules
  while a DNS override is configured, so the resolver your network handed out no
  longer escapes the override by living on a private address — and neither does
  the resolver you configured yourself, including the one `tunless` relays to.
- **The answer is remembered.** tunless is relaying those queries, so it records
  which name each address was answered for and gives a nameless flow its name
  back before emitting it.

Name recovery applies to TCP. A browser's QUIC and HTTP/3 traffic is emitted on
its address even when the name is known, which costs domain rules on that
transport and nothing else — the address is a real one that reaches the right
server. The reason is measurable rather than architectural: a SOCKS5 UDP relay
reports the source of every reply, and an upstream asked to send to a name
reports the address it resolved that name to, so a QUIC client's connected socket
would see replies from an address it never wrote to and the kernel would drop
them. Emitting the address keeps QUIC working.

This is not fake-IP wearing a different hat. Every address here is real, so a
mapping that has expired, or that two names claim, or that was never seen, costs
you rule-by-name and nothing else — the flow still goes out on an address that
still works. A fake IP whose mapping is gone connects and then transfers
nothing.

What it cannot recover is a browser resolving over DoH or DoT. There is no
port-53 flow to see, so the name never passes through tunless. That failure is
milder than the one above rather than worse: an encrypted answer cannot be
poisoned in the first place, so the browser reaches the right address and the
connection works — you lose only the domain rules. If you want those back, turn
the browser's secure DNS off and let it use the system resolver.

## Some local names stopped resolving

Names that only your own network can answer are not sent to the trusted
resolver, and if one of yours is still going astray it is because nothing marks
it as local.

Reserved and private name spaces are recognised without being told: `.local`,
`.home.arpa`, `.internal`, `.lan`, `.test`, `.localhost`, unqualified
single-label names, and the reverse zones for RFC 1918, CGNAT and link-local
space. A query for any of them goes to the resolver the application chose, and
goes there directly rather than through the proxy — a private resolver reached
through a node on the other side of the world is as unanswerable as a public
resolver that never heard of the name.

What no built-in list can predict is split horizon: internal names living under
a domain that is also a real public zone, `corp.example.com` being the usual
shape. Name those yourself, repeatably:

```console
sudo tunless --local-domain corp.example.com --local-domain vpn.example.net
```

On macOS the flag is spelled the same way and `TUNLESS_LOCAL_DOMAIN` sets it in
the environment file.

One limit worth knowing: this split reads the query, so it applies to DNS over
UDP. A DNS query over TCP has to be routed before any bytes arrive, so `tunless`
does not claim one aimed at a resolver on your own network — it goes out
untouched, exactly as it would if nothing were installed, and your local resolver
answers it. DNS over TCP to a public resolver is still captured and redirected,
since a public resolver has no local names to lose. Stub resolvers use UDP first
and fall back to TCP only for answers too large to fit.

## The tunnel went down and nothing resolves at all. Why?

Because by default every captured lookup goes to `--dns-upstream` through the
proxy, so an upstream that stops carrying traffic stops carrying DNS with it.
The routes to everything you excluded from capture are still fine. Nothing can
learn an address to use them with.

That is the default rather than an accident: a lookup that falls back to the
network's own resolver is a lookup whoever runs that network gets to answer, and
the answer decides where a connection goes. But it is not the only option.

`--dns-direct` names a second resolver reached without the proxy, and
`--dns-direct-prefix` the addresses that make its answers credible. Both
resolvers are asked, and a direct answer naming an address inside the set is
served the moment it arrives — without waiting for the tunnel, and without
needing it to be up. Names near enough for the set to cover keep resolving
through an outage. Names outside it still fail, because there is nothing
trustworthy to answer them with and a proxied connection to them was not going
to work anyway.

If you would rather decide by name than by answer, `--direct-domain` does that
before any query leaves the host, and works without a second resolver
configured. `--trusted-domain` is the other direction, and it matters as soon as
`--dns-direct` is on: from then on every unlisted name is asked of the direct
resolver, so a name you do not want on that path has to be listed.

The full rule, including what is deliberately not adjudicated, is in
[resolver selection](OPERATIONS.md#answer-based-and-name-based-resolver-selection).
`tunless --explain NAME` will tell you where one name goes and show what each
resolver actually says about it.

## What happens if tunless crashes?

Your traffic goes out the way it did before you installed it.

This is not a recovery path that has to run; there is nothing to roll back. The
capture belongs to the kernel — an unpinned `bpf_link` on Linux, the system
extension lifecycle on macOS — so when the process goes away the capture goes
with it. We test it with `SIGKILL` rather than describing it.

Uninstalling on macOS is worth one caveat: deleting `Tunless.app` while capture
is running leaves the host working, but does **not** stop capture, and the
binary that could stop it is now gone. Run `cleanup` first. If you have already
deleted it, System Settings → General → Login Items & Extensions → Network
Extensions will turn it off.

## My DNS broke. What happened?

Almost certainly one of three things, and the first two are fixed in current
builds.

**A loop.** Capture rewrites port-53 flows to a resolver you trust and relays
them through your proxy. The proxy then dials that resolver to answer — and if
*that* connection is captured too, the query is handed straight back to the
proxy waiting on it. Nothing errors. Every lookup on the machine just recurses
until it times out, which feels exactly like a dead network. Current builds
reserve resolver streams and identify the upstream's forwarded UDP copy by the
private DNS transaction ID Tunless assigned. That copy goes direct while an
application's own query to the same resolver remains captured, whichever proxy
you run and whether or not you named its process.

Giving `--upstream` a hostname was a second door into the same room: dialing the
proxy needed a lookup, and capturing that lookup needed the dial. The name is
now resolved once at startup and the address is what the datapath uses, so
nothing in the path depends on the DNS it is carrying. Restart to pick up a
record that changed.

**A stale fake IP.** If your proxy's TUN handed out an address from
`198.18.0.0/15` and something cached it, a connection to that address opens
successfully and then transfers nothing. No error anywhere. That range is
excluded from capture by default now.

**The upstream degraded.** If the upstream stops resolving, the provider keeps
claiming eligible flows and fails them closed instead of silently putting them
on the local network. It retires stale transports and clears the degraded state
when the upstream recovers. `status` tells you both capture and health:

```console
Tunless status
{ "status": "connected", "capture": "capturing" }
{ "status": "connected", "capture": "capturing (degraded: name resolution failed 3 times in a row...)" }
```

`status` alone says `connected` either way. The `capture` field answers the
health question; `capturing (degraded: ...)` is not a direct route.

**`dig` works but curl hangs before `Trying`.** These programs do not exercise
the same macOS resolver path. `dig` opens its own DNS socket; curl and ordinary
applications call `getaddrinfo`, which asks `mDNSResponder`. An affected older
Tunless build could error-close an admitted UDP flow when its watchdog paused,
or expire a quiet port-53 flow after two minutes. `mDNSResponder` retained its
socket, but later sends failed locally with `EINVAL`, so applications waited
even though the DNS server had a valid answer. Current builds preserve admitted
UDP flows across upstream degradation, drop proxy-eligible datagrams until the
association rebuilds, and do not idle-expire port-53 flows. Reserved,
loop-prevention, and split-horizon local datagrams remain intentionally direct.

To recover a Mac already in that state, restart the resolver. `mDNSResponder`
is managed by launchd and comes back immediately; this does not change the DNS
servers in Network Settings:

```console
sudo killall mDNSResponder
curl --connect-timeout 10 -v https://api.anthropic.com/
```

The second command should print `Host ... was resolved` and then `Trying ...`.
On an older Tunless build, upgrade before relying on this recovery because the
next watchdog degradation can invalidate the replacement socket again.

## Can a website tell I am using a proxy?

Not from the DNS answers, which is the usual giveaway. Names resolve to their
real addresses, so nothing on your machine is holding an address from a reserved
range that only exists inside a proxy. Applications that inspect their own DNS —
region checks, SSRF guards in coding agents — see what they would see without
any of this.

What a remote site can still tell is whatever your proxy's exit node tells it.
That has not changed and is not something `tunless` can affect.

## Does it work with containers?

On Linux, yes: Docker, Podman, and containerd/CRI-O, capturing inside the
container's own network namespace. Docker Desktop on macOS works through a
bridge. The details, and where the boundaries are, are in
[containers and virtual machines](CONTAINERS.md).

## Is it slow?

Not measurably. On a steady link, 112.82 MB/s captured against 113.13 MB/s
direct — about a quarter of a percent — at 1.35 CPU-seconds and roughly 10 MB
of memory per gigabyte relayed.

Every number in this repository is recorded with the machine and the date it
came from, including the ones that came out badly, in
[measurements and release gates](MEASUREMENTS.md).

## Can I use it now?

0.3.0 is a release, and it says on its face how far each platform got. Linux is
generally available: capture runs against a live kernel on every pull request,
and every performance claim in the repository is backed by a dated measurement
naming the host it came from. macOS is beta. On Windows there is source code for
a driver that has never been compiled by a WDK, and you should not run it.

The reason macOS is beta rather than released is worth stating, because it is
the same reason the release is worded carefully. Nearly every serious bug found
here turned up by running the thing for hours rather than by running its tests —
the worst left a laptop resolving names unprotected for nine hours after it went
to sleep, and 0.2.0 exists to close one that a day on a live host surfaced. The
48-hour soak has still not been completed on either platform. What is unproven
is listed rather than left for you to find, in [where the project actually
is](../README.md#where-the-project-actually-is) and [measurements and release
gates](MEASUREMENTS.md).

Read [operations](OPERATIONS.md) before deploying, particularly the recovery
section.

## I have a Windows machine and want to help

That is genuinely the most useful thing anyone could offer right now. The driver
needs someone who can build it, load it, and run it under Driver Verifier, and
nobody here has the hardware. The work is broken into pieces that can be done
independently in
[the Windows notes](WINDOWS.md#deferred-to-contributors) — even a report that
says "it does not compile, here is the error" moves it forward.
