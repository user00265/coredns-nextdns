# nextdns

A CoreDNS plugin that resolves queries through the [NextDNS](https://nextdns.io) DNS-over-HTTPS
endpoint, attributed to the device that asked.

A network-wide resolver shows up in the NextDNS dashboard as one anonymous device: itself. This
plugin attaches the client's identity to each query (device name, a stable per-profile device ID,
device model, and LAN IP), so the logs and analytics break down per device.

It can route queries to different profiles per view or per client subnet. It bootstraps its own
connection from literal anycast addresses, so it doesn't need another resolver in order to act as
one. It can also cache responses in a way that keeps profiles apart.

## Building

CoreDNS has no runtime plugin loading, so the plugin is compiled into the binary.

```sh
git clone https://github.com/coredns/coredns
cd coredns

# Register it. Position in plugin.cfg is position in the request chain, so anything
# that should answer ahead of NextDNS must be listed above it.
sed -i 's|^forward:forward$|forward:forward\nnextdns:github.com/user00265/coredns-nextdns|' plugin.cfg

go get github.com/user00265/coredns-nextdns
go generate
go build -o coredns .

./coredns -plugins | grep nextdns
```

Use `go generate`, not `go generate ./...`. The latter runs unrelated generators that fail in a
shallow clone.

To build against a local working copy instead of the published module, swap the `go get` for:

```sh
go mod edit -replace=github.com/user00265/coredns-nextdns=/path/to/coredns-nextdns
go generate && go mod tidy && go build -o coredns .
```

After that, `go build -o coredns .` picks up your edits directly. Re-run `go generate` only if
`plugin.cfg` changes.

Port 53 needs root or `CAP_NET_BIND_SERVICE`. For testing use `.:1053` and
`dig -p 1053 @127.0.0.1 example.org`.

## Configuration

```
nextdns [PROFILE]
```

**PROFILE** is your NextDNS configuration ID, from the Setup tab of the dashboard. That one line is a
working configuration.

```
nextdns [PROFILE] {
    profile PROFILE
    view_profile VIEW PROFILE
    client_profile CIDR PROFILE

    endpoint URL...
    bootstrap IP...
    tls_servername NAME
    timeout DURATION
    max_idle_conns N
    max_concurrent N

    cache [CAPACITY]
    cache_ttl MIN MAX

    discovery internal|ADDR...
    discovery_ttl DURATION
    discovery_retry DURATION
    discovery_wait DURATION
    discovery_timeout DURATION
    discovery_max N

    device_id auto|ip|mac|none
    device_ip BOOL
    device_model MODEL
    device_name IP NAME
    device_names FORMAT PATH
    arp [PATH]
    reload DURATION
}
```

Each option goes on its own line. A Corefile reads arguments to end-of-line, so a closing brace
sharing a line with an option becomes an argument to it.

### Profile routing

| Option | Default | |
| --- | --- | --- |
| `profile PROFILE` | required | Default profile; same as the directive argument. |
| `view_profile VIEW PROFILE` | none | Profile for a named view. Repeatable. |
| `client_profile CIDR PROFILE` | none | Profile for a subnet; a bare address is a host route. Repeatable, longest prefix wins. A v4-mapped subnet such as `::ffff:10.0.0.0/104` is read as the IPv4 subnet it covers (`10.0.0.0/8`) and must be `/96` or longer. |

Either override accepts `-`, which skips NextDNS for that query and passes it to the next plugin.

Precedence: the `nextdns/profile` metadata label, then `view_profile`, then `client_profile`, then
the default.

That metadata label is the only profile value not written in the Corefile, so it's checked per query:
4 to 64 alphanumeric characters, or `-`. Anything else is ignored and counted in
`coredns_nextdns_invalid_profiles_total`. The profile ID isn't a secret, and the plugin doesn't treat
it as one. It identifies profiles in logs and metrics, so it's logged as-is and used as a Prometheus
label. Keep the set of profiles bounded, since each distinct one is a time series.

### Upstream

| Option | Default | |
| --- | --- | --- |
| `endpoint URL...` | NextDNS anycast | Tried in order. |
| `bootstrap IP...` | see below | Applied to endpoints that do not carry their own. |
| `tls_servername NAME` | from URL | Name verified in the certificate. |
| `timeout DURATION` | `5s` | Whole query, failover included. Must be positive. |
| `max_idle_conns N` | `16` | Connection pool size. |
| `max_concurrent N` | off | REFUSED past N in-flight queries. |

A NextDNS hostname that ends up with no bootstrap addresses is filled in from the ones the official
`nextdns` client uses: all four anycast addresses for `dns.nextdns.io`, and the matching half of the
set for `dns1.nextdns.io` and `dns2.nextdns.io`. The ordinary configuration therefore never depends
on another resolver, and `bootstrap` is only needed for an endpoint that is not NextDNS.

An endpoint can also carry its own addresses after a `#`. **Quote it.** A Corefile treats an
unquoted `#` as a comment, so the suffix is gone before the plugin sees it:

```corefile
endpoint "https://dns1.nextdns.io#45.90.28.0" "https://dns2.nextdns.io#45.90.30.0"
```

When every bootstrap address for a host is failing, queries to it fail. The plugin does *not* fall
back to resolving the endpoint's hostname. On a machine that resolves through this server, that
fallback would ask this server for the endpoint's own name, and every client query would then hold a
goroutine and a socket for the whole timeout while the upstream is already down. The
transition is logged once, and `coredns_nextdns_bootstrap_failures_total` counts the failed dials.

Bootstrap addresses are tried in turn, and each one gets an equal share of the time left in the
query, with a minimum of 100ms. An address that drops packets therefore cannot use up the whole
timeout before the next one is tried.

If you point a NextDNS hostname somewhere else in `/etc/hosts` on purpose, give the address directly
instead and keep certificate verification:

```corefile
endpoint https://45.90.28.0
tls_servername dns.nextdns.io
```

Redirects are never followed: Go copies custom headers across a redirect to a different host, which
would leak the device identity.

### Caching

| Option | Default | |
| --- | --- | --- |
| `cache [CAPACITY]` | off; `10000` when on | Profile-aware response cache. Capacity is spread over 256 shards and rounded up, so it never holds fewer than 256 entries. |
| `cache_ttl MIN MAX` | `5s 1h` | Clamp on entry lifetime. |

The stock *cache* plugin keys on the question alone. That works when a block resolves to one
profile, including a setup with one block per view, since each block gets its own cache:

```corefile
. {
    cache 3600
    nextdns abc123
}
```

When one block routes to several profiles via `client_profile`, drop the *cache* plugin from that
block and use `cache` inside `nextdns` instead. Adding the built-in cache while keeping the *cache*
plugin is not enough. The *cache* plugin runs first, so a query it answers never reaches this plugin, and its answer is
whatever the first client to ask got, on whatever profile. CoreDNS warns at startup if it sees both.

The built-in cache also drops a profile's entries when NextDNS reports its configuration changed, so
blocklist edits apply without waiting out TTLs.

With either cache, NextDNS never sees a query answered from cache, so that query gets no log entry,
analytics, or device attribution. Caching gives up some of the visibility this plugin is meant to
provide, so choose the TTL with that in mind.

Neither cache is keyed on the device either, so per-device NextDNS settings within one profile won't
work with caching on: the first device to ask answers for all of them. Turn caching off for a profile
whose policy varies by device.

Setting `cache_ttl` without `cache` is a configuration error, so the line cannot be silently ignored.

### Device discovery by reverse DNS

| Option | Default | |
| --- | --- | --- |
| `discovery internal\|ADDR...` | off | `internal` resolves through CoreDNS itself; addresses are queried directly, port 53 by default. |
| `discovery_ttl DURATION` | `5m` | Lifetime of a discovered name. |
| `discovery_retry DURATION` | `5m` | Delay before retrying an address that produced no name (no PTR record, a resolver error, or a failed lookup). |
| `discovery_wait DURATION` | `200ms` | How long a query is held waiting for a cold lookup. `0` answers immediately. |
| `discovery_timeout DURATION` | `2s` | One lookup. |
| `discovery_max N` | `4096` | Table cap. |

This name source works wherever CoreDNS runs, because most DHCP servers already publish leases as
PTR records. It is only consulted for clients that no other source could name.

A device that has never been seen has no name yet, so its first query is held for up to
`discovery_wait` while the lookup runs. That is long enough for a LAN PTR lookup to almost always
finish, so the first query is attributed instead of showing up in the NextDNS log as a bare ID. If
the lookup doesn't finish in time, the query goes out unnamed and the name is there by the next one.
The hold is released early if the client gives up. Concurrent queries from one device share the single
lookup and are all released by it.

The hold only happens when there is nothing to show, and only on a query that is actually going to
NextDNS. Once a name is known, even an expired one, it is served immediately and the refresh runs
behind the query. An answer served from cache is never held either: it sends nothing upstream, so
there is no request to carry the name, and waiting would only add latency. Set `discovery_wait 0`
to never hold at all and let the name catch up on the following query.

For comparison, the official `nextdns` client does the same reverse lookup *inline* on every query,
bounded only by a 100 ms socket deadline with no retries, and does it even for answers it serves from
its own cache. This plugin's hold does the same thing with a longer time budget, and applies it to fewer queries.

Lookups can't recurse: a lookup is marked on its context, and a marked query is never enriched or
sent to NextDNS.

With `internal`, something else in the chain has to answer the reverse zone. It can sit ahead of
`nextdns` or behind it, since the lookup is offered onward before this plugin gives up. If nothing
answers, the lookup gets NXDOMAIN from here, cached for `discovery_retry`. A plugin placed *behind* `nextdns`
will see these reverse queries for your LAN addresses, so don't put a public forwarder there unless
you mean to:

```corefile
. {
    forward 1.168.192.in-addr.arpa 192.168.1.1
    nextdns abc123 {
        discovery internal
    }
}
```

Pointing `discovery` directly at the reverse zone's resolver gives the same result with one fewer
component:

```corefile
nextdns abc123 {
    discovery 192.168.1.1
}
```

### Device identity

| Option | Default | |
| --- | --- | --- |
| `device_id auto\|ip\|mac\|none` | `auto` | What the ID derives from. |
| `device_ip BOOL` | `true` | Send the client's LAN IP. |
| `device_model MODEL` | MAC vendor prefix | Fixed model for every device. Quote it if it has spaces. |
| `device_name IP NAME` | none | Pin a name. Repeatable; always wins. |
| `device_names FORMAT PATH` | none | `dnsmasq`, `dhcpd` or `hosts` file. Repeatable. |
| `arp [PATH]` | `/proc/net/arp` | Kernel ARP table. Linux, same segment, IPv4 only. |
| `reload DURATION` | `30s` | Re-read interval for files and ARP. An error without a source to re-read. |

A DNS query carries no device identity; all a plugin gets is the client address. Everything here is
an out-of-band lookup on that address. Names resolve in the order `device_name`, `device_names`,
`discovery`.

The `dnsmasq` and `dhcpd` formats read IPv4 leases, and `arp` reads the IPv4 neighbour table, so an
IPv6-only client takes its name from `device_name` or `discovery` and gets an IP-derived device ID.

For `dhcpd`, the last block for an address decides. If that block's `binding state` is `free`,
`expired`, `released` or `abandoned`, the address is dropped, so a reused address does not keep the
previous device's name.

`device_names` and `arp` read local state, so they only apply where CoreDNS has that state: the lease
file on the same filesystem, or the client's own L2 segment. They're worth using where you have them,
since they're the only sources of a MAC, which is what keeps a device ID stable across a DHCP lease
change. Once an address has been seen with a MAC that binding sticks, so an expiring ARP entry
doesn't silently flip the device to an IP-derived ID.

The ID is a 5-character hash of the profile and the device key, as NextDNS recommends, and matches
the official `nextdns` client. Names are reduced to `a-z A-Z 0-9 -`, domain part dropped, and capped
at 63 characters. This also sanitises them, which matters because a LAN hostname ends up in an HTTP
header.

These values identify devices for attribution only and provide no authentication: the client
asserts everything they derive from.

### Views

Views are separate server blocks, so the plain approach is one `nextdns` per block. `view_profile`
exists for when you'd rather write the config once:

```corefile
(nextdns-shared) {
    metadata
    cache 3600
    nextdns homeprofile {
        view_profile guests guestprofile
        view_profile iot    iotprofile
        discovery 192.168.1.1
    }
    errors
}

. {
    view guests {
        expr incidr(client_ip(), '10.0.20.0/24')
    }
    import nextdns-shared
}

. {
    view iot {
        expr incidr(client_ip(), '10.0.30.0/24')
    }
    import nextdns-shared
}

. {
    import nextdns-shared
}
```

Each block gets its own instance and its own cache, so the stock *cache* plugin is fine here. A
block bound to a view can only reach that view's profile, and the startup warning knows it.

That warning counts the routes a block can actually take, and a `-` passthrough counts as one: those
clients get an unfiltered answer, which a question-keyed cache will hand to everyone else. It cannot
see a profile supplied at request time through the `nextdns/profile` metadata label. If you route
that way, keep the *cache* plugin out of the block yourself.

`view_profile` matches the view CoreDNS bound to the block, and nothing else names a view, so a block
with no `view` directive never reaches its `view_profile` entries.

### Metadata

With the *metadata* plugin loaded, this plugin publishes `nextdns/profile-used`,
`nextdns/device-id`, `nextdns/device-name`, `nextdns/device-model` and `nextdns/device-ip`, and reads
`nextdns/profile` as an override.

```corefile
log . "{remote} {name} {type} -> {/nextdns/profile-used} {/nextdns/device-name} ({/nextdns/device-id})"
```

### Metrics

| Metric | Labels |
| --- | --- |
| `coredns_nextdns_request_duration_seconds` | `server`, `profile` (upstream exchange only, so cache hits are not counted) |
| `coredns_nextdns_responses_total` | `server`, `profile`, `rcode` |
| `coredns_nextdns_errors_total` | `endpoint` |
| `coredns_nextdns_bootstrap_failures_total` | `endpoint`, `address` |
| `coredns_nextdns_max_concurrent_rejects_total` | `server` |
| `coredns_nextdns_cache_hits_total`, `coredns_nextdns_cache_misses_total` | `server` |
| `coredns_nextdns_cache_entries` | `server`, `zone`, `view` |
| `coredns_nextdns_cache_collisions_total` | should stay zero |
| `coredns_nextdns_invalid_profiles_total` | |
| `coredns_nextdns_mismatches_total` | `server` (counts upstream replies that did not answer the question) |
| `coredns_nextdns_discovery_lookups_total` | `result`: `found`, `notfound`, `error`, `panic` |
| `coredns_nextdns_discovery_waits_total` | `result`: `resolved`, `timeout`, `cancelled` |
| `coredns_nextdns_discovery_entries` | `server`, `zone`, `view` |
| `coredns_nextdns_devices_known` | `server`, `zone`, `view` |

### Example

```corefile
.:53 {
    metadata

    # No cache plugin here: this block reaches two profiles, and the cache
    # plugin runs ahead of nextdns without knowing about profiles. The
    # profile-aware cache below does that job instead.
    nextdns a1b2c3 {
        client_profile 10.20.30.0/24 1f2e3d
        client_profile 10.20.99.0/24 -

        discovery 10.20.0.1
        discovery_ttl 6h
        device_name 10.20.30.31 Living-Room-TV

        cache 8192
        timeout 4s
    }

    log . "{remote} {name} {type} -> {/nextdns/profile-used} {/nextdns/device-name}"
    errors
}
```

## Note on LLM assistance

This code was generated with the assistance of LLM tools. LLMs were also used to verify its
functionality and to automate the creation of its tests. The code was audited and tested by me before
I agreed with the output.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Elisamuel Resto Donate <sam@samresto.dev>.

This plugin is **not part of the CoreDNS codebase**. It's a separate project with its own author, and
the CoreDNS project isn't responsible for it. Please send any issues, questions or pull requests
about this plugin to <https://github.com/user00265/coredns-nextdns>, not to CoreDNS.

## Acknowledgements

Thanks to the [CoreDNS](https://github.com/coredns/coredns) project and its contributors. This plugin is
built on their plugin architecture and would not exist without their work.
