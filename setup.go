package nextdns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/parse"
)

type parsedConfig struct {
	n         *NextDNS
	endpoints []string
	bootstrap []string

	doh dohOptions

	cacheOn    bool
	cacheTTLOn bool
	cacheCap   int
	cacheMin   time.Duration
	cacheMax   time.Duration

	// Tuning is collected as pointers so that it can be applied after the
	// whole block is read, and the options may appear in any order.
	discoveryTTL     *time.Duration
	discoveryRetry   *time.Duration
	discoveryTimeout *time.Duration
	discoveryWait    *time.Duration
	discoveryMax     *int

	reloadOn bool
}

// profileRe is deliberately permissive: NextDNS profile IDs are short
// alphanumeric strings, and the value is interpolated into a URL path.
var profileRe = regexp.MustCompile(`^[A-Za-z0-9]{4,64}$`)

func init() { plugin.Register(pluginName, setup) }

func setup(c *caddy.Controller) error {
	n, err := parseNextDNS(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		n.Next = next
		return n
	})

	// Gauge labels are captured here rather than at parse time: the view name is
	// only filled in once MakeServers has run, which is after every plugin's
	// setup and before any startup callback.
	c.OnStartup(func() error {
		n.setMetricLabels(metricLabelsFor(dnsserver.GetConfig(c)))
		return nil
	})

	c.OnStartup(func() error {
		// The cache plugin keys on the question only, and it runs ahead of this
		// one, so when a block can answer the same question more than one way it
		// serves one set of clients the other set's answers. Enabling the cache
		// option here does not help: a query the cache plugin answers never
		// reaches this plugin at all.
		//
		// The view name is only known now — MakeServers fills it in after every
		// plugin's setup has run — and it is what tells us how many of the
		// configured routes this particular block can actually take.
		cfg := dnsserver.GetConfig(c)
		if routes := n.reachableRoutes(cfg.ViewName); len(routes) > 1 {
			if h := cfg.Handler("cache"); h != nil {
				log.Warningf("This block can answer a query %d ways (%s) and also loads the cache plugin, which is "+
					"not profile aware and runs first, so answers will leak between them. Remove the cache plugin "+
					"from this block and use the nextdns cache option instead, or split the routes across server blocks.",
					len(routes), strings.Join(routes, ", "))
			}
		}
		return n.OnStartup()
	})
	// A successful reload starts the new instance before stopping the old one,
	// so a delete in OnShutdown would remove the series the new instance had
	// just written. OnRestart runs on the old instance before the new one
	// exists, which is the moment that is actually safe.
	c.OnRestart(func() error {
		n.deleteGauges()
		return nil
	})
	// ...and if the reload is abandoned, this instance carries on serving, so
	// it has to put its series back.
	c.OnRestartFailed(func() error {
		n.republishGauges()
		return nil
	})
	c.OnShutdown(n.OnShutdown)

	return nil
}

// metricLabelsFor derives an instance's gauge labels from its server config,
// the same way the metrics plugin builds the labels for coredns_plugin_enabled.
func metricLabelsFor(cfg *dnsserver.Config) metricLabels {
	l := metricLabels{zone: cfg.Zone, view: cfg.ViewName}
	for _, h := range cfg.ListenHosts {
		l.servers = append(l.servers, cfg.Transport+"://"+net.JoinHostPort(h, cfg.Port))
	}
	return l
}

// validDeviceModel keeps an operator-supplied model from being something an
// HTTP header cannot carry. It is deliberately looser than a device name —
// NextDNS documents models like "iPhone 12 Pro", and the MAC-derived form
// contains colons — but it still has to be printable ASCII.
func validDeviceModel(m string) error {
	if m == "" || len(m) > maxNameLen {
		return fmt.Errorf("device_model %q must be 1 to %d characters", m, maxNameLen)
	}
	for i := range len(m) {
		if m[i] < 0x20 || m[i] > 0x7e {
			return fmt.Errorf("device_model %q must be printable ASCII", m)
		}
	}
	return nil
}

func validProfile(p string) error {
	if !profileRe.MatchString(p) {
		return fmt.Errorf("invalid profile ID %q, expected 4 to 64 alphanumeric characters", p)
	}
	return nil
}

// validRoute validates a profile used as an override, where "-" means "send
// this query to the next plugin instead of to NextDNS".
func validRoute(p string) error {
	if p == passthrough {
		return nil
	}
	return validProfile(p)
}

func parseNextDNS(c *caddy.Controller) (*NextDNS, error) {
	cfg := &parsedConfig{
		n:        New(),
		doh:      dohOptions{timeout: defaultTimeout},
		cacheMin: defaultCacheMinTTL,
		cacheMax: defaultCacheMaxTTL,
	}

	var seen bool
	for c.Next() {
		if seen {
			return nil, errors.New("this plugin can only be used once per server block")
		}
		seen = true

		args := c.RemainingArgs()
		if len(args) > 1 {
			return nil, c.ArgErr()
		}
		if len(args) == 1 {
			if err := validProfile(args[0]); err != nil {
				return nil, err
			}
			cfg.n.profile = args[0]
		}

		for c.NextBlock() {
			if err := parseDirective(c, cfg); err != nil {
				return nil, err
			}
		}
	}

	return finalizeConfig(cfg)
}

func parseDirective(c *caddy.Controller, cfg *parsedConfig) error {
	switch c.Val() {
	case "profile", "view_profile", "client_profile":
		return parseRoutingDirective(c, cfg)
	case "endpoint", "bootstrap", "tls_servername", "timeout", "max_idle_conns", "max_concurrent", "cache", "cache_ttl":
		return parseTransportDirective(c, cfg)
	case "device_id", "device_model", "device_ip", "device_name", "device_names", "arp", "reload":
		return parseDeviceDirective(c, cfg)
	case "discovery", "discovery_ttl", "discovery_retry", "discovery_wait", "discovery_timeout", "discovery_max":
		return parseDiscoveryDirective(c, cfg)
	default:
		return c.Errf("unknown property %q", c.Val())
	}
}

func parseRoutingDirective(c *caddy.Controller, cfg *parsedConfig) error {
	switch c.Val() {
	case "profile":
		if !c.NextArg() {
			return c.ArgErr()
		}
		if err := validProfile(c.Val()); err != nil {
			return err
		}
		cfg.n.profile = c.Val()

	case "view_profile":
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.Errf("view_profile needs a view name and a profile ID")
		}
		if err := validRoute(args[1]); err != nil {
			return err
		}
		cfg.n.viewProfiles[args[0]] = args[1]

	case "client_profile":
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.Errf("client_profile needs a CIDR and a profile ID")
		}
		prefix, err := parsePrefix(args[0])
		if err != nil {
			return err
		}
		if routeErr := validRoute(args[1]); routeErr != nil {
			return routeErr
		}
		cfg.n.clientProfiles = append(cfg.n.clientProfiles, clientProfile{prefix: prefix, profile: args[1]})
	}
	return nil
}

func parseTransportDirective(c *caddy.Controller, cfg *parsedConfig) error {
	switch c.Val() {
	case "endpoint":
		args := c.RemainingArgs()
		if len(args) == 0 {
			return c.ArgErr()
		}
		cfg.endpoints = append(cfg.endpoints, args...)

	case "bootstrap":
		args := c.RemainingArgs()
		if len(args) == 0 {
			return c.ArgErr()
		}
		cfg.bootstrap = append(cfg.bootstrap, args...)

	case "tls_servername":
		if !c.NextArg() {
			return c.ArgErr()
		}
		cfg.doh.tlsServerName = c.Val()

	case "timeout":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d <= 0 {
			return c.Errf("timeout must be a positive duration")
		}
		cfg.doh.timeout = d

	case "max_idle_conns":
		v, err := parsePositiveInt(c)
		if err != nil {
			return err
		}
		cfg.doh.maxIdleConns = v

	case "max_concurrent":
		v, err := parsePositiveInt(c)
		if err != nil {
			return err
		}
		cfg.n.maxConcurrent = int64(v)

	case "cache":
		cfg.cacheOn = true
		if args := c.RemainingArgs(); len(args) == 1 {
			v, err := strconv.Atoi(args[0])
			if err != nil || v <= 0 {
				return c.Errf("cache capacity must be a positive number, got %q", args[0])
			}
			cfg.cacheCap = v
		} else if len(args) > 1 {
			return c.ArgErr()
		}

	case "cache_ttl":
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.Errf("cache_ttl needs a minimum and a maximum duration")
		}
		lo, err := time.ParseDuration(args[0])
		if err != nil {
			return c.Errf("invalid cache_ttl minimum %q: %v", args[0], err)
		}
		hi, err := time.ParseDuration(args[1])
		if err != nil {
			return c.Errf("invalid cache_ttl maximum %q: %v", args[1], err)
		}
		if lo < 0 || hi < lo {
			return c.Errf("cache_ttl needs 0 <= minimum <= maximum")
		}
		cfg.cacheMin, cfg.cacheMax, cfg.cacheTTLOn = lo, hi, true
	}
	return nil
}

func parseDeviceDirective(c *caddy.Controller, cfg *parsedConfig) error {
	switch c.Val() {
	case "device_id":
		if !c.NextArg() {
			return c.ArgErr()
		}
		mode, err := parseIDMode(c.Val())
		if err != nil {
			return err
		}
		cfg.n.devices.mode = mode

	case "device_model":
		// Read the whole line rather than one argument: a model like
		// "iPhone 12 Pro" needs quoting, and taking just the first word
		// would leave the rest to be reported as unknown properties.
		args := c.RemainingArgs()
		if len(args) != 1 {
			return c.Errf("device_model takes one value; quote it if it contains spaces")
		}
		if err := validDeviceModel(args[0]); err != nil {
			return err
		}
		cfg.n.devices.model = args[0]

	case "device_ip":
		args := c.RemainingArgs()
		switch len(args) {
		case 0:
			cfg.n.devices.sendIP = true
		case 1:
			v, err := strconv.ParseBool(args[0])
			if err != nil {
				return c.Errf("device_ip takes true or false, got %q", args[0])
			}
			cfg.n.devices.sendIP = v
		default:
			return c.ArgErr()
		}

	case "device_name":
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.Errf("device_name needs an IP address and a name")
		}
		addr, ok := clientAddr(args[0])
		if !ok {
			return c.Errf("invalid device_name address %q", args[0])
		}
		cfg.n.devices.static[addr] = args[1]

	case "device_names":
		args := c.RemainingArgs()
		if len(args) != 2 {
			return c.Errf("device_names needs a format (hosts, dnsmasq or dhcpd) and a path")
		}
		f, err := newDeviceFile(args[0], args[1])
		if err != nil {
			return err
		}
		cfg.n.devices.files = append(cfg.n.devices.files, f)

	case "arp":
		cfg.n.devices.useARP = true
		if args := c.RemainingArgs(); len(args) == 1 {
			cfg.n.devices.arpPath = args[0]
		} else if len(args) > 1 {
			return c.ArgErr()
		}

	case "reload":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d <= 0 {
			return c.Errf("reload must be a positive duration")
		}
		cfg.n.devices.reload, cfg.reloadOn = d, true
	}
	return nil
}

func parseDiscoveryDirective(c *caddy.Controller, cfg *parsedConfig) error {
	switch c.Val() {
	case "discovery":
		args := c.RemainingArgs()
		if len(args) == 0 {
			return c.Errf("discovery needs %q or one or more resolver addresses", "internal")
		}
		d := newDiscoverer()
		if len(args) == 1 && args[0] == "internal" {
			d.resolve = internalResolver()
		} else {
			addrs := make([]string, 0, len(args))
			for _, a := range args {
				hp, err := parse.HostPort(a, "53")
				if err != nil {
					return c.Errf("invalid discovery resolver %q: %v", a, err)
				}
				addrs = append(addrs, hp)
			}
			d.resolve = externalResolver(addrs)
		}
		cfg.n.devices.discovery = d

	case "discovery_ttl":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d <= 0 {
			return c.Errf("discovery_ttl must be a positive duration")
		}
		cfg.discoveryTTL = &d

	case "discovery_retry":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d <= 0 {
			return c.Errf("discovery_retry must be a positive duration")
		}
		cfg.discoveryRetry = &d

	case "discovery_wait":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d < 0 {
			return c.Errf("discovery_wait cannot be negative")
		}
		cfg.discoveryWait = &d

	case "discovery_timeout":
		d, err := parseDuration(c)
		if err != nil {
			return err
		}
		if d <= 0 {
			return c.Errf("discovery_timeout must be a positive duration")
		}
		cfg.discoveryTimeout = &d

	case "discovery_max":
		v, err := parsePositiveInt(c)
		if err != nil {
			return err
		}
		cfg.discoveryMax = &v
	}
	return nil
}

func finalizeConfig(cfg *parsedConfig) (*NextDNS, error) {
	n := cfg.n
	if n.profile == "" {
		return nil, errors.New("a profile ID is required")
	}

	// Options that only tune a feature are an error without it, the same way the
	// discovery_* options are below. Accepting them silently hides a typo behind
	// a server that starts and then does not do what the Corefile says.
	if cfg.cacheTTLOn && !cfg.cacheOn {
		return nil, errors.New("cache_ttl needs cache to be enabled")
	}
	if cfg.reloadOn && len(n.devices.files) == 0 && !n.devices.useARP {
		return nil, errors.New("reload has nothing to re-read: it needs device_names or arp")
	}

	if d := n.devices.discovery; d != nil {
		if cfg.discoveryTTL != nil {
			d.ttl = *cfg.discoveryTTL
		}
		if cfg.discoveryRetry != nil {
			d.retry = *cfg.discoveryRetry
		}
		if cfg.discoveryTimeout != nil {
			d.timeout = *cfg.discoveryTimeout
		}
		if cfg.discoveryWait != nil {
			d.wait = *cfg.discoveryWait
		}
		if cfg.discoveryMax != nil {
			d.max = *cfg.discoveryMax
		}
	} else if cfg.discoveryTTL != nil || cfg.discoveryRetry != nil || cfg.discoveryTimeout != nil ||
		cfg.discoveryWait != nil || cfg.discoveryMax != nil {
		return nil, errors.New("the discovery_* options need discovery to be enabled")
	}

	// A bare "bootstrap" applies to every endpoint that did not bring its own.
	cfg.doh.endpoints = applyBootstrap(cfg.endpoints, cfg.bootstrap)

	client, err := newDOHClient(cfg.doh)
	if err != nil {
		return nil, err
	}
	n.client = client

	// One tls.Config is shared by the whole transport, so a server name pinned
	// here is the name every endpoint's certificate is checked against.
	if cfg.doh.tlsServerName != "" && len(client.endpoints) > 1 {
		log.Warningf("tls_servername %q applies to all %d endpoints, so every endpoint certificate is verified "+
			"against that one name.", cfg.doh.tlsServerName, len(client.endpoints))
	}

	// An endpoint named by hostname with nothing to bootstrap from has to be
	// resolved by whatever resolver the host has — which may be this server,
	// which cannot answer until it has resolved the endpoint. Worth saying out
	// loud, not least because the Corefile makes it easy to do by accident: the
	// "#addr" suffix is eaten as a comment unless the endpoint is quoted.
	for _, ep := range client.endpoints {
		if len(ep.bootstrap) == 0 && net.ParseIP(ep.host) == nil {
			log.Warningf("Endpoint %s has no bootstrap address, so reaching it depends on another resolver. "+
				"Add a bootstrap option, or quote the endpoint if you meant to write %q.", ep.base, ep.base+"#IP")
		}
	}

	if cfg.cacheOn {
		n.cache = newMsgCache(cfg.cacheCap, client)
		n.cache.minTTL, n.cache.maxTTL = cfg.cacheMin, cfg.cacheMax
	}

	// Longest prefix wins, so that a /32 override beats the /24 it sits in.
	sort.SliceStable(n.clientProfiles, func(i, j int) bool {
		return n.clientProfiles[i].prefix.Bits() > n.clientProfiles[j].prefix.Bits()
	})

	// idMAC and idAuto are only useful when something can supply a MAC address.
	if n.devices.mode == idMAC && len(n.devices.files) == 0 && !n.devices.useARP {
		return nil, errors.New("device_id mac needs a MAC source: add arp, or device_names with a lease file")
	}

	return n, nil
}

// applyBootstrap appends the shared bootstrap addresses to endpoints that do
// not already specify their own.
func applyBootstrap(endpoints, bootstrap []string) []string {
	if len(endpoints) == 0 {
		if len(bootstrap) == 0 {
			return nil
		}
		endpoints = []string{"https://dns.nextdns.io"}
	}
	if len(bootstrap) == 0 {
		return endpoints
	}
	out := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		if !strings.Contains(e, "#") {
			e += "#" + strings.Join(bootstrap, ",")
		}
		out = append(out, e)
	}
	return out
}

// parsePrefix accepts either a CIDR or a bare address, which is treated as a
// host route.
//
// Client addresses are unmapped before matching, so a v4-mapped prefix becomes
// the IPv4 prefix it covers: ::ffff:10.0.0.0/104 is 10.0.0.0/8. One shorter than
// /96 also covers addresses outside ::ffff:0:0/96, which no IPv4 prefix can
// express, so it is rejected.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		if !p.Addr().Is4In6() {
			return p.Masked(), nil
		}
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("v4-mapped subnet %q must be /96 or longer", s)
		}
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid subnet or address %q", s)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseDuration(c *caddy.Controller) (time.Duration, error) {
	if !c.NextArg() {
		return 0, c.ArgErr()
	}
	d, err := time.ParseDuration(c.Val())
	if err != nil {
		return 0, c.Errf("invalid duration %q: %v", c.Val(), err)
	}
	return d, nil
}

func parsePositiveInt(c *caddy.Controller) (int, error) {
	if !c.NextArg() {
		return 0, c.ArgErr()
	}
	v, err := strconv.Atoi(c.Val())
	if err != nil || v <= 0 {
		return 0, c.Errf("expected a positive number, got %q", c.Val())
	}
	return v, nil
}
