package outbound

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	sbOutbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	sJson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// OutboundBuilder creates outbound instances from raw node options.
type OutboundBuilder interface {
	Build(rawOptions json.RawMessage) (adapter.Outbound, error)
}

var errWireGuardUnsupported = errors.New("WireGuard nodes are not supported: sing-box 1.13 removed the WireGuard outbound")

// SingboxBuilderConfig configures SingboxBuilder construction.
type SingboxBuilderConfig struct {
	// DNSUpstreams configures Resin's node DNS chain.
	// Values are DNS upstream URI strings and the slice must not be empty.
	DNSUpstreams []string
}

// ---------------------------------------------------------------------------
// SingboxBuilder — creates real sing-box adapter.Outbound instances.
// ---------------------------------------------------------------------------

// SingboxBuilder builds real sing-box outbound instances from raw JSON options.
// It holds a fully-wired context with DNS services so that domain-based
// outbound servers can be resolved.
type SingboxBuilder struct {
	registry            *sbOutbound.Registry
	ctx                 context.Context
	logFactory          log.Factory
	dnsTransportManager *dns.TransportManager
	dnsRouter           *dns.Router
	// scope owns the lifecycle of the network manager and DNS services.
	scope *adapter.Scope
}

// NewSingboxBuilderWithConfig creates a SingboxBuilder with a complete
// sing-box service graph (registries + DNS). The caller must call Close()
// when done.
func NewSingboxBuilderWithConfig(cfg SingboxBuilderConfig) (*SingboxBuilder, error) {
	ctx := context.Background()
	ctx = include.Context(ctx) // inject protocol registries
	ctx = pause.WithDefaultManager(ctx)

	logFactory := log.NewNOPFactory()
	logger := logFactory.NewLogger("resin-outbound")

	dnsRegistry, ok := service.FromContext[adapter.DNSTransportRegistry](ctx).(*dns.TransportRegistry)
	if !ok {
		return nil, fmt.Errorf("singbox builder: unexpected DNS transport registry type %T", service.FromContext[adapter.DNSTransportRegistry](ctx))
	}
	registerSecureDNSTransport(dnsRegistry)

	// --- Service graph (same order as sing-box box.New) ---------------------

	// Endpoint Manager
	endpointMgr := endpoint.NewManager(service.FromContext[adapter.EndpointRegistry](ctx))
	service.MustRegister[adapter.EndpointManager](ctx, endpointMgr)

	// Inbound Manager (required dependency even though unused)
	inboundMgr := inbound.NewManager(service.FromContext[adapter.InboundRegistry](ctx), endpointMgr)
	service.MustRegister[adapter.InboundManager](ctx, inboundMgr)

	// Outbound Manager (sing-box's own manager, for detour resolution)
	outboundMgr := sbOutbound.NewManager(service.FromContext[adapter.OutboundRegistry](ctx), endpointMgr, "")
	service.MustRegister[adapter.OutboundManager](ctx, outboundMgr)

	// DNS Transport Manager
	dnsTransportMgr := dns.NewTransportManager(service.FromContext[adapter.DNSTransportRegistry](ctx), outboundMgr, secureDNSFailoverTransportTag)
	service.MustRegister[adapter.DNSTransportManager](ctx, dnsTransportMgr)

	// DNS Router
	dnsRouter, err := dns.NewRouter(ctx, logFactory, option.DNSOptions{})
	if err != nil {
		return nil, fmt.Errorf("singbox builder: create DNS router: %w", err)
	}
	service.MustRegister[adapter.DNSRouter](ctx, dnsRouter)

	// Network Manager. Dialers and the local DNS transport require it. After
	// a default interface change it resets the network through the router,
	// so it gets a private context whose router only resets DNS.
	networkCtx := service.ExtendContext(ctx)
	service.MustRegister[adapter.Router](networkCtx, &networkResetRouter{dnsRouter: dnsRouter})
	networkMgr, err := route.NewNetworkManager(networkCtx, logFactory.NewLogger("network"), option.RouteOptions{}, option.DNSOptions{})
	if err != nil {
		return nil, fmt.Errorf("singbox builder: create network manager: %w", err)
	}
	service.MustRegister[adapter.NetworkManager](ctx, networkMgr)

	dnsTransportSpecs, err := secureDNSTransportSpecsForUpstreams(cfg.DNSUpstreams)
	if err != nil {
		return nil, fmt.Errorf("singbox builder: configure DNS transports: %w", err)
	}
	for _, spec := range dnsTransportSpecs {
		if err := dnsTransportMgr.Create(ctx, logger, spec.tag, spec.transportType, spec.options); err != nil {
			return nil, fmt.Errorf("singbox builder: create DNS transport %s[%s]: %w", spec.transportType, spec.tag, err)
		}
	}

	if err := dnsTransportMgr.Initialize(func() (adapter.DNSTransport, error) {
		return nil, errors.New("missing default DNS transport")
	}); err != nil {
		return nil, fmt.Errorf("singbox builder: initialize DNS transport manager: %w", err)
	}
	if err := dnsRouter.Initialize(nil); err != nil {
		return nil, fmt.Errorf("singbox builder: initialize DNS router: %w", err)
	}

	// Run the lifecycle stages. Closing the scope releases every started
	// component in reverse order.
	scope := adapter.NewScope(ctx, logger)
	components := []struct {
		name      string
		lifecycle adapter.Lifecycle
	}{
		{"network", networkMgr},
		{"dns-transport", dnsTransportMgr},
		{"dns-router", dnsRouter},
	}
	for _, stage := range adapter.ListStartStages {
		for _, component := range components {
			if err := scope.Start(component.name, component.lifecycle, stage); err != nil {
				_ = scope.Close()
				return nil, fmt.Errorf("singbox builder: %w", err)
			}
		}
	}

	registry := service.FromContext[adapter.OutboundRegistry](ctx).(*sbOutbound.Registry)

	return &SingboxBuilder{
		registry:            registry,
		ctx:                 ctx,
		logFactory:          logFactory,
		dnsTransportManager: dnsTransportMgr,
		dnsRouter:           dnsRouter,
		scope:               scope,
	}, nil
}

// networkResetRouter is the router seen only by the network manager, which
// calls ResetNetwork and no other router method.
type networkResetRouter struct {
	adapter.Router
	dnsRouter adapter.DNSRouter
}

func (r *networkResetRouter) ResetNetwork() { r.dnsRouter.ResetNetwork() }

// scopedOutbound attaches the lifecycle scope of a sing-box outbound. Since
// sing-box 1.14, outbounds release resources only through that scope.
type scopedOutbound struct {
	adapter.Outbound
	scope *adapter.Scope
}

func (o *scopedOutbound) Close() error { return o.scope.Close() }

// Build parses rawOptions (a complete sing-box outbound JSON object with
// type/tag fields) into a real adapter.Outbound and runs it through the
// lifecycle stages.
func (b *SingboxBuilder) Build(rawOptions json.RawMessage) (adapter.Outbound, error) {
	return b.build(rawOptions, nil)
}

func (b *SingboxBuilder) BuildWithDetour(rawOptions json.RawMessage, upstream adapter.Outbound) (adapter.Outbound, error) {
	return b.build(rawOptions, upstream)
}

func (b *SingboxBuilder) build(rawOptions json.RawMessage, upstream adapter.Outbound) (adapter.Outbound, error) {
	// sing-box rejects the removed WireGuard outbound with an unrelated
	// option parsing error, so report it before parsing.
	var header struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(rawOptions, &header) == nil && header.Type == "wireguard" {
		return nil, errWireGuardUnsupported
	}

	ctx := b.ctx
	// 1. Parse via official option.Outbound path (strips type/tag, creates
	//    typed options via OutboundOptionsRegistry + badjson.UnmarshallExcluded).
	var outboundConfig option.Outbound
	if err := sJson.UnmarshalContext(b.ctx, rawOptions, &outboundConfig); err != nil {
		return nil, fmt.Errorf("parse outbound options: %w", err)
	}
	options, canDetour := outboundConfig.Options.(option.DialerOptionsWrapper)
	observeServer := false
	if upstream == nil && canDetour && options.TakeDialerOptions().Detour == "" {
		// Observe server TCP dials through the same scoped detour mechanism.
		// Packet transports retain their native dialer defaults and lifecycle.
		switch outboundConfig.Type {
		case "socks", "http", "ssh", "shadowsocks", "vmess", "vless", "trojan", "anytls":
			observeServer = true
		}
	}
	if upstream != nil || observeServer {
		if !canDetour {
			return nil, fmt.Errorf("outbound %s does not support detour", outboundConfig.Type)
		}
		ctx = service.ContextWithRegistry(ctx, &outboundRegistryScope{
			local: service.NewRegistry(), parent: service.RegistryFromContext(b.ctx),
		})
		dial := options.TakeDialerOptions()
		if observeServer {
			service.MustRegister[adapter.DNSRouter](ctx, &serverDNSRouter{DNSRouter: service.FromContext[adapter.DNSRouter](ctx)})
			server := outboundConfig.Options.(option.ServerOptionsWrapper).TakeServerOptions()
			base, err := dialer.New(ctx, dial, server.ServerIsDomain())
			if err != nil {
				return nil, fmt.Errorf("create server dialer: %w", err)
			}
			upstream = &serverDialer{Adapter: newChainAdapter(), Dialer: base}
			// The wrapped original dialer already resolves the server. Resolving
			// outside it would lose attribution and change address fallback.
			dial.DomainResolver = nil
		}
		dial.Detour = resinDetourTag
		options.ReplaceDialerOptions(dial)
		service.MustRegister[adapter.OutboundManager](ctx, &detourManager{
			OutboundManager: service.FromContext[adapter.OutboundManager](b.ctx), upstream: upstream,
		})
	}

	// 2. Create the outbound instance via the registry.
	logger := b.logFactory.NewLogger("outbound/" + outboundConfig.Type)
	ob, err := b.registry.CreateOutbound(
		ctx,
		nil, // router — not needed for simple dialing
		logger,
		outboundConfig.Tag,
		outboundConfig.Type,
		outboundConfig.Options,
	)
	if err != nil {
		return nil, fmt.Errorf("create outbound [%s]: %w", outboundConfig.Type, err)
	}

	// 3. Run lifecycle start stages in a scope owned by this outbound. On
	//    failure, close the scope and return error.
	scope := adapter.NewScope(ctx, logger)
	if lifecycle, ok := ob.(adapter.Lifecycle); ok {
		for _, stage := range adapter.ListStartStages {
			if err := lifecycle.Start(stage, scope); err != nil {
				_ = scope.Close()
				return nil, fmt.Errorf("outbound start %s [%s]: %w", stage, outboundConfig.Type, err)
			}
		}
	}

	return &scopedOutbound{Outbound: ob, scope: scope}, nil
}

// Close shuts down the builder's network manager and DNS services.
func (b *SingboxBuilder) Close() error {
	if b.scope == nil {
		return nil
	}
	return b.scope.Close()
}
