package admin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go-reauth-proxy/pkg/diagnostics"
	"go-reauth-proxy/pkg/grpc/pb"
	operationallog "go-reauth-proxy/pkg/logger"
	"go-reauth-proxy/pkg/models"
	"go-reauth-proxy/pkg/proxy"
	"go-reauth-proxy/pkg/rpcbridge"
	"go-reauth-proxy/pkg/version"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	defaultGCPercent    int32 = 100
	minMemoryLimitBytes       = 64 * 1024 * 1024
	maxMemoryLimitBytes       = 4096 * 1024 * 1024
)

type GRPCServer struct {
	pb.UnimplementedGatewayControlServiceServer
	pb.UnimplementedGatewayLogsServiceServer
	pb.UnimplementedDeepMonitorServiceServer
	pb.UnimplementedSecurityServiceServer
	pb.UnimplementedTrafficServiceServer
	pb.UnimplementedWafServiceServer
	pb.UnimplementedSslServiceServer
	pb.UnimplementedFirewallServiceServer

	admin *Server
	token string

	instanceID       string
	startedAt        time.Time
	gcPercent        atomic.Int32
	memoryLimitBytes atomic.Int64
	gcUpdateMu       sync.Mutex
	barrierMu        sync.Mutex
	barrierPublisher string
	barrierRevision  uint64

	shutdownMu   sync.RWMutex
	shutdownOnce sync.Once
	shutdown     func()
}

// SetShutdownRequest wires the process lifecycle into the control service.
// It is separate from the constructor to preserve compatibility with tests and
// embedders that do not own the process lifecycle.
func (s *GRPCServer) SetShutdownRequest(shutdown func()) {
	s.shutdownMu.Lock()
	s.shutdown = shutdown
	s.shutdownMu.Unlock()
}

func NewGRPCServer(adminServer *Server, token string) *GRPCServer {
	initialMemoryLimitBytes := debug.SetMemoryLimit(-1)
	server := &GRPCServer{
		admin:      adminServer,
		token:      token,
		instanceID: newRuntimeInstanceID(),
		startedAt:  time.Now(),
	}
	server.gcPercent.Store(initialGCPercent())
	server.memoryLimitBytes.Store(initialMemoryLimitBytes)
	return server
}

func initialGCPercent() int32 {
	raw := strings.TrimSpace(os.Getenv("GOGC"))
	if strings.EqualFold(raw, "off") {
		return -1
	}
	if value, err := strconv.ParseInt(raw, 10, 32); err == nil {
		return int32(value)
	}
	return defaultGCPercent
}

func (s *GRPCServer) applyMemoryConfig(gcPercent int32, memoryLimitBytes int64) {
	debug.SetGCPercent(int(gcPercent))
	debug.SetMemoryLimit(memoryLimitBytes)
	s.gcPercent.Store(gcPercent)
	s.memoryLimitBytes.Store(memoryLimitBytes)
}

func newRuntimeInstanceID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return hex.EncodeToString(raw[:])
	}
	return fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano())
}

func (s *GRPCServer) checkToken(ctx context.Context) error {
	return rpcbridge.CheckInternalToken(ctx, s.token)
}

func (s *GRPCServer) GetServerInfo(ctx context.Context, _ *emptypb.Empty) (*pb.ServerInfo, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	return &pb.ServerInfo{
		Version:           version.Version,
		Os:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		ControlApiVersion: uint32(pb.ControlApiVersion_CONTROL_API_VERSION_CURRENT),
		Capabilities:      gatewayCapabilities(),
		Commit:            version.Commit,
	}, nil
}

func (s *GRPCServer) GetP2PStats(ctx context.Context, _ *emptypb.Empty) (*pb.P2PStats, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	return s.admin.ProxyHandler.P2PStats(), nil
}

func (s *GRPCServer) GetRuntimeInfo(ctx context.Context, _ *emptypb.Empty) (*pb.GatewayRuntimeInfo, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	return s.runtimeInfo(), nil
}

func (s *GRPCServer) runtimeInfo() *pb.GatewayRuntimeInfo {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	uptime := time.Since(s.startedAt)
	if uptime < 0 {
		uptime = 0
	}
	managedMemoryBytes := memory.Sys
	if memory.HeapReleased < managedMemoryBytes {
		managedMemoryBytes -= memory.HeapReleased
	} else {
		managedMemoryBytes = 0
	}
	runtimeMetrics := diagnostics.RuntimeMetrics()
	return &pb.GatewayRuntimeInfo{
		InstanceId:              s.instanceID,
		Pid:                     int64(os.Getpid()),
		StartedAtUnixMs:         s.startedAt.UnixMilli(),
		UptimeMs:                uint64(uptime / time.Millisecond),
		GoVersion:               runtime.Version(),
		Goroutines:              uint64(runtime.NumGoroutine()),
		HeapAllocBytes:          memory.HeapAlloc,
		HeapSysBytes:            memory.HeapSys,
		RssBytes:                currentProcessRSSBytes(),
		GcPercent:               s.gcPercent.Load(),
		MemoryLimitBytes:        s.memoryLimitBytes.Load(),
		NumGc:                   memory.NumGC,
		ManagedMemoryBytes:      managedMemoryBytes,
		ActiveProxyRequests:     runtimeMetrics.ActiveProxyRequests,
		ActiveClientConnections: runtimeMetrics.ActiveClientConnections,
		IdleClientConnections:   runtimeMetrics.IdleClientConnections,
		OpenUpstreamConnections: runtimeMetrics.OpenUpstreamConnections,
		UdpSessions:             runtimeMetrics.UDPSessions,
		UdpQueuedBytes:          runtimeMetrics.UDPQueuedBytes,
		UdpQueuedBytesPeak:      runtimeMetrics.UDPQueuedBytesPeak,
		UdpQueueDrops:           runtimeMetrics.UDPQueueDrops,
	}
}

func (s *GRPCServer) SetGatewayMemoryConfig(ctx context.Context, req *pb.GatewayMemoryConfig) (*pb.GatewayMemoryConfig, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	gcPercent := req.GetGcPercent()
	if gcPercent < 25 || gcPercent > 500 {
		return nil, status.Error(codes.InvalidArgument, "gc_percent must be between 25 and 500")
	}
	memoryLimitBytes := req.GetMemoryLimitBytes()
	memoryLimitProvided := memoryLimitBytes != 0
	if !memoryLimitProvided {
		// Keep additive protobuf compatibility with older control planes that
		// only send gc_percent.
		memoryLimitBytes = s.memoryLimitBytes.Load()
	}
	if memoryLimitProvided && (memoryLimitBytes < minMemoryLimitBytes || memoryLimitBytes > maxMemoryLimitBytes) {
		return nil, status.Error(codes.InvalidArgument, "memory_limit_bytes must be between 64 MiB and 4096 MiB")
	}
	s.gcUpdateMu.Lock()
	s.applyMemoryConfig(gcPercent, memoryLimitBytes)
	s.gcUpdateMu.Unlock()
	operationallog.Diagnostic("INFO", "gateway_process", "memory_config_applied", "gc_percent_updated", map[string]any{
		"gc_percent":         gcPercent,
		"memory_limit_bytes": memoryLimitBytes,
		"result":             "success",
	})
	return &pb.GatewayMemoryConfig{GcPercent: gcPercent, MemoryLimitBytes: memoryLimitBytes}, nil
}

func (s *GRPCServer) ReclaimGatewayMemory(ctx context.Context, _ *emptypb.Empty) (*pb.GatewayRuntimeInfo, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	s.gcUpdateMu.Lock()
	debug.FreeOSMemory()
	info := s.runtimeInfo()
	s.gcUpdateMu.Unlock()
	operationallog.Diagnostic("INFO", "gateway_process", "memory_reclaimed", "manual_gc_completed", map[string]any{
		"heap_alloc_bytes": info.GetHeapAllocBytes(),
		"heap_sys_bytes":   info.GetHeapSysBytes(),
		"rss_bytes":        info.GetRssBytes(),
		"result":           "success",
	})
	return info, nil
}

func (s *GRPCServer) GetGatewayListenerConfig(ctx context.Context, _ *emptypb.Empty) (*pb.GatewayListenerConfig, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	config := s.admin.ProxyHandler.GetGatewayListenerConfig()
	return &pb.GatewayListenerConfig{Scope: config.Scope}, nil
}

func (s *GRPCServer) SetGatewayListenerConfig(ctx context.Context, req *pb.GatewayListenerConfig) (*pb.GatewayListenerConfig, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	scope := models.NormalizeGatewayListenerScope(req.GetScope())
	if scope == "" {
		return nil, status.Errorf(
			codes.InvalidArgument,
			"listener scope must be %q or %q",
			models.GatewayListenerScopeLoopback,
			models.GatewayListenerScopeAll,
		)
	}
	if err := s.admin.ProxyHandler.SetGatewayListenerConfig(models.GatewayListenerConfig{Scope: scope}); err != nil {
		operationallog.Diagnostic("ERROR", "gateway_dataplane", "listener_reload_failed", "listener_config_rejected", map[string]any{
			"listener": scope,
			"result":   "failed",
		})
		return nil, status.Error(codes.Internal, err.Error())
	}
	config := s.admin.ProxyHandler.GetGatewayListenerConfig()
	operationallog.Diagnostic("INFO", "gateway_dataplane", "listener_reloaded", "listener_config_applied", map[string]any{
		"listener": config.Scope,
		"result":   "success",
	})
	return &pb.GatewayListenerConfig{Scope: config.Scope}, nil
}

func (s *GRPCServer) ResetAllData(ctx context.Context, _ *emptypb.Empty) (*pb.RpcStatus, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if s.admin == nil {
		return nil, status.Error(codes.FailedPrecondition, "admin server is not initialized")
	}
	if err := s.admin.ResetAllData(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	s.gcUpdateMu.Lock()
	// The Rust control plane clears the persisted setting and immediately
	// applies the auto limit. Preserve the current safe limit during that
	// hand-off instead of briefly restoring Go's usually-unlimited startup
	// value.
	s.applyMemoryConfig(defaultGCPercent, s.memoryLimitBytes.Load())
	s.gcUpdateMu.Unlock()
	return rpcOK(), nil
}

func (s *GRPCServer) RequestShutdown(ctx context.Context, _ *emptypb.Empty) (*pb.RpcStatus, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	s.shutdownMu.RLock()
	shutdown := s.shutdown
	s.shutdownMu.RUnlock()
	if shutdown == nil {
		return nil, status.Error(codes.FailedPrecondition, "shutdown lifecycle is not configured")
	}
	go s.shutdownOnce.Do(shutdown)
	return rpcOK(), nil
}

func (s *GRPCServer) GetProxyProtocolForce(ctx context.Context, _ *emptypb.Empty) (*pb.BoolValue, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	return &pb.BoolValue{Value: s.admin.ProxyHandler.GetProxyProtocolForce()}, nil
}

func (s *GRPCServer) SetProxyProtocolForce(ctx context.Context, req *pb.BoolValue) (*pb.BoolValue, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	if err := s.admin.ProxyHandler.SetProxyProtocolForce(req.GetValue()); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.BoolValue{Value: s.admin.ProxyHandler.GetProxyProtocolForce()}, nil
}

func (s *GRPCServer) GetGatewayProxyProtocolConfig(ctx context.Context, _ *emptypb.Empty) (*pb.GatewayProxyProtocolConfig, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	cfg := s.admin.ProxyHandler.GetGatewayProxyProtocolConfig()
	return &pb.GatewayProxyProtocolConfig{
		Enabled:        cfg.Enabled,
		TrustedSources: cfg.TrustedSources,
	}, nil
}

func (s *GRPCServer) SetGatewayProxyProtocolConfig(ctx context.Context, req *pb.GatewayProxyProtocolConfig) (*pb.GatewayProxyProtocolConfig, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request is required")
	}
	normalized, err := proxy.ValidateGatewayProxyProtocolConfig(models.GatewayProxyProtocolConfig{
		Enabled:        req.GetEnabled(),
		TrustedSources: req.GetTrustedSources(),
	})
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.admin.ProxyHandler.SetGatewayProxyProtocolConfig(normalized); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	cfg := s.admin.ProxyHandler.GetGatewayProxyProtocolConfig()
	return &pb.GatewayProxyProtocolConfig{
		Enabled:        cfg.Enabled,
		TrustedSources: cfg.TrustedSources,
	}, nil
}

// InvalidateAuthCache acknowledges a cutover only after both caches have
// advanced. A lost ACK can be retried without repeatedly evicting fresh hits.
func (s *GRPCServer) InvalidateAuthCache(ctx context.Context, req *pb.AuthCacheBarrier) (*pb.AuthCacheBarrier, error) {
	if err := s.checkToken(ctx); err != nil {
		return nil, err
	}
	if req.GetGatewayInstance() != s.instanceID || req.GetPublisherInstance() == "" || len(req.GetPublisherInstance()) > 128 || req.GetRevision() == 0 {
		return nil, grpcBadRequest("invalid cache barrier or gateway instance")
	}
	s.barrierMu.Lock()
	defer s.barrierMu.Unlock()
	if s.barrierPublisher != req.PublisherInstance || req.Revision > s.barrierRevision {
		s.admin.ProxyHandler.InvalidateAuthorizations()
		s.barrierPublisher = req.PublisherInstance
		s.barrierRevision = req.Revision
	}
	return &pb.AuthCacheBarrier{PublisherInstance: s.barrierPublisher, GatewayInstance: s.instanceID, Revision: s.barrierRevision}, nil
}
