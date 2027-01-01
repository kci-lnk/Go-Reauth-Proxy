package admin

import (
	"slices"
	"sort"
	"strings"
	"time"

	"go-reauth-proxy/pkg/gatewaylog"
	"go-reauth-proxy/pkg/grpc/pb"
	"go-reauth-proxy/pkg/iptables"
	"go-reauth-proxy/pkg/models"
	"go-reauth-proxy/pkg/proxy"
	proxywaf "go-reauth-proxy/pkg/waf"
	"google.golang.org/protobuf/proto"
)

func rpcOK() *pb.RpcStatus {
	return &pb.RpcStatus{Success: true, Code: 200, Message: "success"}
}

func rulesToProto(rules []models.Rule) *pb.Rules {
	items := make([]*pb.Rule, 0, len(rules))
	for _, rule := range rules {
		items = append(items, &pb.Rule{
			Path:        rule.Path,
			Target:      rule.Target,
			UseAuth:     rule.UseAuth,
			StripPath:   rule.StripPath,
			RewriteHtml: rule.RewriteHTML,
			UseRootMode: rule.UseRootMode,
		})
	}
	return &pb.Rules{Items: items}
}

func protoToRules(req *pb.Rules) []models.Rule {
	if req == nil {
		return nil
	}
	rules := make([]models.Rule, 0, len(req.GetItems()))
	for _, rule := range req.GetItems() {
		if rule == nil {
			continue
		}
		rules = append(rules, models.Rule{
			Path:        rule.GetPath(),
			Target:      rule.GetTarget(),
			UseAuth:     rule.GetUseAuth(),
			StripPath:   rule.GetStripPath(),
			RewriteHTML: rule.GetRewriteHtml(),
			UseRootMode: rule.GetUseRootMode(),
		})
	}
	return rules
}

func basicAuthToProto(cfg models.BasicAuthConfig) *pb.BasicAuthConfig {
	return &pb.BasicAuthConfig{
		Enabled:  cfg.Enabled,
		Username: cfg.Username,
		Password: cfg.Password,
	}
}

func protoToBasicAuth(cfg *pb.BasicAuthConfig) models.BasicAuthConfig {
	if cfg == nil {
		return models.BasicAuthConfig{}
	}
	return models.BasicAuthConfig{
		Enabled:  cfg.GetEnabled(),
		Username: cfg.GetUsername(),
		Password: cfg.GetPassword(),
	}
}

func hostLocationResponseToProto(resp models.HostLocationResponse) *pb.HostLocationResponse {
	headers := make(map[string]string, len(resp.Headers))
	for key, value := range resp.Headers {
		headers[key] = value
	}
	return &pb.HostLocationResponse{
		Status:      int32(resp.Status),
		ContentType: resp.ContentType,
		Headers:     headers,
		Body:        resp.Body,
	}
}

func protoToHostLocationResponse(resp *pb.HostLocationResponse) models.HostLocationResponse {
	if resp == nil {
		return models.HostLocationResponse{}
	}
	headers := make(map[string]string, len(resp.GetHeaders()))
	for key, value := range resp.GetHeaders() {
		headers[key] = value
	}
	return models.HostLocationResponse{
		Status:      int(resp.GetStatus()),
		ContentType: resp.GetContentType(),
		Headers:     headers,
		Body:        resp.GetBody(),
	}
}

func hostLocationsToProto(locations []models.HostLocation) []*pb.HostLocation {
	items := make([]*pb.HostLocation, 0, len(locations))
	for _, location := range locations {
		items = append(items, &pb.HostLocation{
			Path:        location.Path,
			Match:       location.Match,
			Action:      location.Action,
			Target:      location.Target,
			StripPath:   location.StripPath,
			RewriteHtml: location.RewriteHTML,
			Response:    hostLocationResponseToProto(location.Response),
			AuthMode:    location.AuthMode,
		})
	}
	return items
}

func protoToHostLocations(locations []*pb.HostLocation) []models.HostLocation {
	items := make([]models.HostLocation, 0, len(locations))
	for _, location := range locations {
		if location == nil {
			continue
		}
		items = append(items, models.HostLocation{
			Path:        location.GetPath(),
			Match:       location.GetMatch(),
			Action:      location.GetAction(),
			Target:      location.GetTarget(),
			StripPath:   location.GetStripPath(),
			RewriteHTML: location.GetRewriteHtml(),
			Response:    protoToHostLocationResponse(location.GetResponse()),
			AuthMode:    location.GetAuthMode(),
		})
	}
	return items
}

func hostRuleAvailabilityToProto(value *models.HostRuleAvailability) *pb.HostRuleAvailability {
	if value == nil {
		return nil
	}
	return &pb.HostRuleAvailability{
		Enabled:   value.Enabled,
		StartTime: value.StartTime,
		EndTime:   value.EndTime,
	}
}

func protoToHostRuleAvailability(value *pb.HostRuleAvailability) *models.HostRuleAvailability {
	if value == nil {
		return nil
	}
	return &models.HostRuleAvailability{
		Enabled:   value.GetEnabled(),
		StartTime: value.GetStartTime(),
		EndTime:   value.GetEndTime(),
	}
}

func hostRuleVisibilityToProto(value models.HostRuleVisibility) *pb.HostRuleVisibility {
	return &pb.HostRuleVisibility{
		Mode:     value.Mode,
		Cidrs:    append([]string(nil), value.CIDRs...),
		PolicyId: value.PolicyID,
	}
}

func protoToHostRuleVisibility(value *pb.HostRuleVisibility) models.HostRuleVisibility {
	if value == nil {
		return models.HostRuleVisibility{}
	}
	return models.HostRuleVisibility{
		Mode:     value.GetMode(),
		CIDRs:    append([]string(nil), value.GetCidrs()...),
		PolicyID: value.GetPolicyId(),
	}
}

func compiledIPSetToProto(value models.CompiledIPSet) *pb.CompiledIpSet {
	return &pb.CompiledIpSet{
		Id:            value.ID,
		FormatVersion: value.FormatVersion,
		Ipv4Ranges:    append([]byte(nil), value.IPv4Ranges...),
		Ipv6Ranges:    append([]byte(nil), value.IPv6Ranges...),
	}
}

func protoToCompiledIPSet(value *pb.CompiledIpSet) models.CompiledIPSet {
	if value == nil {
		return models.CompiledIPSet{}
	}
	return models.CompiledIPSet{
		ID:            value.GetId(),
		FormatVersion: value.GetFormatVersion(),
		IPv4Ranges:    append(models.Base64URLBytes(nil), value.GetIpv4Ranges()...),
		IPv6Ranges:    append(models.Base64URLBytes(nil), value.GetIpv6Ranges()...),
	}
}

func protoToCompiledIPSetPointer(value *pb.CompiledIpSet) *models.CompiledIPSet {
	if value == nil {
		return nil
	}
	policy := protoToCompiledIPSet(value)
	return &policy
}

func visibilityPoliciesToProto(values map[string]models.CompiledIPSet) []*pb.CompiledIpSet {
	ids := make([]string, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := make([]*pb.CompiledIpSet, 0, len(ids))
	for _, id := range ids {
		value := values[id]
		if value.ID == "" {
			value.ID = id
		}
		result = append(result, compiledIPSetToProto(value))
	}
	return result
}

func protoToVisibilityPolicies(values []*pb.CompiledIpSet) map[string]models.CompiledIPSet {
	result := make(map[string]models.CompiledIPSet, len(values))
	for _, value := range values {
		if value == nil {
			continue
		}
		policy := protoToCompiledIPSet(value)
		result[policy.ID] = policy
	}
	return result
}

func advancedAuthToProto(value models.AdvancedAuthConfig) *pb.AdvancedAuthConfig {
	if !value.Enabled && value.IdleTTLSeconds == 0 && value.MaxLifetimeSeconds == 0 &&
		value.PolicyVersion == "" && len(value.Groups) == 0 {
		return nil
	}
	groups := make([]*pb.AdvancedAuthGroup, 0, len(value.Groups))
	for _, group := range value.Groups {
		conditions := make([]*pb.AdvancedAuthCondition, 0, len(group.Conditions))
		for _, condition := range group.Conditions {
			conditions = append(conditions, &pb.AdvancedAuthCondition{
				Id:       condition.ID,
				Target:   condition.Target,
				Operator: condition.Operator,
				Name:     condition.Name,
				Values:   append([]string(nil), condition.Values...),
				Cidrs:    append([]string(nil), condition.CIDRs...),
				PolicyId: condition.PolicyID,
			})
		}
		groups = append(groups, &pb.AdvancedAuthGroup{Id: group.ID, Conditions: conditions})
	}
	return &pb.AdvancedAuthConfig{
		Enabled:            value.Enabled,
		IdleTtlSeconds:     value.IdleTTLSeconds,
		MaxLifetimeSeconds: value.MaxLifetimeSeconds,
		PolicyVersion:      value.PolicyVersion,
		Groups:             groups,
	}
}

func protoToAdvancedAuth(value *pb.AdvancedAuthConfig) models.AdvancedAuthConfig {
	if value == nil {
		return models.AdvancedAuthConfig{}
	}
	var groups []models.AdvancedAuthGroup
	if len(value.GetGroups()) > 0 {
		groups = make([]models.AdvancedAuthGroup, 0, len(value.GetGroups()))
	}
	for _, group := range value.GetGroups() {
		if group == nil {
			continue
		}
		conditions := make([]models.AdvancedAuthCondition, 0, len(group.GetConditions()))
		for _, condition := range group.GetConditions() {
			if condition == nil {
				continue
			}
			conditions = append(conditions, models.AdvancedAuthCondition{
				ID:       condition.GetId(),
				Target:   condition.GetTarget(),
				Operator: condition.GetOperator(),
				Name:     condition.GetName(),
				Values:   append([]string(nil), condition.GetValues()...),
				CIDRs:    append([]string(nil), condition.GetCidrs()...),
				PolicyID: condition.GetPolicyId(),
			})
		}
		groups = append(groups, models.AdvancedAuthGroup{ID: group.GetId(), Conditions: conditions})
	}
	return models.AdvancedAuthConfig{
		Enabled:            value.GetEnabled(),
		IdleTTLSeconds:     value.GetIdleTtlSeconds(),
		MaxLifetimeSeconds: value.GetMaxLifetimeSeconds(),
		PolicyVersion:      value.GetPolicyVersion(),
		Groups:             groups,
	}
}

func hostRulesToProto(rules []models.HostRule) *pb.HostRules {
	return hostRulesBundleToProto(rules, nil)
}

func hostRuleTargetTypeToProto(value string) pb.HostRuleTargetType {
	if strings.TrimSpace(value) == "" {
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_UNSPECIFIED
	}
	switch models.NormalizeHostRuleTargetType(value) {
	case models.HostRuleTargetTypeFile:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_FILE
	case models.HostRuleTargetTypeDirectory:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_DIRECTORY
	default:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_PROXY
	}
}

func protoToHostRuleTargetType(value pb.HostRuleTargetType) string {
	switch value {
	case pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_FILE:
		return models.HostRuleTargetTypeFile
	case pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_DIRECTORY:
		return models.HostRuleTargetTypeDirectory
	case pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_UNSPECIFIED,
		pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_PROXY:
		if value == pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_UNSPECIFIED {
			return ""
		}
		return models.HostRuleTargetTypeProxy
	default:
		return "__invalid__"
	}
}

func staticProbeTargetTypeToProto(value string) pb.HostRuleTargetType {
	switch value {
	case models.HostRuleTargetTypeFile:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_FILE
	case models.HostRuleTargetTypeDirectory:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_DIRECTORY
	default:
		return pb.HostRuleTargetType_HOST_RULE_TARGET_TYPE_UNSPECIFIED
	}
}

func staticServeConfigToProto(value *models.StaticServeConfig) *pb.StaticServeConfig {
	if value == nil {
		return nil
	}
	return &pb.StaticServeConfig{
		Path:       value.Path,
		IndexFiles: append([]string(nil), value.IndexFiles...),
		DirectoryListing: &pb.StaticDirectoryListingConfig{
			Enabled:      value.DirectoryListing.Enabled,
			RenderReadme: value.DirectoryListing.RenderReadme,
		},
	}
}

func protoToStaticServeConfig(value *pb.StaticServeConfig) *models.StaticServeConfig {
	if value == nil {
		return nil
	}
	listing := value.GetDirectoryListing()
	return &models.StaticServeConfig{
		Path:       value.GetPath(),
		IndexFiles: append([]string(nil), value.GetIndexFiles()...),
		DirectoryListing: models.StaticDirectoryListingConfig{
			Enabled:      listing.GetEnabled(),
			RenderReadme: listing.GetRenderReadme(),
		},
	}
}

func hostRulesBundleToProto(
	rules []models.HostRule,
	policies map[string]models.CompiledIPSet,
) *pb.HostRules {
	items := make([]*pb.HostRule, 0, len(rules))
	for _, rule := range rules {
		item := &pb.HostRule{
			Host:            rule.Host,
			Target:          rule.Target,
			TargetType:      hostRuleTargetTypeToProto(rule.TargetType),
			StaticServe:     staticServeConfigToProto(rule.StaticServe),
			TargetPathMode:  rule.TargetPathMode,
			ProtocolMode:    rule.ProtocolMode,
			UseAuth:         rule.UseAuth,
			AccessMode:      rule.AccessMode,
			SuppressToolbar: rule.SuppressToolbar,
			P2PEnabled:      rule.P2PEnabled,
			P2PStunUrls:     slices.Clone(rule.P2PStunURLs),
			PreserveHost:    rule.PreserveHost,
			IsDefault:       rule.IsDefault,
			Title:           rule.Title,
			Favicon:         rule.Favicon,
			WebsiteIconPath: rule.WebsiteIconPath,
			BasicAuth:       basicAuthToProto(rule.BasicAuth),
			Locations:       hostLocationsToProto(rule.Locations),
			Disabled:        rule.Disabled,
			Availability:    hostRuleAvailabilityToProto(rule.Availability),
			Visibility:      hostRuleVisibilityToProto(rule.Visibility),
			AdvancedAuth:    advancedAuthToProto(rule.AdvancedAuth),
		}
		if rule.GroupMetadataSet || strings.TrimSpace(rule.GroupID) != "" {
			item.GroupId = proto.String(rule.GroupID)
		}
		if rule.GroupMetadataSet || strings.TrimSpace(rule.GroupName) != "" {
			item.GroupName = proto.String(rule.GroupName)
		}
		items = append(items, item)
	}
	return &pb.HostRules{
		Items:              items,
		VisibilityPolicies: visibilityPoliciesToProto(policies),
	}
}

func protoToHostRules(req *pb.HostRules) []models.HostRule {
	if req == nil {
		return nil
	}
	rules := make([]models.HostRule, 0, len(req.GetItems()))
	for _, rule := range req.GetItems() {
		if rule == nil {
			continue
		}
		rules = append(rules, models.HostRule{
			Host:             rule.GetHost(),
			Target:           rule.GetTarget(),
			TargetType:       protoToHostRuleTargetType(rule.GetTargetType()),
			StaticServe:      protoToStaticServeConfig(rule.GetStaticServe()),
			TargetPathMode:   rule.GetTargetPathMode(),
			ProtocolMode:     rule.GetProtocolMode(),
			GroupID:          rule.GetGroupId(),
			GroupName:        rule.GetGroupName(),
			GroupMetadataSet: rule.GroupId != nil || rule.GroupName != nil,
			UseAuth:          rule.GetUseAuth(),
			AccessMode:       rule.GetAccessMode(),
			SuppressToolbar:  rule.GetSuppressToolbar(),
			P2PEnabled:       rule.GetP2PEnabled(),
			P2PStunURLs:      slices.Clone(rule.GetP2PStunUrls()),
			PreserveHost:     rule.GetPreserveHost(),
			IsDefault:        rule.GetIsDefault(),
			Title:            rule.GetTitle(),
			Favicon:          rule.GetFavicon(),
			WebsiteIconPath:  rule.GetWebsiteIconPath(),
			BasicAuth:        protoToBasicAuth(rule.GetBasicAuth()),
			Locations:        protoToHostLocations(rule.GetLocations()),
			Disabled:         rule.GetDisabled(),
			Availability:     protoToHostRuleAvailability(rule.GetAvailability()),
			Visibility:       protoToHostRuleVisibility(rule.GetVisibility()),
			AdvancedAuth:     protoToAdvancedAuth(rule.GetAdvancedAuth()),
			AdvancedAuthSet:  rule.GetAdvancedAuth() != nil,
		})
	}
	return rules
}

func streamAvailabilityToProto(value *models.StreamAvailability) *pb.StreamAvailability {
	if value == nil {
		return nil
	}
	return &pb.StreamAvailability{
		Enabled:   value.Enabled,
		StartTime: value.StartTime,
		EndTime:   value.EndTime,
	}
}

func protoToStreamAvailability(value *pb.StreamAvailability) *models.StreamAvailability {
	if value == nil {
		return nil
	}
	return &models.StreamAvailability{
		Enabled:   value.GetEnabled(),
		StartTime: value.GetStartTime(),
		EndTime:   value.GetEndTime(),
	}
}

func streamServiceProfileToProto(value models.StreamServiceProfile) *pb.StreamServiceProfile {
	metadata := make(map[string]string, len(value.Metadata))
	for key, item := range value.Metadata {
		metadata[key] = item
	}
	return &pb.StreamServiceProfile{
		ServiceId:         value.ServiceID,
		ServiceFamily:     value.ServiceFamily,
		DeviceRole:        value.DeviceRole,
		ServiceConfidence: value.ServiceConfidence,
		RoleConfidence:    value.RoleConfidence,
		Source:            value.Source,
		ObservedAt:        value.ObservedAt,
		ClassifierVersion: value.ClassifierVersion,
		TargetFingerprint: value.TargetFingerprint,
		EvidenceCodes:     append([]string(nil), value.EvidenceCodes...),
		StrictCapable:     value.StrictCapable,
		Metadata:          metadata,
	}
}

func protoToStreamServiceProfile(value *pb.StreamServiceProfile) models.StreamServiceProfile {
	if value == nil {
		return models.StreamServiceProfile{}
	}
	var metadata map[string]string
	if len(value.GetMetadata()) > 0 {
		metadata = make(map[string]string, len(value.GetMetadata()))
		for key, item := range value.GetMetadata() {
			metadata[key] = item
		}
	}
	return models.StreamServiceProfile{
		ServiceID:         value.GetServiceId(),
		ServiceFamily:     value.GetServiceFamily(),
		DeviceRole:        value.GetDeviceRole(),
		ServiceConfidence: value.GetServiceConfidence(),
		RoleConfidence:    value.GetRoleConfidence(),
		Source:            value.GetSource(),
		ObservedAt:        value.GetObservedAt(),
		ClassifierVersion: value.GetClassifierVersion(),
		TargetFingerprint: value.GetTargetFingerprint(),
		EvidenceCodes:     append([]string(nil), value.GetEvidenceCodes()...),
		StrictCapable:     value.GetStrictCapable(),
		Metadata:          metadata,
	}
}

func streamBypassPolicyToProto(value models.StreamBypassPolicy) *pb.StreamBypassPolicy {
	groups := make([]*pb.StreamBypassGroup, 0, len(value.Groups))
	for _, group := range value.Groups {
		conditions := make([]*pb.StreamBypassCondition, 0, len(group.Conditions))
		for _, condition := range group.Conditions {
			conditions = append(conditions, &pb.StreamBypassCondition{
				Id:       condition.ID,
				Target:   condition.Target,
				Operator: condition.Operator,
				Cidrs:    append([]string(nil), condition.CIDRs...),
				PolicyId: condition.PolicyID,
			})
		}
		groups = append(groups, &pb.StreamBypassGroup{Id: group.ID, Conditions: conditions})
	}
	return &pb.StreamBypassPolicy{
		Enabled:            value.Enabled,
		PolicyVersion:      value.PolicyVersion,
		Groups:             groups,
		BroadRuleConfirmed: value.BroadRuleConfirmed,
	}
}

func protoToStreamBypassPolicy(value *pb.StreamBypassPolicy) models.StreamBypassPolicy {
	if value == nil {
		return models.StreamBypassPolicy{}
	}
	var groups []models.StreamBypassGroup
	if len(value.GetGroups()) > 0 {
		groups = make([]models.StreamBypassGroup, 0, len(value.GetGroups()))
	}
	for _, group := range value.GetGroups() {
		if group == nil {
			continue
		}
		var conditions []models.StreamBypassCondition
		if len(group.GetConditions()) > 0 {
			conditions = make([]models.StreamBypassCondition, 0, len(group.GetConditions()))
		}
		for _, condition := range group.GetConditions() {
			if condition == nil {
				continue
			}
			conditions = append(conditions, models.StreamBypassCondition{
				ID:       condition.GetId(),
				Target:   condition.GetTarget(),
				Operator: condition.GetOperator(),
				CIDRs:    append([]string(nil), condition.GetCidrs()...),
				PolicyID: condition.GetPolicyId(),
			})
		}
		groups = append(groups, models.StreamBypassGroup{ID: group.GetId(), Conditions: conditions})
	}
	return models.StreamBypassPolicy{
		Enabled:            value.GetEnabled(),
		PolicyVersion:      value.GetPolicyVersion(),
		Groups:             groups,
		BroadRuleConfirmed: value.GetBroadRuleConfirmed(),
	}
}

func streamRulesToProto(rules []models.StreamRule, availability *models.StreamAvailability) *pb.StreamRules {
	return streamRulesBundleToProto(rules, availability, nil)
}

func streamRulesBundleToProto(
	rules []models.StreamRule,
	availability *models.StreamAvailability,
	policies map[string]models.CompiledIPSet,
) *pb.StreamRules {
	items := make([]*pb.StreamRule, 0, len(rules))
	for _, rule := range rules {
		items = append(items, &pb.StreamRule{
			Protocol:       rule.Protocol,
			ListenPort:     int32(rule.ListenPort),
			Target:         rule.Target,
			UseAuth:        rule.UseAuth,
			Disabled:       rule.Disabled,
			ValidationMode: rule.ValidationMode,
			ServiceProfile: streamServiceProfileToProto(rule.ServiceProfile),
			BypassPolicy:   streamBypassPolicyToProto(rule.BypassPolicy),
			ProbeStatus:    rule.ProbeStatus,
			Visibility:     hostRuleVisibilityToProto(rule.Visibility),
		})
	}
	return &pb.StreamRules{
		Items:          items,
		Availability:   streamAvailabilityToProto(availability),
		AccessPolicies: visibilityPoliciesToProto(policies),
	}
}

func protoToStreamRules(req *pb.StreamRules) []models.StreamRule {
	if req == nil {
		return nil
	}
	rules := make([]models.StreamRule, 0, len(req.GetItems()))
	for _, rule := range req.GetItems() {
		if rule == nil {
			continue
		}
		rules = append(rules, models.StreamRule{
			Protocol:       rule.GetProtocol(),
			ListenPort:     int(rule.GetListenPort()),
			Target:         rule.GetTarget(),
			UseAuth:        rule.GetUseAuth(),
			Disabled:       rule.GetDisabled(),
			ValidationMode: rule.GetValidationMode(),
			ServiceProfile: protoToStreamServiceProfile(rule.GetServiceProfile()),
			BypassPolicy:   protoToStreamBypassPolicy(rule.GetBypassPolicy()),
			ProbeStatus:    rule.GetProbeStatus(),
			Visibility:     protoToHostRuleVisibility(rule.GetVisibility()),
		})
	}
	return rules
}

func authConfigToProto(cfg models.AuthConfig) *pb.AuthConfig {
	return &pb.AuthConfig{
		AuthPort:                        int32(cfg.AuthPort),
		AuthUrl:                         cfg.AuthURL,
		LoginUrl:                        cfg.LoginURL,
		LogoutUrl:                       cfg.LogoutURL,
		PreflightUrl:                    cfg.PreflightURL,
		AuthCacheTtlSeconds:             int32(cfg.AuthCacheTTL),
		AuthCacheUnauthorizedTtlSeconds: int32(cfg.AuthCacheFailTTL),
		EdgeClientIpEnabled:             cfg.EdgeClientIPEnabled,
		AliyunEsaEnabled:                cfg.AliyunESAEnabled,
		TencentEdgeoneEnabled:           cfg.TencentEdgeOneEnabled,
		PublicAuthBaseUrl:               cfg.PublicAuthBaseURL,
		PublicHttpPort:                  int32(cfg.PublicHTTPPort),
		PublicHttpsPort:                 int32(cfg.PublicHTTPSPort),
		AuthHost:                        cfg.AuthHost,
		TrustForwardedProto:             cfg.TrustForwardedProto,
	}
}

func protoToAuthConfig(cfg *pb.AuthConfig) models.AuthConfig {
	if cfg == nil {
		return models.AuthConfig{}
	}
	return models.AuthConfig{
		AuthPort:              int(cfg.GetAuthPort()),
		AuthURL:               cfg.GetAuthUrl(),
		LoginURL:              cfg.GetLoginUrl(),
		LogoutURL:             cfg.GetLogoutUrl(),
		PreflightURL:          cfg.GetPreflightUrl(),
		AuthCacheTTL:          int(cfg.GetAuthCacheTtlSeconds()),
		AuthCacheFailTTL:      int(cfg.GetAuthCacheUnauthorizedTtlSeconds()),
		EdgeClientIPEnabled:   cfg.GetEdgeClientIpEnabled(),
		AliyunESAEnabled:      cfg.GetAliyunEsaEnabled(),
		TencentEdgeOneEnabled: cfg.GetTencentEdgeoneEnabled(),
		PublicAuthBaseURL:     cfg.GetPublicAuthBaseUrl(),
		PublicHTTPPort:        int(cfg.GetPublicHttpPort()),
		PublicHTTPSPort:       int(cfg.GetPublicHttpsPort()),
		AuthHost:              cfg.GetAuthHost(),
		TrustForwardedProto:   cfg.GetTrustForwardedProto(),
	}
}

func loggingConfigToProto(cfg gatewaylog.ConfigInfo) *pb.LoggingConfig {
	return &pb.LoggingConfig{
		Enabled:         cfg.Enabled,
		RecordLocalhost: cfg.RecordLocalhost,
		MaxDays:         int32(cfg.MaxDays),
		MaxDailySizeMb:  &cfg.MaxDailySizeMB, MaxTotalSizeMb: &cfg.MaxTotalSizeMB,
		TodaySizeBytes: uint64(cfg.TodaySizeBytes), TotalSizeBytes: uint64(cfg.TotalSizeBytes),
		CapacityDroppedEntries: cfg.CapacityDroppedEntries, CleanupError: cfg.CleanupError,
		LogsDir:        cfg.LogsDir,
		CustomLogsDir:  &cfg.CustomLogsDir,
		DefaultLogsDir: cfg.DefaultLogsDir,
		DroppedEntries: cfg.DroppedEntries,
		QueueSize:      int32(cfg.QueueSize),
		QueueDepth:     int32(cfg.QueueDepth),
	}
}

func protoToLoggingConfig(cfg *pb.LoggingConfig) models.LoggingConfig {
	if cfg == nil {
		return models.LoggingConfig{}
	}
	return models.LoggingConfig{
		CustomLogsDir:   cfg.GetCustomLogsDir(),
		Enabled:         cfg.GetEnabled(),
		RecordLocalhost: cfg.GetRecordLocalhost(),
		MaxDays:         int(cfg.GetMaxDays()),
		MaxDailySizeMB:  cfg.GetMaxDailySizeMb(), MaxTotalSizeMB: cfg.GetMaxTotalSizeMb(),
	}
}

func reverseProxyThrottleToProto(cfg models.ReverseProxyThrottleConfig) *pb.ReverseProxyThrottleConfig {
	return &pb.ReverseProxyThrottleConfig{
		Enabled:           cfg.Enabled,
		RequestsPerSecond: int32(cfg.RequestsPerSecond),
		Burst:             int32(cfg.Burst),
		BlockSeconds:      int32(cfg.BlockSeconds),
	}
}

func protoToReverseProxyThrottle(cfg *pb.ReverseProxyThrottleConfig) models.ReverseProxyThrottleConfig {
	if cfg == nil {
		return models.ReverseProxyThrottleConfig{}
	}
	return models.ReverseProxyThrottleConfig{
		Enabled:           cfg.GetEnabled(),
		RequestsPerSecond: int(cfg.GetRequestsPerSecond()),
		Burst:             int(cfg.GetBurst()),
		BlockSeconds:      int(cfg.GetBlockSeconds()),
	}
}

func gatewayVisibilityToProto(cfg models.GatewayVisibilityConfig) *pb.GatewayVisibilityConfig {
	return &pb.GatewayVisibilityConfig{
		Enabled:   cfg.Enabled,
		Cidrs:     cfg.CIDRs,
		UpdatedAt: cfg.UpdatedAt,
		PolicyId:  cfg.PolicyID,
		Policy:    compiledIPSetToProtoPointer(cfg.Policy),
	}
}

func protoToGatewayVisibility(cfg *pb.GatewayVisibilityConfig) models.GatewayVisibilityConfig {
	if cfg == nil {
		return models.GatewayVisibilityConfig{}
	}
	result := models.GatewayVisibilityConfig{
		Enabled:   cfg.GetEnabled(),
		CIDRs:     append([]string(nil), cfg.GetCidrs()...),
		UpdatedAt: cfg.GetUpdatedAt(),
		PolicyID:  cfg.GetPolicyId(),
	}
	if cfg.GetPolicy() != nil {
		policy := protoToCompiledIPSet(cfg.GetPolicy())
		result.Policy = &policy
	}
	return result
}

func compiledIPSetToProtoPointer(value *models.CompiledIPSet) *pb.CompiledIpSet {
	if value == nil {
		return nil
	}
	return compiledIPSetToProto(*value)
}

func omitTargetsToProto(enabled bool, targets []string, updatedAt string) *pb.OmitTargetsConfig {
	return &pb.OmitTargetsConfig{Enabled: enabled, OmitTargets: targets, UpdatedAt: updatedAt}
}

func forwardedHeadersToProto(cfg models.ForwardedHeadersConfig) *pb.OmitTargetsConfig {
	return omitTargetsToProto(cfg.Enabled, cfg.OmitTargets, cfg.UpdatedAt)
}

func protoToForwardedHeaders(cfg *pb.OmitTargetsConfig) models.ForwardedHeadersConfig {
	if cfg == nil {
		return models.ForwardedHeadersConfig{}
	}
	return models.ForwardedHeadersConfig{Enabled: cfg.GetEnabled(), OmitTargets: cfg.GetOmitTargets(), UpdatedAt: cfg.GetUpdatedAt()}
}

func preserveHostToProto(cfg models.PreserveHostConfig) *pb.OmitTargetsConfig {
	return omitTargetsToProto(cfg.Enabled, cfg.OmitTargets, cfg.UpdatedAt)
}

func protoToPreserveHost(cfg *pb.OmitTargetsConfig) models.PreserveHostConfig {
	if cfg == nil {
		return models.PreserveHostConfig{}
	}
	return models.PreserveHostConfig{Enabled: cfg.GetEnabled(), OmitTargets: cfg.GetOmitTargets(), UpdatedAt: cfg.GetUpdatedAt()}
}

func crawlerBlockerToProto(cfg models.CrawlerBlockerConfig) *pb.CrawlerBlockerConfig {
	return &pb.CrawlerBlockerConfig{Enabled: cfg.Enabled, UpdatedAt: cfg.UpdatedAt}
}

func protoToCrawlerBlocker(cfg *pb.CrawlerBlockerConfig) models.CrawlerBlockerConfig {
	if cfg == nil {
		return models.CrawlerBlockerConfig{}
	}
	return models.CrawlerBlockerConfig{Enabled: cfg.GetEnabled(), UpdatedAt: cfg.GetUpdatedAt()}
}

func gatewayPortalToProto(cfg models.GatewayPortalConfig) *pb.GatewayPortalConfig {
	selectPageEnabled := cfg.IsSelectPageEnabled()
	return &pb.GatewayPortalConfig{
		SelectPageEnabled: &selectPageEnabled,
		Enabled:           cfg.Enabled,
		DisplayStyle:      cfg.DisplayStyle,
		ShowAppIcon:       cfg.ShowAppIcon,
		ShowWol:           cfg.ShowWOL,
		NavigationMode:    cfg.NavigationMode,
		SmartLanDetection: cfg.SmartLANDetection,
		IconDragMode:      cfg.IconDragMode,
		Version:           cfg.Version,
	}
}

func protoToGatewayPortal(cfg *pb.GatewayPortalConfig) models.GatewayPortalConfig {
	if cfg == nil {
		return models.GatewayPortalConfig{}
	}
	portal := models.NewGatewayPortalConfig(
		cfg.GetEnabled(),
		cfg.GetDisplayStyle(),
		cfg.GetShowAppIcon(),
		cfg.GetIconDragMode(),
		cfg.GetVersion(),
		cfg.GetShowWol(),
	)
	portal.SetSelectPageEnabled(cfg.SelectPageEnabled == nil || cfg.GetSelectPageEnabled())
	portal.NavigationMode = cfg.GetNavigationMode()
	portal.SmartLANDetection = cfg.GetSmartLanDetection()
	return portal
}

func gatewayUnmatchedRouteToProto(cfg models.GatewayUnmatchedRouteConfig) *pb.GatewayUnmatchedRouteConfig {
	return &pb.GatewayUnmatchedRouteConfig{
		Behavior:             cfg.Behavior,
		UpstreamErrorDetail:  cfg.UpstreamErrorDetail,
		DisabledHostBehavior: cfg.DisabledHostBehavior,
	}
}

func protoToGatewayUnmatchedRoute(cfg *pb.GatewayUnmatchedRouteConfig) models.GatewayUnmatchedRouteConfig {
	if cfg == nil {
		return models.GatewayUnmatchedRouteConfig{}
	}
	return models.GatewayUnmatchedRouteConfig{
		Behavior:             cfg.GetBehavior(),
		UpstreamErrorDetail:  cfg.GetUpstreamErrorDetail(),
		DisabledHostBehavior: cfg.GetDisabledHostBehavior(),
	}
}

func fnosPortIconHijackToProto(cfg models.FnosPortIconHijackConfig) *pb.FnosPortIconHijackConfig {
	return &pb.FnosPortIconHijackConfig{Enabled: cfg.Enabled, UpdatedAt: cfg.UpdatedAt}
}

func protoToFnosPortIconHijack(cfg *pb.FnosPortIconHijackConfig) models.FnosPortIconHijackConfig {
	if cfg == nil {
		return models.FnosPortIconHijackConfig{}
	}
	return models.FnosPortIconHijackConfig{Enabled: cfg.GetEnabled(), UpdatedAt: cfg.GetUpdatedAt()}
}

func throttleExemptIPsToProto(cfg models.ReverseProxyThrottleExemptIPsRuntime) *pb.ReverseProxyThrottleExemptIpsRuntime {
	return &pb.ReverseProxyThrottleExemptIpsRuntime{
		Enabled:   cfg.Enabled,
		Ips:       cfg.IPs,
		Cidrs:     cfg.CIDRs,
		UpdatedAt: cfg.UpdatedAt,
		PolicyId:  cfg.PolicyID,
		Policy:    compiledIPSetToProtoPointer(cfg.Policy),
	}
}

func protoToThrottleExemptIPs(cfg *pb.ReverseProxyThrottleExemptIpsRuntime) models.ReverseProxyThrottleExemptIPsRuntime {
	if cfg == nil {
		return models.ReverseProxyThrottleExemptIPsRuntime{}
	}
	return models.ReverseProxyThrottleExemptIPsRuntime{
		Enabled:   cfg.GetEnabled(),
		IPs:       cfg.GetIps(),
		CIDRs:     cfg.GetCidrs(),
		UpdatedAt: cfg.GetUpdatedAt(),
		PolicyID:  cfg.GetPolicyId(),
		Policy:    protoToCompiledIPSetPointer(cfg.GetPolicy()),
	}
}

func gatewayTrustedClientIPsToProto(cfg models.GatewayTrustedClientIPsRuntime) *pb.GatewayTrustedClientIpsRuntime {
	return &pb.GatewayTrustedClientIpsRuntime{
		Ips:       cfg.IPs,
		Cidrs:     cfg.CIDRs,
		UpdatedAt: cfg.UpdatedAt,
		PolicyId:  cfg.PolicyID,
		Policy:    compiledIPSetToProtoPointer(cfg.Policy),
	}
}

func protoToGatewayTrustedClientIPs(cfg *pb.GatewayTrustedClientIpsRuntime) models.GatewayTrustedClientIPsRuntime {
	if cfg == nil {
		return models.GatewayTrustedClientIPsRuntime{}
	}
	return models.GatewayTrustedClientIPsRuntime{
		IPs:       cfg.GetIps(),
		CIDRs:     cfg.GetCidrs(),
		UpdatedAt: cfg.GetUpdatedAt(),
		PolicyID:  cfg.GetPolicyId(),
		Policy:    protoToCompiledIPSetPointer(cfg.GetPolicy()),
	}
}

func commonLocationExemptionsToProto(cfg models.CommonLocationExemptionsRuntime) *pb.CommonLocationExemptionsRuntime {
	return &pb.CommonLocationExemptionsRuntime{
		Enabled:    cfg.Enabled,
		WafEnabled: cfg.WAFEnabled,
		Cidrs:      cfg.CIDRs,
		UpdatedAt:  cfg.UpdatedAt,
		PolicyId:   cfg.PolicyID,
		Policy:     compiledIPSetToProtoPointer(cfg.Policy),
	}
}

func protoToCommonLocationExemptions(cfg *pb.CommonLocationExemptionsRuntime) models.CommonLocationExemptionsRuntime {
	if cfg == nil {
		return models.CommonLocationExemptionsRuntime{}
	}
	return models.CommonLocationExemptionsRuntime{
		Enabled:    cfg.GetEnabled(),
		WAFEnabled: cfg.GetWafEnabled(),
		CIDRs:      cfg.GetCidrs(),
		UpdatedAt:  cfg.GetUpdatedAt(),
		PolicyID:   cfg.GetPolicyId(),
		Policy:     protoToCompiledIPSetPointer(cfg.GetPolicy()),
	}
}

func generalBlacklistRecordToProto(record models.GeneralBlacklistRecord) *pb.GeneralBlacklistRecord {
	return &pb.GeneralBlacklistRecord{
		Ip:        record.IP,
		Source:    record.Source,
		Comment:   record.Comment,
		CreatedAt: record.CreatedAt,
		UpdatedAt: record.UpdatedAt,
	}
}

func generalBlacklistListToProto(result models.GeneralBlacklistList) *pb.GeneralBlacklistList {
	items := make([]*pb.GeneralBlacklistRecord, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, generalBlacklistRecordToProto(item))
	}
	return &pb.GeneralBlacklistList{Total: int32(result.Total), Items: items}
}

func generalBlacklistMutationToProto(result models.GeneralBlacklistMutationResult) *pb.GeneralBlacklistMutationResult {
	items := make([]*pb.GeneralBlacklistRecord, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, generalBlacklistRecordToProto(item))
	}
	return &pb.GeneralBlacklistMutationResult{
		Added:   int32(result.Added),
		Updated: int32(result.Updated),
		Removed: int32(result.Removed),
		Total:   int32(result.Total),
		Items:   items,
	}
}

func generalBlacklistStatusToProto(result models.GeneralBlacklistStatus) *pb.GeneralBlacklistStatus {
	records := make(map[string]*pb.GeneralBlacklistRecord, len(result.Records))
	for key, value := range result.Records {
		records[key] = generalBlacklistRecordToProto(value)
	}
	return &pb.GeneralBlacklistStatus{Records: records}
}

func trafficStatsToProto(stats proxy.TrafficStats) *pb.TrafficStats {
	byHost := make([]*pb.HostTrafficStats, 0, len(stats.ByHost))
	for _, item := range stats.ByHost {
		byHost = append(byHost, &pb.HostTrafficStats{
			Host:          item.Host,
			TotalIn:       item.TotalIn,
			TotalOut:      item.TotalOut,
			Error_5Xx:     item.Error5xx,
			ActiveIpCount: int32(item.ActiveIPCount),
		})
	}
	byStream := make([]*pb.StreamTrafficStats, 0, len(stats.ByStream))
	for _, item := range stats.ByStream {
		byStream = append(byStream, &pb.StreamTrafficStats{
			Protocol:      item.Protocol,
			ListenPort:    int32(item.ListenPort),
			Key:           item.Key,
			TotalIn:       item.TotalIn,
			TotalOut:      item.TotalOut,
			Error_5Xx:     item.Error5xx,
			ActiveConns:   item.ActiveConns,
			ActiveIpCount: int32(item.ActiveIPCount),
		})
	}
	return &pb.TrafficStats{
		TotalIn:     stats.TotalIn,
		TotalOut:    stats.TotalOut,
		ActiveConns: stats.ActiveConns,
		Error_5Xx:   stats.Error5xx,
		ByHost:      byHost,
		ByStream:    byStream,
	}
}

func hostActiveIPsToProto(stats proxy.HostActiveIPsStats) *pb.HostActiveIpsStats {
	return &pb.HostActiveIpsStats{Host: stats.Host, WindowSeconds: int32(stats.WindowSeconds), Items: activeIPItemsToProto(stats.Items)}
}

func activeIPItemsToProto(stats []proxy.HostActiveIPStats) []*pb.HostActiveIpStats {
	items := make([]*pb.HostActiveIpStats, 0, len(stats))
	for _, item := range stats {
		items = append(items, &pb.HostActiveIpStats{
			Ip:          item.IP,
			LastSeenAt:  item.LastSeenAt.Format(time.RFC3339Nano),
			ActiveConns: item.ActiveConns,
		})
	}
	return items
}

func streamActiveIPsToProto(stats proxy.StreamActiveIPsStats) *pb.StreamActiveIpsStats {
	return &pb.StreamActiveIpsStats{
		Protocol:      stats.Protocol,
		ListenPort:    int32(stats.ListenPort),
		Key:           stats.Key,
		WindowSeconds: int32(stats.WindowSeconds),
		Items:         activeIPItemsToProto(stats.Items),
	}
}

func wafConfigToProto(cfg models.WAFConfig) *pb.WafConfig {
	return &pb.WafConfig{
		Enabled:                         cfg.Enabled,
		Mode:                            cfg.Mode,
		RulesDir:                        cfg.RulesDir,
		ActiveBundleId:                  cfg.ActiveBundleID,
		ParanoiaLevel:                   int32(cfg.ParanoiaLevel),
		ExecutingParanoiaLevel:          int32(cfg.ExecutingParanoiaLevel),
		InboundAnomalyThreshold:         int32(cfg.InboundAnomalyThreshold),
		OutboundAnomalyThreshold:        int32(cfg.OutboundAnomalyThreshold),
		RequestBodyAccess:               cfg.RequestBodyAccess,
		RequestBodyLimitBytes:           int32(cfg.RequestBodyLimitBytes),
		RequestBodyInMemoryLimitBytes:   int32(cfg.RequestBodyInMemoryLimitBytes),
		ResponseBodyAccess:              cfg.ResponseBodyAccess,
		DisabledHosts:                   cfg.DisabledHosts,
		DisabledPathPrefixes:            cfg.DisabledPathPrefixes,
		UpdatedAt:                       cfg.UpdatedAt,
		PrivateIpExemptEnabled:          cfg.PrivateIPExemptEnabled,
		ViolationRateLimitEnabled:       cfg.ViolationRateLimitEnabled,
		ViolationRateLimitCapacity:      int32(cfg.ViolationRateLimitCapacity),
		ViolationRateLimitRefillSeconds: int32(cfg.ViolationRateLimitRefillSeconds),
		BlockBehavior:                   cfg.BlockBehavior,
	}
}

func protoToWAFConfig(cfg *pb.WafConfig) models.WAFConfig {
	if cfg == nil {
		return models.WAFConfig{}
	}
	return models.WAFConfig{
		Enabled:                         cfg.GetEnabled(),
		Mode:                            cfg.GetMode(),
		RulesDir:                        cfg.GetRulesDir(),
		ActiveBundleID:                  cfg.GetActiveBundleId(),
		ParanoiaLevel:                   int(cfg.GetParanoiaLevel()),
		ExecutingParanoiaLevel:          int(cfg.GetExecutingParanoiaLevel()),
		InboundAnomalyThreshold:         int(cfg.GetInboundAnomalyThreshold()),
		OutboundAnomalyThreshold:        int(cfg.GetOutboundAnomalyThreshold()),
		RequestBodyAccess:               cfg.GetRequestBodyAccess(),
		RequestBodyLimitBytes:           int(cfg.GetRequestBodyLimitBytes()),
		RequestBodyInMemoryLimitBytes:   int(cfg.GetRequestBodyInMemoryLimitBytes()),
		ResponseBodyAccess:              cfg.GetResponseBodyAccess(),
		DisabledHosts:                   cfg.GetDisabledHosts(),
		DisabledPathPrefixes:            cfg.GetDisabledPathPrefixes(),
		UpdatedAt:                       cfg.GetUpdatedAt(),
		PrivateIPExemptEnabled:          cfg.GetPrivateIpExemptEnabled(),
		ViolationRateLimitEnabled:       cfg.GetViolationRateLimitEnabled(),
		ViolationRateLimitCapacity:      int(cfg.GetViolationRateLimitCapacity()),
		ViolationRateLimitRefillSeconds: int(cfg.GetViolationRateLimitRefillSeconds()),
		BlockBehavior:                   cfg.GetBlockBehavior(),
	}
}

func wafStatusToProto(status proxywaf.Status) *pb.WafStatus {
	return &pb.WafStatus{
		Enabled:       status.Enabled,
		Mode:          status.Mode,
		Loaded:        status.Loaded,
		BundleId:      status.BundleID,
		BundleHash:    status.BundleHash,
		LoadedAt:      status.LoadedAt,
		RulesDir:      status.RulesDir,
		PendingEvents: int32(status.PendingEvents),
		LastError:     status.LastError,
	}
}

func wafValidationToProto(result proxywaf.ValidationResult) *pb.WafValidationResult {
	return &pb.WafValidationResult{
		Ok:         result.OK,
		BundleId:   result.BundleID,
		BundlePath: result.BundlePath,
		BundleHash: result.BundleHash,
		Error:      result.Error,
	}
}

func wafDrainToProto(result proxywaf.DrainResult) *pb.WafDrainResult {
	events := make([]*pb.WafEvent, 0, len(result.Events))
	for _, event := range result.Events {
		events = append(events, wafEventToProto(event))
	}
	return &pb.WafDrainResult{
		Events:       events,
		Drained:      int32(result.Drained),
		Remaining:    int32(result.Remaining),
		LeaseId:      result.LeaseID,
		Acknowledged: int32(result.Acknowledged),
	}
}

// WAF evidence may contain raw bytes. A single-byte replacement keeps
// previews within their existing byte limits on the protobuf wire.
func wafProtoText(value string) string {
	return strings.ToValidUTF8(value, "?")
}

func wafEventToProto(event proxywaf.Event) *pb.WafEvent {
	rules := make([]*pb.WafRuleMatch, 0, len(event.Rules))
	for _, rule := range event.Rules {
		vars := make([]*pb.WafMatchedVariable, 0, len(rule.MatchedVariables))
		for _, matched := range rule.MatchedVariables {
			vars = append(vars, &pb.WafMatchedVariable{
				Variable:     wafProtoText(matched.Variable),
				Key:          wafProtoText(matched.Key),
				ValuePreview: wafProtoText(matched.ValuePreview),
			})
		}
		tags := slices.Clone(rule.Tags)
		for i, tag := range tags {
			tags[i] = wafProtoText(tag)
		}
		rules = append(rules, &pb.WafRuleMatch{
			Id:               int32(rule.ID),
			Message:          wafProtoText(rule.Message),
			Data:             wafProtoText(rule.Data),
			Severity:         wafProtoText(rule.Severity),
			Phase:            int32(rule.Phase),
			File:             wafProtoText(rule.File),
			Line:             int32(rule.Line),
			Tags:             tags,
			Disruptive:       rule.Disruptive,
			MatchedVariables: vars,
		})
	}
	ruleIDs := make([]int32, 0, len(event.RuleIDs))
	for _, id := range event.RuleIDs {
		ruleIDs = append(ruleIDs, int32(id))
	}
	var interruption *pb.WafInterruptionInfo
	if event.Interruption != nil {
		interruption = &pb.WafInterruptionInfo{
			RuleId: int32(event.Interruption.RuleID),
			Action: wafProtoText(event.Interruption.Action),
			Status: int32(event.Interruption.Status),
		}
	}
	return &pb.WafEvent{
		TraceId:       wafProtoText(event.TraceID),
		TransactionId: wafProtoText(event.TransactionID),
		Time:          wafProtoText(event.Time),
		Mode:          wafProtoText(event.Mode),
		Action:        wafProtoText(event.Action),
		Status:        int32(event.Status),
		ClientIp:      wafProtoText(event.ClientIP),
		RemoteAddr:    wafProtoText(event.RemoteAddr),
		Method:        wafProtoText(event.Method),
		Scheme:        wafProtoText(event.Scheme),
		Host:          wafProtoText(event.Host),
		Path:          wafProtoText(event.Path),
		Query:         wafProtoText(event.Query),
		RequestUri:    wafProtoText(event.RequestURI),
		UserAgent:     wafProtoText(event.UserAgent),
		Referer:       wafProtoText(event.Referer),
		RouteType:     wafProtoText(event.RouteType),
		RouteKey:      wafProtoText(event.RouteKey),
		Upstream:      wafProtoText(event.Upstream),
		BundleId:      wafProtoText(event.BundleID),
		BundleHash:    wafProtoText(event.BundleHash),
		RuleIds:       ruleIDs,
		Rules:         rules,
		Interruption:  interruption,
		Error:         wafProtoText(event.Error),
	}
}

func sslConfigToProto(cfg models.SSLConfig) *pb.SslConfig {
	items := make([]*pb.SslDeployedCertificate, 0, len(cfg.Certificates))
	for _, cert := range cfg.Certificates {
		items = append(items, &pb.SslDeployedCertificate{
			Id:        cert.ID,
			Label:     cert.Label,
			Cert:      cert.Cert,
			Key:       cert.Key,
			IsDefault: cert.IsDefault,
		})
	}
	return &pb.SslConfig{
		DeploymentMode: string(cfg.DeploymentMode),
		Certificates:   items,
		LanDeployment: &pb.SslLanDeployment{
			Enabled:   cfg.LANDeployment.Enabled,
			Addresses: append([]string(nil), cfg.LANDeployment.Addresses...),
		},
	}
}

func protoToSSLConfig(cfg *pb.SslConfig) models.SSLConfig {
	if cfg == nil {
		return models.SSLConfig{}
	}
	certs := make([]models.SSLDeployedCertificate, 0, len(cfg.GetCertificates()))
	for _, cert := range cfg.GetCertificates() {
		if cert == nil {
			continue
		}
		certs = append(certs, models.SSLDeployedCertificate{
			ID:        cert.GetId(),
			Label:     cert.GetLabel(),
			Cert:      cert.GetCert(),
			Key:       cert.GetKey(),
			IsDefault: cert.GetIsDefault(),
		})
	}
	lan := cfg.GetLanDeployment()
	lanDeployment := models.SSLLANDeployment{}
	if lan != nil {
		lanDeployment = models.SSLLANDeployment{
			Enabled:   lan.GetEnabled(),
			Addresses: append([]string(nil), lan.GetAddresses()...),
		}
	}
	return models.SSLConfig{
		DeploymentMode: models.SSLDeploymentMode(cfg.GetDeploymentMode()),
		Certificates:   certs,
		LANDeployment:  lanDeployment,
	}
}

func sslInfoToProto(info models.SSLInfo) *pb.SslInfo {
	certs := make([]*pb.SslDeployedCertificateInfo, 0, len(info.Certificates))
	for _, cert := range info.Certificates {
		certs = append(certs, &pb.SslDeployedCertificateInfo{
			Id:        cert.ID,
			Label:     cert.Label,
			Domains:   cert.Domains,
			IsDefault: cert.IsDefault,
		})
	}
	return &pb.SslInfo{
		Enabled:        info.Enabled,
		DeploymentMode: string(info.DeploymentMode),
		Certificates:   certs,
		LanDeployment: &pb.SslLanDeploymentInfo{
			Enabled:   info.LANDeployment.Enabled,
			Addresses: append([]string(nil), info.LANDeployment.Addresses...),
		},
	}
}

func logDatesToProto(result gatewaylog.DatesResult) *pb.GatewayLogDates {
	return &pb.GatewayLogDates{Today: result.Today, LogsDir: result.LogsDir, Dates: result.Dates}
}

func logEntryToProto(entry gatewaylog.Entry) *pb.GatewayLogEntry {
	ruleIDs := make([]int32, 0, len(entry.WAFRuleIDs))
	for _, id := range entry.WAFRuleIDs {
		ruleIDs = append(ruleIDs, int32(id))
	}
	var validationEvidence []string
	if entry.ValidationEvidence != "" {
		validationEvidence = []string{entry.ValidationEvidence}
	}
	return &pb.GatewayLogEntry{
		TraceId:                 entry.TraceID,
		Time:                    entry.Time,
		Level:                   entry.Level,
		Method:                  entry.Method,
		Scheme:                  entry.Scheme,
		Host:                    entry.Host,
		Path:                    entry.Path,
		Query:                   entry.Query,
		RequestUri:              entry.RequestURI,
		Protocol:                entry.Protocol,
		Status:                  int32(entry.Status),
		DurationMs:              entry.DurationMs,
		RemoteIp:                entry.RemoteIP,
		RemoteAddr:              entry.RemoteAddr,
		UserAgent:               entry.UserAgent,
		Referer:                 entry.Referer,
		LoggedIn:                entry.LoggedIn,
		AuthRequired:            entry.AuthRequired,
		AuthDecision:            entry.AuthDecision,
		AuthCredentialId:        entry.AuthCredentialID,
		AuthCredentialName:      entry.AuthCredentialName,
		AuthCredentialMethod:    entry.AuthCredentialMethod,
		AuthLinkedTotpId:        entry.AuthLinkedTOTPID,
		AuthLinkedTotpName:      entry.AuthLinkedTOTPName,
		AccessMode:              entry.AccessMode,
		RouteType:               entry.RouteType,
		RouteKey:                entry.RouteKey,
		Upstream:                entry.Upstream,
		UpstreamErrorClass:      entry.UpstreamErrorClass,
		Matched:                 entry.Matched,
		BytesIn:                 entry.BytesIn,
		BytesOut:                entry.BytesOut,
		Tls:                     entry.TLS,
		Websocket:               entry.WebSocket,
		AliRealClientIp:         entry.AliRealClientIP,
		EoConnectingIp:          entry.EOConnectingIP,
		XForwardedFor:           entry.XForwardedFor,
		XRealIp:                 entry.XRealIP,
		WafBlocked:              entry.WAFBlocked,
		WafTraceId:              entry.WAFTraceID,
		WafMode:                 entry.WAFMode,
		WafRuleIds:              ruleIDs,
		WafAction:               entry.WAFAction,
		WafBundle:               entry.WAFBundle,
		GeneralBlacklistBlocked: entry.GeneralBlacklistBlocked,
		AuthRuleGroupId:         entry.AuthRuleGroupID,
		AuthGrantState:          entry.AuthGrantState,
		ClientIp:                gatewaylog.EffectiveClientIP(entry),
		ExpectedService:         entry.ExpectedService,
		DetectedService:         entry.DetectedService,
		ServiceConfidence:       entry.ServiceConfidence,
		DeviceRole:              entry.DeviceRole,
		ValidationDecision:      entry.ValidationDecision,
		ValidationEvidence:      validationEvidence,
		BypassPolicyVersion:     entry.BypassPolicyVersion,
		BypassGroupId:           entry.BypassGroupID,
	}
}

func logAnalyticsBucketsToProto(items []gatewaylog.AnalyticsBucket) []*pb.GatewayLogAnalyticsBucket {
	result := make([]*pb.GatewayLogAnalyticsBucket, 0, len(items))
	for _, item := range items {
		result = append(result, &pb.GatewayLogAnalyticsBucket{Key: item.Key, Count: item.Count})
	}
	return result
}

func logAnalyticsResultToProto(result gatewaylog.AnalyticsResult) *pb.GatewayLogAnalyticsResult {
	series := make([]*pb.GatewayLogAnalyticsPoint, 0, len(result.Series))
	for _, point := range result.Series {
		series = append(series, &pb.GatewayLogAnalyticsPoint{
			BucketStart:  point.BucketStart,
			Requests:     point.Requests,
			ClientErrors: point.ClientErrors,
			ServerErrors: point.ServerErrors,
		})
	}
	clients := make([]*pb.GatewayLogAnalyticsClient, 0, len(result.Clients))
	for _, client := range result.Clients {
		clients = append(clients, &pb.GatewayLogAnalyticsClient{Ip: client.IP, Count: client.Count})
	}
	return &pb.GatewayLogAnalyticsResult{
		FromDate:       result.FromDate,
		ToDate:         result.ToDate,
		Timezone:       result.Timezone,
		Granularity:    result.Granularity,
		AvailableDates: result.AvailableDates,
		Summary: &pb.GatewayLogAnalyticsSummary{
			Requests:          result.Summary.Requests,
			UniqueClients:     result.Summary.UniqueClients,
			ClientErrors:      result.Summary.ClientErrors,
			ServerErrors:      result.Summary.ServerErrors,
			AverageDurationMs: result.Summary.AverageDurationMs,
			P95DurationMs:     result.Summary.P95DurationMs,
			BytesIn:           result.Summary.BytesIn,
			BytesOut:          result.Summary.BytesOut,
			ServerErrorRate:   result.Summary.ServerErrorRate,
		},
		Series:           series,
		Paths:            logAnalyticsBucketsToProto(result.Paths),
		Routes:           logAnalyticsBucketsToProto(result.Routes),
		Hosts:            logAnalyticsBucketsToProto(result.Hosts),
		Upstreams:        logAnalyticsBucketsToProto(result.Upstreams),
		Referrers:        logAnalyticsBucketsToProto(result.Referrers),
		UtmSources:       logAnalyticsBucketsToProto(result.UTMSources),
		UtmMediums:       logAnalyticsBucketsToProto(result.UTMMediums),
		UtmCampaigns:     logAnalyticsBucketsToProto(result.UTMCampaigns),
		Devices:          logAnalyticsBucketsToProto(result.Devices),
		Browsers:         logAnalyticsBucketsToProto(result.Browsers),
		OperatingSystems: logAnalyticsBucketsToProto(result.OperatingSystems),
		Statuses:         logAnalyticsBucketsToProto(result.Statuses),
		Methods:          logAnalyticsBucketsToProto(result.Methods),
		LatencyBands:     logAnalyticsBucketsToProto(result.LatencyBands),
		AuthDecisions:    logAnalyticsBucketsToProto(result.AuthDecisions),
		WafActions:       logAnalyticsBucketsToProto(result.WAFActions),
		Clients:          clients,
		InvalidEntries:   result.InvalidEntries,
	}
}

func logQueryResultToProto(result gatewaylog.QueryResult) *pb.GatewayLogQueryResult {
	items := make([]*pb.GatewayLogEntry, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, logEntryToProto(item))
	}
	return &pb.GatewayLogQueryResult{
		From: result.From, To: result.To,
		Date:           result.Date,
		LogsDir:        result.LogsDir,
		AvailableDates: result.AvailableDates,
		Pagination:     result.Pagination,
		Page:           int32(result.Page),
		Limit:          int32(result.Limit),
		Total:          int32(result.Total),
		Cursor:         result.Cursor,
		NextCursor:     result.NextCursor,
		HasMore:        result.HasMore,
		Items:          items,
	}
}

func logDeleteResultToProto(result gatewaylog.DeleteResult) *pb.GatewayLogDeleteResult {
	return &pb.GatewayLogDeleteResult{
		Date:           result.Date,
		LogsDir:        result.LogsDir,
		Deleted:        result.Deleted,
		AvailableDates: result.AvailableDates,
	}
}

func iptablesRulesToProto(rules []iptables.Rule) *pb.IptablesRules {
	items := make([]*pb.IptablesRule, 0, len(rules))
	for _, rule := range rules {
		items = append(items, &pb.IptablesRule{
			Ip:       rule.IP,
			Action:   rule.Action,
			Protocol: rule.Protocol,
			Port:     int32(rule.Port),
		})
	}
	return &pb.IptablesRules{Items: items}
}
