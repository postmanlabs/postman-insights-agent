package daemonset

import (
	"fmt"
	"testing"

	"github.com/akitasoftware/akita-libs/akid"
	"github.com/postmanlabs/postman-insights-agent/apispec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	coreV1 "k8s.io/api/core/v1"
	metaV1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestValidateContainerConfig_TraditionalMode(t *testing.T) {
	tests := []struct {
		name               string
		cfg                requiredContainerConfig
		expectValidCount   int
		expectMissingCount int
		expectMissing      []string
	}{
		{
			name: "all fields present",
			cfg: requiredContainerConfig{
				projectID: "svc_abc123",
				apiKey:    "PMK-test-key",
			},
			expectValidCount:   2,
			expectMissingCount: 0,
		},
		{
			name: "missing api key",
			cfg: requiredContainerConfig{
				projectID: "svc_abc123",
			},
			expectValidCount:   1,
			expectMissingCount: 1,
			expectMissing:      []string{POSTMAN_INSIGHTS_API_KEY},
		},
		{
			name: "missing project ID",
			cfg: requiredContainerConfig{
				apiKey: "PMK-test-key",
			},
			expectValidCount:   1,
			expectMissingCount: 1,
			expectMissing:      []string{POSTMAN_INSIGHTS_PROJECT_ID},
		},
		{
			name:               "all fields missing",
			cfg:                requiredContainerConfig{},
			expectValidCount:   0,
			expectMissingCount: 2,
			expectMissing:      []string{POSTMAN_INSIGHTS_API_KEY, POSTMAN_INSIGHTS_PROJECT_ID},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateContainerConfig(tt.cfg)
			assert.Equal(t, tt.expectValidCount, result.ValidAttrCount)
			assert.Len(t, result.MissingAttrs, tt.expectMissingCount)
			if tt.expectMissing != nil {
				assert.Equal(t, tt.expectMissing, result.MissingAttrs)
			}
		})
	}
}

func TestValidateContainerConfig_WorkspaceMode(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"

	tests := []struct {
		name                string
		cfg                 requiredContainerConfig
		expectValidCount    int
		expectMissingCount  int
		expectValidErrCount int
	}{
		{
			name: "workspace mode - all valid",
			cfg: requiredContainerConfig{
				apiKey:      "PMK-test-key",
				workspaceID: validUUID,
				systemEnv:   validUUID,
			},
			expectValidCount:    3,
			expectMissingCount:  0,
			expectValidErrCount: 0,
		},
		{
			name: "workspace mode - missing system env",
			cfg: requiredContainerConfig{
				apiKey:      "PMK-test-key",
				workspaceID: validUUID,
			},
			expectValidCount:    2,
			expectMissingCount:  1,
			expectValidErrCount: 0,
		},
		{
			name: "workspace mode - invalid workspace UUID",
			cfg: requiredContainerConfig{
				apiKey:      "PMK-test-key",
				workspaceID: "not-a-uuid",
				systemEnv:   validUUID,
			},
			expectValidCount:    2,
			expectMissingCount:  0,
			expectValidErrCount: 1,
		},
		{
			name: "workspace mode - invalid system env UUID",
			cfg: requiredContainerConfig{
				apiKey:      "PMK-test-key",
				workspaceID: validUUID,
				systemEnv:   "not-a-uuid",
			},
			expectValidCount:    2,
			expectMissingCount:  0,
			expectValidErrCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := validateContainerConfig(tt.cfg)
			assert.Equal(t, tt.expectValidCount, result.ValidAttrCount)
			assert.Len(t, result.MissingAttrs, tt.expectMissingCount)
			assert.Len(t, result.ValidationErrors, tt.expectValidErrCount)
		})
	}
}

func TestValidateContainerConfig_DiscoveryModeFallback(t *testing.T) {
	// In discovery mode, the daemonset validates the container config from pod
	// env vars. If no projectID or workspaceID is found but we have an API key,
	// the daemonset falls back to the DaemonSet-level API key. This test verifies
	// that validateContainerConfig correctly identifies missing projectID when
	// only apiKey is present (the caller uses this info to decide on fallback).
	cfg := requiredContainerConfig{
		apiKey: "PMK-test-key",
	}
	result := validateContainerConfig(cfg)
	assert.Equal(t, 1, result.ValidAttrCount)
	assert.Contains(t, result.MissingAttrs, POSTMAN_INSIGHTS_PROJECT_ID)
}

// Helper to build a minimal pod for applyDiscoveryModeConfig tests.
func testPod(name, namespace string) coreV1.Pod {
	return coreV1.Pod{
		ObjectMeta: metaV1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    map[string]string{"app": "test"},
			OwnerReferences: []metaV1.OwnerReference{
				{Kind: "ReplicaSet", Name: "my-deploy-abc123"},
			},
		},
	}
}

func TestSelectMainContainer_PrefersWorkspaceContainerOverSidecar(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"
	validSystemEnv := "abcdefab-abcd-abcd-abcd-abcdefabcdef"

	sidecarUUID := "istio-proxy-uuid"
	appUUID := "app-container-uuid"

	containerConfigMap := map[string]containerConfig{
		sidecarUUID: {requiredContainerConfig: requiredContainerConfig{}},
		appUUID: {
			requiredContainerConfig: requiredContainerConfig{
				workspaceID: validUUID,
				systemEnv:   validSystemEnv,
			},
		},
	}

	uuid, config, result := selectMainContainer(containerConfigMap)
	assert.Equal(t, appUUID, uuid)
	assert.Equal(t, validUUID, config.requiredContainerConfig.workspaceID)
	assert.Equal(t, validSystemEnv, config.requiredContainerConfig.systemEnv)
	assert.Equal(t, 2, result.ValidAttrCount)
}

func TestApplyDiscoveryModeConfig_NoExplicitIDs(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:       true,
		InsightsAPIKey:      "ds-api-key",
		InsightsEnvironment: "production",
		ClusterName:         "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	err := d.applyDiscoveryModeConfig(pod, podArgs, containerConfig{})
	require.NoError(t, err)

	assert.True(t, podArgs.DiscoveryMode)
	assert.Equal(t, "default/my-deploy", podArgs.DiscoveryServiceName)
	assert.Equal(t, "test-cluster", podArgs.ClusterName)
	assert.Equal(t, "default", podArgs.Namespace)
	assert.Equal(t, "ds-api-key", podArgs.PodCreds.InsightsAPIKey)
	assert.Equal(t, "production", podArgs.PodCreds.InsightsEnvironment)
	assert.Equal(t, akid.ServiceID{}, podArgs.InsightsProjectID)
	assert.Empty(t, podArgs.WorkspaceID)
	assert.Empty(t, podArgs.SystemEnv)
}

func TestApplyDiscoveryModeConfig_NoExplicitIDs_WithServiceNameOverride(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:  true,
		InsightsAPIKey: "ds-api-key",
		ClusterName:    "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{serviceName: "custom/service-name"}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.True(t, podArgs.DiscoveryMode)
	assert.Equal(t, "custom/service-name", podArgs.DiscoveryServiceName)
	assert.Equal(t, "test-cluster", podArgs.ClusterName)
}

func TestApplyDiscoveryModeConfig_NoClusterName_Error(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:  true,
		InsightsAPIKey: "ds-api-key",
		ClusterName:    "",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	err := d.applyDiscoveryModeConfig(pod, podArgs, containerConfig{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cluster name")
}

func TestApplyDiscoveryModeConfig_WithWorkspaceID(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"
	validSystemEnv := "abcdefab-abcd-abcd-abcd-abcdefabcdef"

	d := &Daemonset{
		DiscoveryMode:       true,
		InsightsAPIKey:      "ds-api-key",
		InsightsEnvironment: "production",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: validUUID,
			systemEnv:   validSystemEnv,
			apiKey:      "pod-api-key",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.DiscoveryMode)
	assert.Equal(t, validUUID, podArgs.WorkspaceID)
	assert.Equal(t, validSystemEnv, podArgs.SystemEnv)
	assert.Equal(t, "pod-api-key", podArgs.PodCreds.InsightsAPIKey)
	assert.Equal(t, "production", podArgs.PodCreds.InsightsEnvironment)
	assert.Equal(t, akid.ServiceID{}, podArgs.InsightsProjectID)
}

func TestApplyDiscoveryModeConfig_WithProjectID(t *testing.T) {
	validServiceID := akid.GenerateServiceID()

	d := &Daemonset{
		DiscoveryMode:       true,
		InsightsAPIKey:      "ds-api-key",
		InsightsEnvironment: "production",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			projectID: validServiceID.String(),
			apiKey:    "pod-api-key",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.DiscoveryMode)
	assert.Equal(t, validServiceID, podArgs.InsightsProjectID)
	assert.Empty(t, podArgs.WorkspaceID)
	assert.Equal(t, "pod-api-key", podArgs.PodCreds.InsightsAPIKey)
}

func TestApplyDiscoveryModeConfig_ExplicitIDs_FallbackToDaemonSetAPIKey(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"

	d := &Daemonset{
		DiscoveryMode:       true,
		InsightsAPIKey:      "ds-api-key",
		InsightsEnvironment: "staging",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: validUUID,
			systemEnv:   validUUID,
			// apiKey intentionally left empty
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.DiscoveryMode)
	assert.Equal(t, "ds-api-key", podArgs.PodCreds.InsightsAPIKey)
	assert.Equal(t, "staging", podArgs.PodCreds.InsightsEnvironment)
}

func TestApplyDiscoveryModeConfig_InvalidWorkspaceUUID(t *testing.T) {
	d := &Daemonset{DiscoveryMode: true, InsightsAPIKey: "ds-key"}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: "not-a-uuid",
			systemEnv:   "12345678-1234-1234-1234-123456789abc",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_WORKSPACE_ID)
	assert.Contains(t, err.Error(), "valid UUID")
}

func TestApplyDiscoveryModeConfig_MissingSystemEnv(t *testing.T) {
	d := &Daemonset{DiscoveryMode: true, InsightsAPIKey: "ds-key"}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: "12345678-1234-1234-1234-123456789abc",
			// systemEnv intentionally missing
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_SYSTEM_ENV)
	assert.Contains(t, err.Error(), "required")
}

func TestApplyDiscoveryModeConfig_InvalidSystemEnvUUID(t *testing.T) {
	d := &Daemonset{DiscoveryMode: true, InsightsAPIKey: "ds-key"}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: "12345678-1234-1234-1234-123456789abc",
			systemEnv:   "bad-uuid",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_SYSTEM_ENV)
	assert.Contains(t, err.Error(), "valid UUID")
}

func TestApplyDiscoveryModeConfig_InvalidProjectID(t *testing.T) {
	d := &Daemonset{DiscoveryMode: true, InsightsAPIKey: "ds-key"}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			projectID: "not-a-valid-akid",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_PROJECT_ID)
}

func TestApplyDiscoveryModeConfig_OptionalConfigsApplied(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        42.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		alwaysCapturePayloads: `["/health","/ready"]`,
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.True(t, podArgs.DiscoveryMode)
	assert.True(t, podArgs.ReproMode)
	assert.Equal(t, 42.0, podArgs.AgentRateLimit)
	assert.Equal(t, []string{"/health", "/ready"}, podArgs.AlwaysCapturePayloads)
}

func TestApplyDiscoveryModeConfig_BothWorkspaceAndProjectID_Error(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"
	validServiceID := akid.GenerateServiceID()

	d := &Daemonset{
		DiscoveryMode:  true,
		InsightsAPIKey: "ds-api-key",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: validUUID,
			systemEnv:   validUUID,
			projectID:   validServiceID.String(),
			apiKey:      "pod-api-key",
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_WORKSPACE_ID)
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_PROJECT_ID)
	assert.Contains(t, err.Error(), "mutually exclusive")
}

func TestApplyDiscoveryModeConfig_EmptyAPIKey_Error(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"

	d := &Daemonset{
		DiscoveryMode:  true,
		InsightsAPIKey: "", // DaemonSet-level key also empty
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: validUUID,
			systemEnv:   validUUID,
			// apiKey intentionally empty
		},
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no API key configured")
	assert.Contains(t, err.Error(), POSTMAN_INSIGHTS_API_KEY)
}

func TestApplyDiscoveryModeConfig_ReproModeDisabledAtDaemonSet(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: false,
		InsightsRateLimit:        100.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		alwaysCapturePayloads: `["/health"]`,
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.ReproMode)
	// The rate limit and the always-capture paths do not depend on repro mode.
	assert.Equal(t, 100.0, podArgs.AgentRateLimit)
	assert.Equal(t, []string{"/health"}, podArgs.AlwaysCapturePayloads)
}

// applyOptionalPodConfig is shared by the traditional and the discovery
// paths. With repro mode off at the DaemonSet level, a pod still gets a rate
// limit (never 0, which would mean no limit at all) and its always-capture
// paths, and a pod cannot turn repro mode on.
func TestApplyOptionalPodConfig_ReproModeOffAtDaemonSet(t *testing.T) {
	tests := []struct {
		name          string
		dsRateLimit   float64
		cfg           containerConfig
		wantRateLimit float64
		wantPaths     []string
	}{
		{
			name:          "default rate limit",
			wantRateLimit: apispec.DefaultRateLimit,
			wantPaths:     []string{},
		},
		{
			name:          "DaemonSet --rate-limit",
			dsRateLimit:   300.0,
			wantRateLimit: 300.0,
			wantPaths:     []string{},
		},
		{
			name:          "per-pod rate limit and always-capture paths",
			dsRateLimit:   300.0,
			cfg:           containerConfig{agentRateLimit: "75", alwaysCapturePayloads: `["/login"]`},
			wantRateLimit: 75.0,
			wantPaths:     []string{"/login"},
		},
		{
			name:          "per-pod disableReproMode=false does not turn repro mode on",
			cfg:           containerConfig{disableReproMode: "false"},
			wantRateLimit: apispec.DefaultRateLimit,
			wantPaths:     []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemonset{InsightsReproModeEnabled: false, InsightsRateLimit: tc.dsRateLimit}
			pod := testPod("my-pod", "default")
			podArgs := NewPodArgs(pod.Name)

			d.applyOptionalPodConfig(pod, podArgs, tc.cfg)

			assert.False(t, podArgs.ReproMode)
			assert.Equal(t, tc.wantRateLimit, podArgs.AgentRateLimit)
			assert.Equal(t, tc.wantPaths, podArgs.AlwaysCapturePayloads)
		})
	}
}

func TestApplyOptionalPodConfig_ReproModeOnAtDaemonSet(t *testing.T) {
	tests := []struct {
		name      string
		cfg       containerConfig
		wantRepro bool
	}{
		{name: "pod does not set it", wantRepro: true},
		{name: "pod turns it off", cfg: containerConfig{disableReproMode: "true"}, wantRepro: false},
		{name: "pod keeps it on", cfg: containerConfig{disableReproMode: "false"}, wantRepro: true},
		{name: "invalid value keeps it on", cfg: containerConfig{disableReproMode: "maybe"}, wantRepro: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemonset{InsightsReproModeEnabled: true}
			pod := testPod("my-pod", "default")
			podArgs := NewPodArgs(pod.Name)

			d.applyOptionalPodConfig(pod, podArgs, tc.cfg)

			assert.Equal(t, tc.wantRepro, podArgs.ReproMode)
			assert.Equal(t, apispec.DefaultRateLimit, podArgs.AgentRateLimit)
		})
	}
}

func TestApplyDiscoveryModeConfig_PerPodDisableReproMode(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        50.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		disableReproMode: "true",
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.ReproMode)
	assert.Equal(t, 50.0, podArgs.AgentRateLimit)
}

func TestApplyDiscoveryModeConfig_PerPodAgentRateLimitOverride(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        50.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		agentRateLimit: "99.5",
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.Equal(t, 99.5, podArgs.AgentRateLimit)
}

func TestApplyDiscoveryModeConfig_AgentRateLimitFallbackToDefault(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        -1.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	err := d.applyDiscoveryModeConfig(pod, podArgs, containerConfig{})
	require.NoError(t, err)

	assert.Equal(t, apispec.DefaultRateLimit, podArgs.AgentRateLimit)
}

func TestApplyDiscoveryModeConfig_AgentRateLimitInvalidString(t *testing.T) {
	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        50.0,
		ClusterName:              "test-cluster",
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		agentRateLimit: "not-a-number",
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	// Invalid value is ignored; DaemonSet-level rate limit is used.
	assert.Equal(t, 50.0, podArgs.AgentRateLimit)
}

func TestApplyDiscoveryModeConfig_ExplicitIDs_PerPodOverrides(t *testing.T) {
	validUUID := "12345678-1234-1234-1234-123456789abc"

	d := &Daemonset{
		DiscoveryMode:            true,
		InsightsAPIKey:           "ds-api-key",
		InsightsReproModeEnabled: true,
		InsightsRateLimit:        50.0,
	}
	pod := testPod("my-pod", "default")
	podArgs := NewPodArgs(pod.Name)

	cfg := containerConfig{
		requiredContainerConfig: requiredContainerConfig{
			workspaceID: validUUID,
			systemEnv:   validUUID,
			apiKey:      "pod-api-key",
		},
		disableReproMode: "true",
		agentRateLimit:   "200.0",
	}
	err := d.applyDiscoveryModeConfig(pod, podArgs, cfg)
	require.NoError(t, err)

	assert.False(t, podArgs.DiscoveryMode)
	assert.False(t, podArgs.ReproMode)
	assert.Equal(t, 200.0, podArgs.AgentRateLimit)
}

// A pod carrying the agent sidecar is that sidecar's target, not this
// daemonset's, so it must not enter the coverage tracker at all -- not even as
// pod_discovered. Such a pod never reaches PodArgsByNameMap, so
// handlePodDeleteEvent cannot mark it terminal and EvictTerminalTargets can never
// reclaim it; observing it would burn a maxTargets slot for the life of the
// process. Running the daemonset alongside sidecar-injected deployments is
// supported (docs/discovery-mode.md), so this is a real configuration.
func TestHandlePodAddEventDoesNotTrackSidecarPods(t *testing.T) {
	d := &Daemonset{Coverage: NewCoverageTracker("agent-1", 10)}

	sidecarPod := coreV1.Pod{
		ObjectMeta: metaV1.ObjectMeta{Name: "already-instrumented", Namespace: "prod", UID: "uid-sidecar"},
		Spec: coreV1.PodSpec{
			Containers: []coreV1.Container{
				{Name: "app", Image: "example.com/app:1.0"},
				{Name: "postman-insights-agent", Image: agentImage},
			},
		},
	}

	d.handlePodAddEvent(sidecarPod)

	snapshot := d.Coverage.Snapshot()
	assert.Empty(t, snapshot.Targets, "sidecar-bearing pod entered the coverage tracker")
	assert.Zero(t, snapshot.TruncatedTargets)
}

// inspectPodForEnvVars sets podArgs.HostNetwork straight from the pod spec,
// unconditionally and before any CRI/Kube call that could fail first. It's
// the only signal the DaemonSet has for a pcap-only install, where no netns
// inode is ever read, so losing this wiring would silently let host-network
// pods through uncaptured.
func TestInspectPodForEnvVars_SetsHostNetworkFromPodSpec(t *testing.T) {
	for _, hostNetwork := range []bool{true, false} {
		t.Run(fmt.Sprintf("hostNetwork=%v", hostNetwork), func(t *testing.T) {
			d := &Daemonset{}
			podArgs := NewPodArgs("pod-1")
			pod := coreV1.Pod{Spec: coreV1.PodSpec{HostNetwork: hostNetwork}}

			// No container statuses, so this fails fast on "no running
			// containers" well before any real CRI/Kube client is needed --
			// irrelevant here, since HostNetwork is set before that point.
			_ = d.inspectPodForEnvVars(pod, podArgs)

			if podArgs.HostNetwork != hostNetwork {
				t.Fatalf("podArgs.HostNetwork = %v, want %v", podArgs.HostNetwork, hostNetwork)
			}
		})
	}
}
