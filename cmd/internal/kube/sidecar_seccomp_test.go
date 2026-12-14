package kube

import (
	"strings"
	"testing"

	v1 "k8s.io/api/core/v1"
)

// With HTTPS capture the sidecar runs under the runtime's default seccomp
// profile, in kube inject and in the Helm and Terraform fragments; without it
// the sidecar is unchanged.
func TestSidecarSeccompProfile(t *testing.T) {
	https := SidecarOpts{ProjectID: "svc_test", EnableHTTPSCapture: true}
	if sp := createPostmanSidecar(https).SecurityContext.SeccompProfile; sp == nil || sp.Type != v1.SeccompProfileTypeRuntimeDefault {
		t.Errorf("sidecar seccomp profile is %+v, want RuntimeDefault", sp)
	}
	if tf := string(createTerraformContainer(https).Bytes()); !strings.Contains(tf, `type = "RuntimeDefault"`) {
		t.Errorf("the Terraform fragment has no RuntimeDefault seccomp profile:\n%s", tf)
	}

	plain := SidecarOpts{ProjectID: "svc_test"}
	if sp := createPostmanSidecar(plain).SecurityContext.SeccompProfile; sp != nil {
		t.Errorf("without HTTPS capture the sidecar has seccomp profile %+v", sp)
	}
	if strings.Contains(string(createTerraformContainer(plain).Bytes()), "seccomp_profile") {
		t.Error("without HTTPS capture the Terraform fragment has a seccomp profile")
	}
}
