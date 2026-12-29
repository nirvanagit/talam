// MCPServer names an MCP server in the cluster whose listed tools talam-agent
// exposes to talam-server (ADR-0010).
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// AddMCPTypesToScheme registers MCPServer.
func AddMCPTypesToScheme(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion, &MCPServer{}, &MCPServerList{})
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)
	return nil
}

// MCPServerSpec is one MCP endpoint and what may be used of it. See
// docs/api/crds.md#mcpserver.
type MCPServerSpec struct {
	// Endpoint is the streamable-HTTP MCP endpoint URL.
	Endpoint string `json:"endpoint"`
	// Tools are the tools to expose, by name. Empty exposes nothing.
	Tools []string `json:"tools,omitempty"`
	// AllowUnscopedCalls accepts calls without a "namespace" argument, which
	// can't be held to the incident's namespaces.
	AllowUnscopedCalls bool `json:"allowUnscopedCalls,omitempty"`
	// AuthSecretRef names a Secret in the same namespace holding a bearer
	// token for Endpoint. Its name must start with MCPSecretPrefix.
	AuthSecretRef *SecretKeyRef `json:"authSecretRef,omitempty"`
}

// MCPServerStatus is written by talam-agent.
type MCPServerStatus struct {
	Ready          bool     `json:"ready"`
	Message        string   `json:"message,omitempty"`
	AvailableTools []string `json:"availableTools,omitempty"`
	ExposedTools   []string `json:"exposedTools,omitempty"`
	LastCheckedAt  string   `json:"lastCheckedAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type MCPServer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MCPServerSpec   `json:"spec,omitempty"`
	Status            MCPServerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type MCPServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MCPServer `json:"items"`
}

func (in *MCPServer) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(MCPServer)
	*out = *in
	out.ObjectMeta = *in.ObjectMeta.DeepCopy()
	if in.Spec.AuthSecretRef != nil {
		ref := *in.Spec.AuthSecretRef
		out.Spec.AuthSecretRef = &ref
	}
	out.Spec.Tools = append([]string(nil), in.Spec.Tools...)
	out.Status.ExposedTools = append([]string(nil), in.Status.ExposedTools...)
	out.Status.AvailableTools = append([]string(nil), in.Status.AvailableTools...)
	return out
}

func (in *MCPServerList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(MCPServerList)
	out.TypeMeta = in.TypeMeta
	out.ListMeta = *in.ListMeta.DeepCopy()
	out.Items = make([]MCPServer, len(in.Items))
	for i := range in.Items {
		out.Items[i] = *in.Items[i].DeepCopyObject().(*MCPServer)
	}
	return out
}
