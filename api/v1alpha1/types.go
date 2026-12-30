// Package v1alpha1 contains the talam.dev/v1alpha1 API: TalamAgent
// (owned by the operator, docs/components/operator/README.md) and
// ModelBinding (watched by the server, docs/components/server/README.md) —
// the Kubernetes-native way to declare which LLM the fleet uses, instead of
// only an environment variable.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const GroupName = "talam.dev"

var SchemeGroupVersion = schema.GroupVersion{Group: GroupName, Version: "v1alpha1"}

// MCPSecretPrefix starts the name of every Secret an MCPServer may use. The
// agent's namespace can hold other Secrets (cluster tokens, TLS keys), and
// the operator mounts whichever one an MCPServer names, so without a naming
// rule anyone who can create an MCPServer could have any of them sent to an
// endpoint they choose.
const MCPSecretPrefix = "talam-mcp-"

func Resource(resource string) schema.GroupResource {
	return SchemeGroupVersion.WithResource(resource).GroupResource()
}

// AddToScheme registers these types with a runtime.Scheme.
func AddToScheme(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion,
		&TalamAgent{}, &TalamAgentList{},
		&ModelBinding{}, &ModelBindingList{},
	)
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)
	return nil
}

// --- TalamAgent -------------------------------------------------------

// TalamAgentSpec configures the operator-managed agent for one cluster.
// See docs/api/crds.md#talamagent.
type TalamAgentSpec struct {
	// Telltale is how the agent reports to talam-server (ADR-0010).
	Telltale    TelltaleSpec `json:"telltale"`
	MeshBackend string       `json:"meshBackend"`
	// ScanInterval has never had an effect.
	//
	// Deprecated: use Scan.
	ScanInterval  metav1.Duration   `json:"scanInterval,omitempty"`
	Scan          ScanSpec          `json:"scan,omitempty"`
	Analyzers     AnalyzerSelection `json:"analyzers,omitempty"`
	UpgradePolicy string            `json:"upgradePolicy,omitempty"` // manual | auto-patch | auto-minor
	AgentImage    string            `json:"agentImage,omitempty"`
	Tools         ToolsSpec         `json:"tools,omitempty"`
}

// ScanSpec is when the agent scans (ADR-0019).
type ScanSpec struct {
	// Schedule is an interval ("10m") or a cron expression ("0 6 * * 1-5").
	// Empty means every 30 seconds.
	Schedule string `json:"schedule,omitempty"`
	// TimeZone is a cron expression's, such as "Europe/Berlin"; default UTC.
	TimeZone string `json:"timeZone,omitempty"`
}

// ToolsSpec is what the cluster's owner lets talam-server look at through
// the agent's read-only tools (ADR-0010). The agent enforces it.
type ToolsSpec struct {
	// Enabled turns the tools off when false; the default is on.
	Enabled *bool `json:"enabled,omitempty"`
	// Namespaces the tools may look in. Empty means every namespace the
	// agent's own findings are about.
	Namespaces []string `json:"namespaces,omitempty"`
	// LLMFollowUps lets the server's LLM choose up to 3 calls per incident.
	LLMFollowUps bool `json:"llmFollowUps,omitempty"`
	// CallsPerMinute is the budget for all calls; the default is 60.
	CallsPerMinute int32 `json:"callsPerMinute,omitempty"`
}

// TelltaleSpec configures the agent's authenticated connection to the
// server. See docs/api/crds.md#talamagent.
type TelltaleSpec struct {
	// Address is the server's Telltale host:port.
	Address string `json:"address"`
	// CredentialsSecret names a Secret in the agent's namespace with keys
	// "token" (this cluster's bearer token) and "ca.crt" (the CA bundle
	// that signs the server's certificate).
	CredentialsSecret string `json:"credentialsSecret"`
	// ServerName overrides the name verified on the server's certificate.
	ServerName string `json:"serverName,omitempty"`
}

type AnalyzerSelection struct {
	Enabled  []string `json:"enabled,omitempty"`
	Disabled []string `json:"disabled,omitempty"`
}

// TalamAgentStatus reflects what the operator has observed.
type TalamAgentStatus struct {
	AgentHealthy       bool   `json:"agentHealthy"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Message            string `json:"message,omitempty"`
	// Conditions are written by the agent: Connected, Superseded and
	// ReportsAccepted describe its Telltale connection (ADR-0010).
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type TalamAgent struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              TalamAgentSpec   `json:"spec,omitempty"`
	Status            TalamAgentStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type TalamAgentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TalamAgent `json:"items"`
}

func (in *TalamAgent) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(TalamAgent)
	*out = *in
	out.ObjectMeta = *in.ObjectMeta.DeepCopy()
	out.Spec.Analyzers.Enabled = append([]string(nil), in.Spec.Analyzers.Enabled...)
	out.Spec.Analyzers.Disabled = append([]string(nil), in.Spec.Analyzers.Disabled...)
	out.Spec.Tools.Namespaces = append([]string(nil), in.Spec.Tools.Namespaces...)
	if in.Spec.Tools.Enabled != nil {
		enabled := *in.Spec.Tools.Enabled
		out.Spec.Tools.Enabled = &enabled
	}
	out.Status.Conditions = append([]metav1.Condition(nil), in.Status.Conditions...)
	return out
}

func (in *TalamAgentList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(TalamAgentList)
	out.TypeMeta = in.TypeMeta
	out.ListMeta = *in.ListMeta.DeepCopy()
	out.Items = make([]TalamAgent, len(in.Items))
	for i := range in.Items {
		out.Items[i] = *in.Items[i].DeepCopyObject().(*TalamAgent)
	}
	return out
}

// --- ModelBinding ------------------------------------------------------------

// ModelBindingSpec declares which LLM backs talam-server's gateway. This is
// the Kubernetes-native alternative to setting TALAM_LLM_MODEL by hand: point
// talam-server at a ModelBinding, and changing this object live-switches the
// model the fleet uses.
type ModelBindingSpec struct {
	// Provider selects the wire protocol: "anthropic" (default, api.anthropic.com),
	// "openai-compatible" (any OpenAI-chat-completions-shaped endpoint, e.g. a
	// self-hosted model for air-gapped clusters — see docs/components/server/README.md),
	// or "claude-cli" (shells out to a local `claude` binary; local-dev only).
	Provider string `json:"provider"`

	// Model is the model identifier passed to the provider, e.g. "claude-sonnet-5".
	Model string `json:"model,omitempty"`

	// BaseURL overrides the provider's default endpoint. Required for
	// openai-compatible; ignored for claude-cli.
	BaseURL string `json:"baseURL,omitempty"`

	// CallsPerDay is the most LLM calls in a calendar day (ADR-0019). Unset
	// means the server's -llm-calls-per-day; 0 makes none.
	CallsPerDay *int64 `json:"callsPerDay,omitempty"`

	// Schedule is a cron expression for when new incidents are explained;
	// empty means at once. TimeZone is its time zone, and that of the day
	// CallsPerDay counts; default UTC.
	Schedule string `json:"schedule,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`

	// APIKeySecretRef points at a Secret in the same namespace holding the
	// provider credential. Ignored for claude-cli.
	APIKeySecretRef *SecretKeyRef `json:"apiKeySecretRef,omitempty"`
}

type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// ModelBindingStatus reflects the last time the server successfully resolved
// and used this binding.
type ModelBindingStatus struct {
	Ready          bool   `json:"ready"`
	Message        string `json:"message,omitempty"`
	LastVerifiedAt string `json:"lastVerifiedAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type ModelBinding struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ModelBindingSpec   `json:"spec,omitempty"`
	Status            ModelBindingStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type ModelBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ModelBinding `json:"items"`
}

func (in *ModelBinding) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(ModelBinding)
	*out = *in
	out.ObjectMeta = *in.ObjectMeta.DeepCopy()
	if in.Spec.CallsPerDay != nil {
		n := *in.Spec.CallsPerDay
		out.Spec.CallsPerDay = &n
	}
	if in.Spec.APIKeySecretRef != nil {
		ref := *in.Spec.APIKeySecretRef
		out.Spec.APIKeySecretRef = &ref
	}
	return out
}

func (in *ModelBindingList) DeepCopyObject() runtime.Object {
	if in == nil {
		return nil
	}
	out := new(ModelBindingList)
	out.TypeMeta = in.TypeMeta
	out.ListMeta = *in.ListMeta.DeepCopy()
	out.Items = make([]ModelBinding, len(in.Items))
	for i := range in.Items {
		out.Items[i] = *in.Items[i].DeepCopyObject().(*ModelBinding)
	}
	return out
}
