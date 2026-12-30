// Package operator implements the talam-operator reconciliation loop
// described in docs/components/operator/README.ta. It is deliberately dumb:
// it reconciles TalamAgent into an agent Deployment/RBAC and watches
// agent health. It imports nothing from internal/agent, internal/server, or
// internal/server/llm — there is no code path here to mesh data or an LLM
// provider, which is the property ADR-0001 relies on, not just a convention.
package operator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/nirvanagit/talam/api/v1alpha1"
	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/version"
)

var gvrTalamAgent = schema.GroupVersionResource{
	Group: v1alpha1.GroupName, Version: "v1alpha1", Resource: "talamagents",
}

var gvrMCPServer = schema.GroupVersionResource{
	Group: v1alpha1.GroupName, Version: "v1alpha1", Resource: "mcpservers",
}

// Reconciler polls TalamAgent objects and drives cluster state to match
// them. Poll-based rather than an informer/controller-runtime manager to keep
// the operator's dependency footprint (and its blast radius) small — see the
// package doc.
type Reconciler struct {
	Dynamic   dynamic.Interface
	Core      kubernetes.Interface
	Namespace string // namespace the agent Deployment/RBAC objects are created in
	// AgentImage is what agents run without a spec.agentImage. The release's
	// install file sets it to that release's agent, by digest.
	AgentImage string
	Log        *slog.Logger
}

func (r *Reconciler) Run(ctx context.Context, interval time.Duration) {
	r.reconcileAll(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.reconcileAll(ctx)
		}
	}
}

func (r *Reconciler) reconcileAll(ctx context.Context) {
	list, err := r.Dynamic.Resource(gvrTalamAgent).List(ctx, metav1.ListOptions{})
	if err != nil {
		r.Log.Error("listing TalamAgent failed", "err", err)
		return
	}
	for i := range list.Items {
		if err := r.reconcileOne(ctx, &list.Items[i]); err != nil {
			r.Log.Error("reconcile failed", "talamagent", list.Items[i].GetName(), "err", err)
		}
	}
}

func (r *Reconciler) reconcileOne(ctx context.Context, ta *unstructured.Unstructured) error {
	name := ta.GetName()
	log := r.Log.With("talamagent", name)

	agentImage, _, _ := unstructured.NestedString(ta.Object, "spec", "agentImage")
	if agentImage == "" {
		agentImage = r.AgentImage
	}
	if agentImage == "" {
		// The agent built with this operator, by tag: an operator started
		// without -agent-image doesn't know its digest.
		agentImage = version.Image("talam-agent")
	}
	clusterName, _, _ := unstructured.NestedString(ta.Object, "spec", "clusterName")
	if clusterName == "" {
		clusterName = name
	}
	// Telltale (ADR-0010): where the agent dials, and the Secret holding its
	// token and the CA that signs the server's certificate. The operator
	// only references the Secret in the pod spec; it can't read Secrets.
	var tt telltaleSpec
	tt.address, _, _ = unstructured.NestedString(ta.Object, "spec", "telltale", "address")
	tt.credentialsSecret, _, _ = unstructured.NestedString(ta.Object, "spec", "telltale", "credentialsSecret")
	tt.serverName, _, _ = unstructured.NestedString(ta.Object, "spec", "telltale", "serverName")
	if tt.address == "" || tt.credentialsSecret == "" {
		err := fmt.Errorf("spec.telltale.address and spec.telltale.credentialsSecret are required: agents report over Telltale in releases after v0.1.0 (see https://nirvanagit.github.io/talam/docs/install/#upgrade-from-v010)")
		if serr := r.setStatusMessage(ctx, ta, err.Error()); serr != nil {
			log.Warn("status update failed", "err", serr)
		}
		// Leave any existing agent as it is rather than deploy one that
		// can't connect.
		return err
	}

	scans, err := scanArgs(ta)
	if err != nil {
		if serr := r.setStatusMessage(ctx, ta, err.Error()); serr != nil {
			log.Warn("status update failed", "err", serr)
		}
		return err // the agent would refuse it too, and not start
	}

	owner := ownerRef(ta)
	if err := r.ensureRBAC(ctx, name, owner); err != nil {
		return fmt.Errorf("rbac: %w", err)
	}
	credentials, err := r.mcpCredentials(ctx)
	if err != nil {
		return fmt.Errorf("listing MCPServers: %w", err)
	}
	dep, err := r.ensureDeployment(ctx, name, clusterName, agentImage, tt, slices.Concat(toolArgs(ta), telemetryArgs(ta), scans), credentials, owner)
	if err != nil {
		return fmt.Errorf("deployment: %w", err)
	}

	healthy := dep.Status.ReadyReplicas > 0 && dep.Status.ReadyReplicas == *dep.Spec.Replicas
	if err := r.updateStatus(ctx, ta, healthy); err != nil {
		log.Warn("status update failed", "err", err)
	}
	return nil
}

// resourceNames derives object names from the TalamAgent name so
// multiple TalamAgent objects (unusual, but not forbidden) don't collide.
func resourceNames(agentName string) (sa, role, binding, deployment string) {
	base := "talam-agent-" + agentName
	return base, base, base, base
}

// ignoredFields says which spec fields are set that never had an effect, or
// "". Older CRDs wrote a default into every object for three of them; those
// values aren't the owner's choice, so they aren't mentioned.
func ignoredFields(ta *unstructured.Unstructured) string {
	var set []string
	if _, found, _ := unstructured.NestedFieldNoCopy(ta.Object, "spec", "analyzers"); found {
		set = append(set, "spec.analyzers")
	}
	for _, f := range []struct{ name, old string }{{"meshBackend", "istio"}, {"scanInterval", "5m"}, {"upgradePolicy", "manual"}} {
		if v, _, _ := unstructured.NestedString(ta.Object, "spec", f.name); v != "" && v != f.old {
			set = append(set, "spec."+f.name)
		}
	}
	if len(set) == 0 {
		return ""
	}
	return "ignored, because it has no effect: " + strings.Join(set, ", ") + " (see https://nirvanagit.github.io/talam/docs/api/crds/#talamagent)"
}

// ownerRef makes the TalamAgent the owner of everything the operator
// creates for it. TalamAgent is cluster-scoped, so it can own both the
// cluster-scoped ClusterRole/ClusterRoleBinding and the namespaced objects,
// and deleting it (or its CRD) lets the garbage collector remove them all:
// no cluster-wide grant outlives the agent it was made for.
func ownerRef(ta *unstructured.Unstructured) []metav1.OwnerReference {
	controller := true
	return []metav1.OwnerReference{{
		APIVersion: ta.GetAPIVersion(),
		Kind:       ta.GetKind(),
		Name:       ta.GetName(),
		UID:        ta.GetUID(),
		Controller: &controller,
	}}
}

func (r *Reconciler) ensureRBAC(ctx context.Context, agentName string, owner []metav1.OwnerReference) error {
	saName, roleName, bindingName, _ := resourceNames(agentName)
	meta := func(name, ns string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{managedByLabel: managedByValue}, OwnerReferences: owner}
	}

	if err := r.ensureServiceAccount(ctx, &corev1.ServiceAccount{ObjectMeta: meta(saName, r.Namespace)}); err != nil {
		return err
	}

	// Read-only against every mesh resource, full stop (ADR-0007): the agent
	// never writes to Secret, RBAC objects, or Istio CRDs — remediation is
	// applied by an external system that claims it over the REST API, not by
	// talam. It writes only status: its own TalamAgent's, where it reports
	// the connection, and that of the MCPServers in its namespace. See docs/concepts/security-model.ta.
	role := &rbacv1.ClusterRole{
		ObjectMeta: meta(roleName, ""),
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"namespaces", "services", "pods", "nodes"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"networkpolicies"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"networking.istio.io"}, Resources: []string{"*"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"security.istio.io"}, Resources: []string{"*"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{v1alpha1.GroupName}, Resources: []string{"talamagents"}, ResourceNames: []string{agentName}, Verbs: []string{"get"}},
			{APIGroups: []string{v1alpha1.GroupName}, Resources: []string{"talamagents/status"}, ResourceNames: []string{agentName}, Verbs: []string{"patch"}},
		},
	}
	if err := r.applyClusterRole(ctx, role); err != nil {
		return err
	}

	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: meta(bindingName, ""),
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: roleName},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: saName, Namespace: r.Namespace}},
	}
	if err := r.ensureClusterRoleBinding(ctx, binding); err != nil {
		return err
	}
	return r.ensureMCPServerAccess(ctx, saName, owner)
}

// ensureMCPServerAccess lets the agent read the MCPServers in its own
// namespace and report on them there (ADR-0010).
func (r *Reconciler) ensureMCPServerAccess(ctx context.Context, name string, owner []metav1.OwnerReference) error {
	meta := metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: map[string]string{managedByLabel: managedByValue}, OwnerReferences: owner}
	role := &rbacv1.Role{ObjectMeta: meta, Rules: []rbacv1.PolicyRule{
		{APIGroups: []string{v1alpha1.GroupName}, Resources: []string{"mcpservers"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{v1alpha1.GroupName}, Resources: []string{"mcpservers/status"}, Verbs: []string{"patch"}},
	}}
	roles := r.Core.RbacV1().Roles(r.Namespace)
	have, err := roles.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = roles.Create(ctx, role, metav1.CreateOptions{})
	case err == nil && have.Labels[managedByLabel] != managedByValue:
		err = fmt.Errorf("Role %q exists but isn't labeled %s=%s — refusing to overwrite an object this operator didn't create", name, managedByLabel, managedByValue)
	case err == nil && !(equality.Semantic.DeepEqual(have.Rules, role.Rules) && equality.Semantic.DeepEqual(have.OwnerReferences, owner)):
		have.Rules, have.OwnerReferences = role.Rules, owner
		_, err = roles.Update(ctx, have, metav1.UpdateOptions{})
	}
	if err != nil {
		return err
	}
	binding := &rbacv1.RoleBinding{ObjectMeta: meta,
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: name},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: name, Namespace: r.Namespace}},
	}
	bindings := r.Core.RbacV1().RoleBindings(r.Namespace)
	bound, err := bindings.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = bindings.Create(ctx, binding, metav1.CreateOptions{})
	case err == nil && bound.Labels[managedByLabel] != managedByValue:
		err = fmt.Errorf("RoleBinding %q exists but isn't labeled %s=%s — refusing to overwrite an object this operator didn't create", name, managedByLabel, managedByValue)
	case err == nil && !(equality.Semantic.DeepEqual(bound.Subjects, binding.Subjects) && equality.Semantic.DeepEqual(bound.OwnerReferences, owner)):
		bound.Subjects, bound.OwnerReferences = binding.Subjects, owner
		_, err = bindings.Update(ctx, bound, metav1.UpdateOptions{})
	}
	return err
}

// toolArgs turns TalamAgent.spec.tools into agent flags. The agent takes
// them from its own command line, so nothing the server sends can change
// them, and a change restarts it.
func toolArgs(ta *unstructured.Unstructured) []string {
	if on, found, _ := unstructured.NestedBool(ta.Object, "spec", "tools", "enabled"); found && !on {
		return []string{"-tools=false"}
	}
	var args []string
	if ns, _, _ := unstructured.NestedStringSlice(ta.Object, "spec", "tools", "namespaces"); len(ns) > 0 {
		args = append(args, "-tools-namespaces="+strings.Join(ns, ","))
	}
	if on, _, _ := unstructured.NestedBool(ta.Object, "spec", "tools", "llmFollowUps"); on {
		args = append(args, "-tools-llm-follow-ups")
	}
	if n, _, _ := unstructured.NestedInt64(ta.Object, "spec", "tools", "callsPerMinute"); n > 0 {
		args = append(args, fmt.Sprintf("-tools-calls-per-minute=%d", n))
	}
	return args
}

// telemetryArgs turns TalamAgent.spec.telemetry into agent flags. Off unless
// the cluster's owner turns it on.
func telemetryArgs(ta *unstructured.Unstructured) []string {
	if on, _, _ := unstructured.NestedBool(ta.Object, "spec", "telemetry", "enabled"); on {
		return []string{"-telemetry"}
	}
	return nil
}

// scanArgs turns TalamAgent.spec.scan into agent flags; none without a
// schedule, so an agent from before the flags still starts.
func scanArgs(ta *unstructured.Unstructured) ([]string, error) {
	text, _, _ := unstructured.NestedString(ta.Object, "spec", "scan", "schedule")
	zone, _, _ := unstructured.NestedString(ta.Object, "spec", "scan", "timeZone")
	if text == "" {
		if zone != "" {
			return nil, errors.New("spec.scan.timeZone needs a spec.scan.schedule")
		}
		return nil, nil
	}
	if _, err := schedule.Parse(text, zone, schedule.MinScan); err != nil {
		return nil, fmt.Errorf("spec.scan: %w", err)
	}
	args := []string{"-scan-schedule=" + text}
	if zone != "" {
		args = append(args, "-schedule-time-zone="+zone)
	}
	return args, nil
}

var secretKey = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)

// mcpCredentials lists the Secret volume sources for MCPServers that need a
// token, each at <mcpserver>/token. Mounting them means neither the agent
// nor this operator needs permission to read Secrets. Only Secrets named for
// the purpose are mounted (v1alpha1.MCPSecretPrefix); the agent reports the
// others as unusable.
func (r *Reconciler) mcpCredentials(ctx context.Context) ([]corev1.VolumeProjection, error) {
	list, err := r.Dynamic.Resource(gvrMCPServer).Namespace(r.Namespace).List(ctx, metav1.ListOptions{})
	if apierrors.IsNotFound(err) { // the CRD isn't installed
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	optional := true // a missing Secret must not keep the agent from starting
	var out []corev1.VolumeProjection
	for i := range list.Items {
		o := &list.Items[i]
		name, _, _ := unstructured.NestedString(o.Object, "spec", "authSecretRef", "name")
		key, _, _ := unstructured.NestedString(o.Object, "spec", "authSecretRef", "key")
		if key == "" {
			key = "token"
		}
		if name == "" {
			continue
		}
		if !strings.HasPrefix(name, v1alpha1.MCPSecretPrefix) || len(validation.IsDNS1123Subdomain(name)) > 0 || !secretKey.MatchString(key) {
			r.Log.Warn("MCPServer's authSecretRef isn't mounted: the Secret's name must start with "+v1alpha1.MCPSecretPrefix+" and its key must be valid", "mcpserver", o.GetName())
			continue
		}
		out = append(out, corev1.VolumeProjection{Secret: &corev1.SecretProjection{
			LocalObjectReference: corev1.LocalObjectReference{Name: name},
			Items:                []corev1.KeyToPath{{Key: key, Path: o.GetName() + "/token"}},
			Optional:             &optional,
		}})
	}
	// A stable order, so the Deployment only changes when a source does.
	slices.SortFunc(out, func(a, b corev1.VolumeProjection) int {
		return strings.Compare(a.Secret.Items[0].Path, b.Secret.Items[0].Path)
	})
	return out, nil
}

// Objects from a release before the MeshDiagnostics to TalamAgent rename are
// owned by the MeshDiagnostics. These two take them over: otherwise deleting
// the old object would garbage-collect a running agent's identity.

func (r *Reconciler) ensureServiceAccount(ctx context.Context, sa *corev1.ServiceAccount) error {
	client := r.Core.CoreV1().ServiceAccounts(sa.Namespace)
	existing, err := client.Get(ctx, sa.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = client.Create(ctx, sa, metav1.CreateOptions{})
		return err
	}
	if err != nil || equality.Semantic.DeepEqual(existing.OwnerReferences, sa.OwnerReferences) {
		return err
	}
	if existing.Labels[managedByLabel] != managedByValue {
		return fmt.Errorf("ServiceAccount %q exists but isn't labeled %s=%s — refusing to take over an object this operator didn't create", sa.Name, managedByLabel, managedByValue)
	}
	existing.OwnerReferences = sa.OwnerReferences
	_, err = client.Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

func (r *Reconciler) ensureClusterRoleBinding(ctx context.Context, b *rbacv1.ClusterRoleBinding) error {
	client := r.Core.RbacV1().ClusterRoleBindings()
	existing, err := client.Get(ctx, b.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = client.Create(ctx, b, metav1.CreateOptions{})
		return err
	}
	if err != nil || equality.Semantic.DeepEqual(existing.OwnerReferences, b.OwnerReferences) {
		return err
	}
	if existing.Labels[managedByLabel] != managedByValue {
		return fmt.Errorf("ClusterRoleBinding %q exists but isn't labeled %s=%s — refusing to take over an object this operator didn't create", b.Name, managedByLabel, managedByValue)
	}
	existing.OwnerReferences = b.OwnerReferences
	existing.Subjects = b.Subjects
	_, err = client.Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

const (
	managedByLabel = "talam.dev/managed-by"
	managedByValue = "talam-operator"
)

// applyClusterRole creates or updates the given ClusterRole. It refuses to
// update an existing object that doesn't carry this operator's managed-by
// label — application-level defense in depth against the operator's own
// broad update permission on the ClusterRole resource type (RBAC can't scope
// "update" to objects it created, since child object names are derived from
// arbitrary TalamAgent names; see deploy/operator/rbac.yaml) ever
// clobbering an unrelated ClusterRole that happens to collide on name.
func (r *Reconciler) applyClusterRole(ctx context.Context, role *rbacv1.ClusterRole) error {
	existing, err := r.Core.RbacV1().ClusterRoles().Get(ctx, role.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err := r.Core.RbacV1().ClusterRoles().Create(ctx, role, metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if existing.Labels[managedByLabel] != managedByValue {
		return fmt.Errorf("ClusterRole %q exists but isn't labeled %s=%s — refusing to overwrite an object this operator didn't create", role.Name, managedByLabel, managedByValue)
	}
	existing.Rules = role.Rules
	existing.OwnerReferences = role.OwnerReferences
	_, err = r.Core.RbacV1().ClusterRoles().Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

type telltaleSpec struct {
	address, credentialsSecret, serverName string
}

// telltaleCredentialsPath is where the agent's credentials Secret is
// mounted (token, ca.crt). The kubelet updates the files when the Secret
// changes, and the agent reconnects with the new token.
const telltaleCredentialsPath = "/etc/talam/telltale"

// mcpCredentialsPath holds <mcpserver>/token for each MCPServer with a Secret.
const mcpCredentialsPath = "/etc/talam/mcp"

// nonRootUID is distroless's "nonroot" user, which the images run as.
const nonRootUID = 65532

func (r *Reconciler) ensureDeployment(ctx context.Context, agentName, clusterName, image string, tt telltaleSpec, tools []string, mcpCredentials []corev1.VolumeProjection, owner []metav1.OwnerReference) (*appsv1.Deployment, error) {
	saName, _, _, depName := resourceNames(agentName)
	replicas := int32(1)
	labels := map[string]string{"app": depName, "talam.dev/component": "agent"}
	args := []string{
		"-cluster=" + clusterName,
		"-talamagent=" + agentName,
		"-telltale-address=" + tt.address,
		"-telltale-credentials=" + telltaleCredentialsPath,
		"-mcp-namespace=" + r.Namespace,
		"-mcp-credentials=" + mcpCredentialsPath,
	}
	args = append(args, tools...)
	if tt.serverName != "" {
		args = append(args, "-telltale-server-name="+tt.serverName)
	}
	uid, secretMode := int64(nonRootUID), int32(0o440)
	noEscalation, readOnly, nonRoot := false, true, true

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: depName, Namespace: r.Namespace, Labels: labels, OwnerReferences: owner},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			// Recreate, not the default rolling update: a rollout must never
			// run two agents for one cluster, since each reports the full
			// state of the cluster and they would race each other.
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: saName,
					// fsGroup makes the 0440 credential files readable by the
					// non-root agent and nobody else in the pod.
					SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: &nonRoot, RunAsUser: &uid, FSGroup: &uid},
					Containers: []corev1.Container{{
						Name:  "talam-agent",
						Image: image,
						Args:  args,
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: &noEscalation,
							ReadOnlyRootFilesystem:   &readOnly,
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
						},
						VolumeMounts: []corev1.VolumeMount{{Name: "telltale-credentials", MountPath: telltaleCredentialsPath, ReadOnly: true}},
					}},
					Volumes: []corev1.Volume{{
						Name: "telltale-credentials",
						VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
							SecretName: tt.credentialsSecret, DefaultMode: &secretMode,
						}},
					}},
				},
			},
		},
	}

	if len(mcpCredentials) > 0 {
		pod := &dep.Spec.Template.Spec
		pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "mcp-credentials", VolumeSource: corev1.VolumeSource{
			Projected: &corev1.ProjectedVolumeSource{Sources: mcpCredentials, DefaultMode: &secretMode},
		}})
		pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts,
			corev1.VolumeMount{Name: "mcp-credentials", MountPath: mcpCredentialsPath, ReadOnly: true})
	}

	existing, err := r.Core.AppsV1().Deployments(r.Namespace).Get(ctx, depName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return r.Core.AppsV1().Deployments(r.Namespace).Create(ctx, dep, metav1.CreateOptions{})
	}
	if err != nil {
		return nil, err
	}
	existing.OwnerReferences = owner
	existing.Spec.Replicas = &replicas
	existing.Spec.Strategy = dep.Spec.Strategy
	existing.Spec.Template = dep.Spec.Template
	return r.Core.AppsV1().Deployments(r.Namespace).Update(ctx, existing, metav1.UpdateOptions{})
}

func (r *Reconciler) updateStatus(ctx context.Context, ta *unstructured.Unstructured, healthy bool) error {
	fresh, err := r.Dynamic.Resource(gvrTalamAgent).Get(ctx, ta.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if err := unstructured.SetNestedField(fresh.Object, healthy, "status", "agentHealthy"); err != nil {
		return err
	}
	unstructured.RemoveNestedField(fresh.Object, "status", "message")
	if msg := ignoredFields(fresh); msg != "" {
		if err := unstructured.SetNestedField(fresh.Object, msg, "status", "message"); err != nil {
			return err
		}
	}
	if !healthy {
		markConnectionUnknown(fresh)
	}
	_, err = r.Dynamic.Resource(gvrTalamAgent).UpdateStatus(ctx, fresh, metav1.UpdateOptions{})
	return err
}

// markConnectionUnknown replaces what the agent last said about its
// connection. Only a running agent updates that, so without one it would stay
// True forever. The agent writes it again once it runs.
func markConnectionUnknown(ta *unstructured.Unstructured) {
	conds, _, _ := unstructured.NestedSlice(ta.Object, "status", "conditions")
	for _, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Connected" && m["status"] != "Unknown" {
			m["status"], m["reason"], m["message"] = "Unknown", "AgentNotReady", "the agent isn't running or ready"
			m["lastTransitionTime"] = time.Now().UTC().Format(time.RFC3339)
			_ = unstructured.SetNestedSlice(ta.Object, conds, "status", "conditions")
		}
	}
}

// setStatusMessage reports why a TalamAgent can't be reconciled.
func (r *Reconciler) setStatusMessage(ctx context.Context, ta *unstructured.Unstructured, msg string) error {
	fresh, err := r.Dynamic.Resource(gvrTalamAgent).Get(ctx, ta.GetName(), metav1.GetOptions{})
	if err != nil {
		return err
	}
	if err := unstructured.SetNestedField(fresh.Object, msg, "status", "message"); err != nil {
		return err
	}
	_, err = r.Dynamic.Resource(gvrTalamAgent).UpdateStatus(ctx, fresh, metav1.UpdateOptions{})
	return err
}
