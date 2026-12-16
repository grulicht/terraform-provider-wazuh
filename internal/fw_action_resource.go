package internal

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// actionResource implements the resources that send a one-off request to
// Wazuh (restart, upgrade, reload, scan, ...): Create sends it and records
// the answer, every argument requires replacement (so changing one sends the
// request again), Read keeps the state and Delete only forgets it unless the
// spec says otherwise.
//
// T is the model; run fills its ID and computed attributes.
type actionResource[T any] struct {
	spec   actionSpec[T]
	client *APIClient
}

type actionSpec[T any] struct {
	// name is the type name without the "wazuh_" prefix.
	name        string
	description string
	attributes  map[string]schema.Attribute
	// wazuh4Only names what to use on Wazuh 5 when the API is gone there.
	wazuh4Only string
	// wazuh5Only marks an API added in Wazuh 5.0.
	wazuh5Only bool
	run        func(ctx context.Context, c *APIClient, m *T, diags *diag.Diagnostics)
	// read, when set, refreshes the state (it may call RemoveResource
	// through gone).
	read func(ctx context.Context, c *APIClient, m *T, gone func(), diags *diag.Diagnostics)
	// del, when set, undoes the action on destroy.
	del func(ctx context.Context, c *APIClient, m *T, diags *diag.Diagnostics)
	// importAttr, when set, makes the resource importable by ID; the ID is
	// also written to this attribute.
	importAttr string
}

var (
	_ resource.ResourceWithConfigure   = (*actionResource[struct{}])(nil)
	_ resource.ResourceWithImportState = (*actionResource[struct{}])(nil)
)

func (r *actionResource[T]) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.spec.name
}

func (r *actionResource[T]) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{Description: r.spec.description, Attributes: r.spec.attributes}
}

func (r *actionResource[T]) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *actionResource[T]) gate(ctx context.Context, diags *diag.Diagnostics) bool {
	typeName := "wazuh_" + r.spec.name
	if r.spec.wazuh4Only != "" {
		return requireWazuh4(ctx, r.client, typeName, r.spec.wazuh4Only, diags)
	}
	if r.spec.wazuh5Only {
		return requireWazuh5(ctx, r.client, typeName, diags)
	}
	return true
}

func (r *actionResource[T]) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m T
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !r.gate(ctx, &resp.Diagnostics) {
		return
	}
	r.spec.run(ctx, r.client, &m, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *actionResource[T]) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if r.spec.read == nil {
		return
	}
	var m T
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !r.gate(ctx, &resp.Diagnostics) {
		return
	}
	removed := false
	r.spec.read(ctx, r.client, &m, func() { removed = true }, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if removed {
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *actionResource[T]) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	noUpdate(ctx, req, resp)
}

func (r *actionResource[T]) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if r.spec.del == nil {
		return
	}
	var m T
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !r.gate(ctx, &resp.Diagnostics) {
		return
	}
	r.spec.del(ctx, r.client, &m, &resp.Diagnostics)
}

// importable reports whether the resource supports import (tools_schema.go).
func (r *actionResource[T]) importable() bool { return r.spec.importAttr != "" }

func (r *actionResource[T]) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.spec.importAttr == "" {
		resp.Diagnostics.AddError("Import not supported", "wazuh_"+r.spec.name+" records a one-off request and cannot be imported.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
	if r.spec.importAttr != "id" {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.spec.importAttr), req.ID)...)
	}
}

// actionResult holds the attributes resultAttributes declares (without
// error_code); models embed it.
type actionResult struct {
	Message       types.String `tfsdk:"message"`
	TotalAffected types.Int64  `tfsdk:"total_affected"`
	TotalFailed   types.Int64  `tfsdk:"total_failed"`
	Timestamp     types.String `tfsdk:"timestamp"`
}

// actionTriggers is the triggers argument of the action resources: any change
// of the map sends the action again (e.g. a restart after a configuration
// change: triggers = { config = sha1(...) }).
type actionTriggers struct {
	Triggers types.Map `tfsdk:"triggers"`
}

func triggersAttribute() schema.MapAttribute {
	return schema.MapAttribute{
		Optional:      true,
		ElementType:   types.StringType,
		Description:   "Arbitrary values; changing any of them sends the request again (for example the hash of a configuration the request applies).",
		PlanModifiers: []planmodifier.Map{mapplanmodifier.RequiresReplace()},
	}
}

// actionResultCode is actionResult with error_code.
type actionResultCode struct {
	actionResult
	ErrorCode types.Int64 `tfsdk:"error_code"`
}

// result gives the action of a resource the recorded answer.
func (a *actionResult) result() *actionResult { return a }

func (a *actionResult) record(message string, affected, failed int64) {
	a.Message = types.StringValue(message)
	a.TotalAffected = types.Int64Value(affected)
	a.TotalFailed = types.Int64Value(failed)
	a.Timestamp = types.StringValue(nowRFC3339())
}

func recordResult[R any](a *actionResult, out *wazuhResponse[R]) {
	a.record(out.Message, out.Data.TotalAffectedItems, out.Data.TotalFailedItems)
}

func recordResultCode[R any](a *actionResultCode, out *wazuhResponse[R]) {
	recordResult(&a.actionResult, out)
	a.ErrorCode = types.Int64Value(int64(out.Error))
}

// actionFailure turns an answer where every item failed into an error and an
// answer where some failed into a warning: the action did happen for the
// others, and recording it keeps Terraform from sending it again.
func actionFailure[R any](out *wazuhResponse[R], what string, diags *diag.Diagnostics) {
	err := out.failure()
	if err == nil {
		return
	}
	if out.Data.TotalAffectedItems == 0 {
		diags.AddError(what+" failed", err.Error())
		return
	}
	diags.AddWarning(what+" failed for some items", err.Error())
}
