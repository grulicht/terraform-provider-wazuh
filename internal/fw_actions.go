package internal

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/action"
	actionschema "github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// The actions (Terraform 1.14+): every one-off operation (restart, reload,
// upgrade, scan, ...) is also an action of the same name, the natural form
// for an operation that changes nothing Terraform keeps:
//
//	action "wazuh_node_restart" "apply" {
//	  config { nodes_list = ["node01"] }
//	}
//
// An action is derived from the action resource: its arguments are the
// resource's arguments (without triggers), its invoke runs the resource's
// request and reports the Wazuh answer as progress.

type specAction[T any] struct {
	spec   actionSpec[T]
	client *APIClient
}

var _ action.ActionWithConfigure = (*specAction[struct{}])(nil)

// asAction returns the action of an action resource without read or delete
// behaviour (those keep a server-side object and stay resources only).
func (r *actionResource[T]) asAction() (action.Action, bool) {
	if r.spec.read != nil || r.spec.del != nil {
		return nil, false
	}
	return &specAction[T]{spec: r.spec}, true
}

// frameworkActionsFromResources derives the actions from the registered
// action resources.
func frameworkActionsFromResources() []func() action.Action {
	var out []func() action.Action
	for _, newResource := range frameworkResources {
		if r, ok := newResource().(interface{ asAction() (action.Action, bool) }); ok {
			if _, ok := r.asAction(); ok {
				newResource := newResource
				out = append(out, func() action.Action {
					a, _ := newResource().(interface{ asAction() (action.Action, bool) }).asAction()
					return a
				})
			}
		}
	}
	return out
}

func (a *specAction[T]) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + a.spec.name
}

func (a *specAction[T]) Configure(_ context.Context, req action.ConfigureRequest, resp *action.ConfigureResponse) {
	a.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

// isArgument reports whether a resource attribute is an input of the action.
func isArgument(name string, at schema.Attribute) bool {
	if name == "id" || name == "triggers" {
		return false
	}
	return at.IsRequired() || at.IsOptional()
}

func (a *specAction[T]) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	attrs := map[string]actionschema.Attribute{}
	for name, ra := range a.spec.attributes {
		if !isArgument(name, ra) {
			continue
		}
		desc := ra.GetDescription()
		if def := compatDefaultOf(ra); def != nil {
			desc += fmt.Sprintf(" Defaults to `%s`.", def)
		}
		switch t := ra.(type) {
		case schema.StringAttribute:
			attrs[name] = actionschema.StringAttribute{Required: t.Required, Optional: !t.Required, Description: desc, Validators: t.Validators}
		case schema.BoolAttribute:
			attrs[name] = actionschema.BoolAttribute{Required: t.Required, Optional: !t.Required, Description: desc, Validators: t.Validators}
		case schema.Int64Attribute:
			attrs[name] = actionschema.Int64Attribute{Required: t.Required, Optional: !t.Required, Description: desc, Validators: t.Validators}
		case schema.ListAttribute:
			attrs[name] = actionschema.ListAttribute{ElementType: t.ElementType, Required: t.Required, Optional: !t.Required, Description: desc, Validators: t.Validators}
		case schema.MapAttribute:
			attrs[name] = actionschema.MapAttribute{ElementType: t.ElementType, Required: t.Required, Optional: !t.Required, Description: desc, Validators: t.Validators}
		default:
			resp.Diagnostics.AddError("Invalid action schema", fmt.Sprintf("%s: unsupported attribute type %T", name, ra))
		}
	}
	desc := a.spec.description + " This action runs the request each time it is invoked."
	resp.Schema = actionschema.Schema{Description: desc, Attributes: attrs}
}

// compatDefaultOf returns the default a compatDefault plan modifier plans.
func compatDefaultOf(ra schema.Attribute) attr.Value {
	var mods []any
	switch t := ra.(type) {
	case schema.StringAttribute:
		for _, m := range t.PlanModifiers {
			mods = append(mods, m)
		}
	case schema.BoolAttribute:
		for _, m := range t.PlanModifiers {
			mods = append(mods, m)
		}
	}
	for _, m := range mods {
		if d, ok := m.(compatDefault); ok {
			return d.def
		}
	}
	return nil
}

var _ planmodifier.String = compatDefault{}

func (a *specAction[T]) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	if a.client == nil {
		resp.Diagnostics.AddError("Provider not configured", "The Wazuh provider was not configured before the action was invoked.")
		return
	}
	m, diags := a.model(ctx, req.Config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	typeName := "wazuh_" + a.spec.name
	if a.spec.wazuh4Only != "" && !requireWazuh4(ctx, a.client, typeName, a.spec.wazuh4Only, &resp.Diagnostics) {
		return
	}
	if a.spec.wazuh5Only && !requireWazuh5(ctx, a.client, typeName, &resp.Diagnostics) {
		return
	}
	a.spec.run(ctx, a.client, m, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || resp.SendProgress == nil {
		return
	}
	if msg := resultMessage(m); msg != "" {
		resp.SendProgress(action.InvokeProgressEvent{Message: msg})
	}
}

// model decodes the action configuration into the resource model: the
// configured arguments, the defaults of the others and null for the
// computed attributes run fills in.
func (a *specAction[T]) model(ctx context.Context, config tfsdk.Config) (*T, diag.Diagnostics) {
	var diags diag.Diagnostics
	rs := schema.Schema{Attributes: a.spec.attributes}
	objType, ok := rs.Type().TerraformType(ctx).(tftypes.Object)
	if !ok {
		diags.AddError("Invalid resource schema", "the schema of the resource is not an object")
		return nil, diags
	}
	var configured map[string]tftypes.Value
	if err := config.Raw.As(&configured); err != nil {
		diags.AddError("Invalid action configuration", err.Error())
		return nil, diags
	}
	vals := map[string]tftypes.Value{}
	for name, t := range objType.AttributeTypes {
		vals[name] = tftypes.NewValue(t, nil)
		if v, ok := configured[name]; ok && !v.IsNull() {
			vals[name] = v
			continue
		}
		if def := compatDefaultOf(rs.Attributes[name]); def != nil {
			tv, err := def.ToTerraformValue(ctx)
			if err != nil {
				diags.AddError("Invalid default", err.Error())
				return nil, diags
			}
			vals[name] = tv
		}
	}
	plan := tfsdk.Plan{Schema: rs, Raw: tftypes.NewValue(objType, vals)}
	var m T
	diags.Append(plan.Get(ctx, &m)...)
	return &m, diags
}

// resultMessage summarizes the Wazuh answer recorded in the model.
func resultMessage(m any) string {
	r, ok := m.(interface{ result() *actionResult })
	if !ok {
		return ""
	}
	a := r.result()
	return fmt.Sprintf("%s (%d succeeded, %d failed)", a.Message.ValueString(), a.TotalAffected.ValueInt64(), a.TotalFailed.ValueInt64())
}
