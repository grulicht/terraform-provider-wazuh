package internal

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/list"
	listschema "github.com/hashicorp/terraform-plugin-framework/list/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/identityschema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Resource identity (Terraform 1.12+) and list resources (terraform query,
// Terraform 1.14+) of the objects Wazuh identifies by an ID: agents, groups,
// users, roles, policies and security rules. The identity is the id
// attribute (the import ID).
//
// withIdentity wraps a resource: it declares the identity, records it after
// Create, Read and Update, and imports by ID or by identity. State written by
// v1.0.0 gets its identity on the next refresh, without a plan change.

type identityResource struct {
	resource.Resource
}

var (
	_ resource.ResourceWithIdentity    = (*identityResource)(nil)
	_ resource.ResourceWithConfigure   = (*identityResource)(nil)
	_ resource.ResourceWithImportState = (*identityResource)(nil)
)

func withIdentity(newResource func() resource.Resource) func() resource.Resource {
	return func() resource.Resource { return &identityResource{Resource: newResource()} }
}

func (r *identityResource) IdentitySchema(_ context.Context, _ resource.IdentitySchemaRequest, resp *resource.IdentitySchemaResponse) {
	resp.IdentitySchema = identityschema.Schema{
		Attributes: map[string]identityschema.Attribute{
			"id": identityschema.StringAttribute{
				RequiredForImport: true,
				Description:       "Wazuh identifier of the object: the resource's id attribute and import ID.",
			},
		},
	}
}

func (r *identityResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if c, ok := r.Resource.(resource.ResourceWithConfigure); ok {
		c.Configure(ctx, req, resp)
	}
}

func (r *identityResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.Resource.Create(ctx, req, resp)
	setIDIdentity(ctx, resp.State, resp.Identity, &resp.Diagnostics)
}

func (r *identityResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.Resource.Read(ctx, req, resp)
	setIDIdentity(ctx, resp.State, resp.Identity, &resp.Diagnostics)
}

func (r *identityResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.Resource.Update(ctx, req, resp)
	setIDIdentity(ctx, resp.State, resp.Identity, &resp.Diagnostics)
}

// ImportState takes the ID from the import ID or from the identity and
// imports with the wrapped resource.
func (r *identityResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID == "" && req.Identity != nil {
		var id types.String
		resp.Diagnostics.Append(req.Identity.GetAttribute(ctx, path.Root("id"), &id)...)
		if resp.Diagnostics.HasError() {
			return
		}
		req.ID = id.ValueString()
	}
	if req.ID == "" {
		resp.Diagnostics.AddError("Missing import ID", "Import with an ID or with an identity that sets id.")
		return
	}
	r.Resource.(resource.ResourceWithImportState).ImportState(ctx, req, resp)
	if resp.Identity != nil && !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.Identity.SetAttribute(ctx, path.Root("id"), req.ID)...)
	}
}

func setIDIdentity(ctx context.Context, st tfsdk.State, identity *tfsdk.ResourceIdentity, diags *diag.Diagnostics) {
	if identity == nil || st.Raw.IsNull() || diags.HasError() {
		return
	}
	var id types.String
	diags.Append(st.GetAttribute(ctx, path.Root("id"), &id)...)
	if id.IsNull() || id.IsUnknown() || id.ValueString() == "" {
		return
	}
	diags.Append(identity.SetAttribute(ctx, path.Root("id"), id)...)
}

// --- list resources ----------------------------------------------------------

type listItem struct {
	id, name string
}

type idListResource struct {
	name        string
	description string
	newResource func() resource.Resource
	filters     map[string]listschema.Attribute
	items       func(ctx context.Context, c *APIClient, config tfsdk.Config, diags *diag.Diagnostics) []listItem
	client      *APIClient
}

var (
	_ list.ListResource              = (*idListResource)(nil)
	_ list.ListResourceWithConfigure = (*idListResource)(nil)
)

func (r *idListResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.name
}

func (r *idListResource) ListResourceConfigSchema(_ context.Context, _ list.ListResourceSchemaRequest, resp *list.ListResourceSchemaResponse) {
	resp.Schema = listschema.Schema{Description: r.description, Attributes: r.filters}
}

func (r *idListResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configuredClient(req.ProviderData, &resp.Diagnostics)
}

func (r *idListResource) List(ctx context.Context, req list.ListRequest, stream *list.ListResultsStream) {
	var diags diag.Diagnostics
	if r.client == nil {
		diags.AddError("Provider not configured", "The list resource needs a configured wazuh provider.")
		stream.Results = list.ListResultsStreamDiagnostics(diags)
		return
	}
	items := r.items(ctx, r.client, req.Config, &diags)
	if diags.HasError() {
		stream.Results = list.ListResultsStreamDiagnostics(diags)
		return
	}
	var res resource.Resource
	if req.IncludeResource {
		res = r.newResource()
		if c, ok := res.(resource.ResourceWithConfigure); ok {
			var cresp resource.ConfigureResponse
			c.Configure(ctx, resource.ConfigureRequest{ProviderData: r.client}, &cresp)
			if cresp.Diagnostics.HasError() {
				stream.Results = list.ListResultsStreamDiagnostics(cresp.Diagnostics)
				return
			}
		}
	}
	stream.Results = func(push func(list.ListResult) bool) {
		for _, item := range items {
			result := req.NewListResult(ctx)
			result.DisplayName = item.name
			result.Diagnostics.Append(result.Identity.SetAttribute(ctx, path.Root("id"), item.id)...)
			if res != nil && !result.Diagnostics.HasError() && !readListItem(ctx, res, item, &result) {
				continue // gone between the listing and the read
			}
			if !push(result) {
				return
			}
		}
	}
}

// readListItem fills the resource of a list result by importing and reading
// the object, as terraform import would.
func readListItem(ctx context.Context, res resource.Resource, item listItem, result *list.ListResult) bool {
	st := tfsdk.State{Schema: result.Resource.Schema, Raw: result.Resource.Raw}
	importResp := resource.ImportStateResponse{State: st, Identity: result.Identity}
	res.(resource.ResourceWithImportState).ImportState(ctx, resource.ImportStateRequest{ID: item.id}, &importResp)
	result.Diagnostics.Append(importResp.Diagnostics...)
	if result.Diagnostics.HasError() {
		return true
	}
	readResp := resource.ReadResponse{State: importResp.State, Identity: result.Identity}
	res.Read(ctx, resource.ReadRequest{State: importResp.State, Identity: result.Identity}, &readResp)
	result.Diagnostics.Append(readResp.Diagnostics...)
	if result.Diagnostics.HasError() {
		return true
	}
	if readResp.State.Raw.IsNull() {
		return false
	}
	result.Resource.Raw = readResp.State.Raw
	return true
}

func listFilter(ctx context.Context, config tfsdk.Config, name string, diags *diag.Diagnostics) string {
	var v types.String
	diags.Append(config.GetAttribute(ctx, path.Root(name), &v)...)
	return v.ValueString()
}

func searchFilter(what string) map[string]listschema.Attribute {
	return map[string]listschema.Attribute{
		"search": listschema.StringAttribute{Optional: true, Description: fmt.Sprintf("Only list the %s with a field containing this text.", what)},
	}
}

func securityList(name, collection, what string, newResource func() resource.Resource) func() list.ListResource {
	return func() list.ListResource {
		return &idListResource{
			name:        name,
			description: fmt.Sprintf("Lists the RBAC %s of the Wazuh API (GET /security/%s), e.g. to import the ones Terraform does not manage yet.", what, collection),
			newResource: newResource,
			filters:     searchFilter(what),
			items: func(ctx context.Context, c *APIClient, config tfsdk.Config, diags *diag.Diagnostics) []listItem {
				items, err := listAll[wazuhSecurityItem](ctx, c, "/security/"+collection, values("search", listFilter(ctx, config, "search", diags)))
				if err != nil {
					diags.AddError("Unable to list the "+what, err.Error())
					return nil
				}
				out := make([]listItem, 0, len(items))
				for _, it := range items {
					name := it.Name
					if name == "" {
						name = it.Username
					}
					out = append(out, listItem{id: it.ID.String(), name: name})
				}
				return out
			},
		}
	}
}

var frameworkListResources = []func() list.ListResource{
	func() list.ListResource {
		return &idListResource{
			name:        "agent",
			description: "Lists the agents (GET /agents), e.g. to import the ones Terraform does not manage yet.",
			newResource: withIdentity(newAgentResource),
			filters: map[string]listschema.Attribute{
				"status": listschema.StringAttribute{Optional: true, Description: "Only agents with this status (active, pending, never_connected, disconnected)."},
				"group":  listschema.StringAttribute{Optional: true, Description: "Only agents of this group."},
				"q":      listschema.StringAttribute{Optional: true, Description: "Wazuh query language filter (e.g. \"os.platform=ubuntu\")."},
			},
			items: func(ctx context.Context, c *APIClient, config tfsdk.Config, diags *diag.Diagnostics) []listItem {
				q := values("status", listFilter(ctx, config, "status", diags), "group", listFilter(ctx, config, "group", diags), "q", listFilter(ctx, config, "q", diags))
				agents, err := listAll[wazuhAgent](ctx, c, "/agents", q)
				if err != nil && !isAPINotFound(err) {
					diags.AddError("Unable to list the agents", err.Error())
					return nil
				}
				out := make([]listItem, 0, len(agents))
				for _, a := range agents {
					if a.ID == "000" {
						continue // the 4.x manager itself
					}
					out = append(out, listItem{id: a.ID, name: a.Name})
				}
				return out
			},
		}
	},
	func() list.ListResource {
		return &idListResource{
			name:        "group",
			description: "Lists the agent groups (GET /groups), e.g. to import the ones Terraform does not manage yet.",
			newResource: withIdentity(newGroupResource),
			filters:     searchFilter("groups"),
			items: func(ctx context.Context, c *APIClient, config tfsdk.Config, diags *diag.Diagnostics) []listItem {
				groups, err := listAll[struct {
					Name string `json:"name"`
				}](ctx, c, "/groups", values("search", listFilter(ctx, config, "search", diags)))
				if err != nil {
					diags.AddError("Unable to list the groups", err.Error())
					return nil
				}
				out := make([]listItem, 0, len(groups))
				for _, g := range groups {
					out = append(out, listItem{id: g.Name, name: g.Name})
				}
				return out
			},
		}
	},
	securityList("user", "users", "users", withIdentity(newUserResource)),
	securityList("role", "roles", "roles", withIdentity(newRoleResource)),
	securityList("policy", "policies", "policies", withIdentity(newPolicyResource)),
	securityList("security_rule", "rules", "security rules", withIdentity(newSecurityRuleResource)),
}
