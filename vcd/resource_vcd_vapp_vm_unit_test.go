//go:build unit || ALL

package vcd

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/go-cty/cty/msgpack"
	"github.com/hashicorp/terraform-plugin-go/tfprotov5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// Test_powerOnAfterFailedUpdate checks when a VM that an update powered off is powered on again after the
// update failed, and that the diagnostics of the update are kept
func Test_powerOnAfterFailedUpdate(t *testing.T) {
	updateErr := diag.Errorf("error changing VM spec section: invalid hardware version")
	tests := []struct {
		name             string
		powerOnRequested bool
		status           string
		statusErr        error
		powerOnErr       error

		wantPowerOn bool
		want        diag.Diagnostics
	}{
		{
			name:             "powered off VM is powered on",
			powerOnRequested: true,
			status:           "POWERED_OFF",
			wantPowerOn:      true,
			want:             updateErr,
		},
		{
			name:             "power_on false leaves the VM off",
			powerOnRequested: false,
			status:           "POWERED_OFF",
			want:             updateErr,
		},
		{
			name:             "running VM is left alone",
			powerOnRequested: true,
			status:           "POWERED_ON",
			want:             updateErr,
		},
		{
			name:             "failed power on adds an error",
			powerOnRequested: true,
			status:           "POWERED_OFF",
			powerOnErr:       fmt.Errorf("HTTP 503"),
			wantPowerOn:      true,
			want: append(diag.Diagnostics{}, append(updateErr,
				diag.Errorf("VM test-vm was powered off for this update and could not be powered on again: HTTP 503")...)...),
		},
		{
			name:             "failed status check adds an error",
			powerOnRequested: true,
			statusErr:        fmt.Errorf("HTTP 503"),
			want: append(diag.Diagnostics{}, append(updateErr,
				diag.Errorf("VM test-vm was powered off for this update and could not be powered on again: HTTP 503")...)...),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			poweredOn := false
			getStatus := func() (string, error) {
				return tt.status, tt.statusErr
			}
			powerOn := func() error {
				poweredOn = true
				return tt.powerOnErr
			}

			got := powerOnAfterFailedUpdate("test-vm", tt.powerOnRequested, getStatus, powerOn, append(diag.Diagnostics{}, updateErr...))

			if poweredOn != tt.wantPowerOn {
				t.Errorf("powered on = %v, want %v", poweredOn, tt.wantPowerOn)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("diagnostics = %v, want %v", got, tt.want)
			}
		})
	}
}

// Test_setVmDefaultsMissingFromState checks that a VM whose state was written by a provider version
// without 'power_cycle_on_placement_policy_change' gets the same value for it in the plan and in the
// final plan during apply, once its state was read.
//
// The plan of such a VM sets the field to false when the plan has a value that is unknown until
// apply. When that value turns out to be unchanged, the SDK considers the final plan equivalent to
// the state and returns the state, where the field has no value. Terraform then fails with "Provider
// produced inconsistent final plan".
func Test_setVmDefaultsMissingFromState(t *testing.T) {
	resource := resourceVcdVAppVm()
	server := schema.NewGRPCProviderServer(&schema.Provider{
		ResourcesMap: map[string]*schema.Resource{"vcd_vapp_vm": resource},
	})
	ty := resource.CoreConfigSchema().ImpliedType()

	config := vmConfigValue(t, resource, map[string]cty.Value{
		"name":        cty.StringVal("web-1"),
		"vapp_name":   cty.StringVal("web"),
		"description": cty.StringVal("web server"),
	})

	// The state of a VM created by an earlier provider version: everything the creation planned, with
	// empty collections where VCD returned nothing, but no value for the new field
	created := planVmChange(t, server, resource, cty.NullVal(ty), config)
	stateAttrs := cty.UnknownAsNull(created).AsValueMap()
	for name, value := range stateAttrs {
		valueType := value.Type()
		switch {
		case !value.IsNull():
		case valueType.IsListType():
			stateAttrs[name] = cty.ListValEmpty(valueType.ElementType())
		case valueType.IsSetType():
			stateAttrs[name] = cty.SetValEmpty(valueType.ElementType())
		case valueType.IsMapType():
			stateAttrs[name] = cty.MapValEmpty(valueType.ElementType())
		}
	}
	stateAttrs["id"] = cty.StringVal("urn:vcloud:vm:1")
	stateAttrs["power_cycle_on_placement_policy_change"] = cty.NullVal(cty.Bool)
	state := cty.ObjectVal(stateAttrs)

	// The plan when the description comes from a resource that is changed in the same apply, and the
	// final plan during apply, when it turns out to be unchanged
	configAttrs := config.AsValueMap()
	configAttrs["description"] = cty.UnknownVal(cty.String)
	configWithUnknown := cty.ObjectVal(configAttrs)
	powerCycleInPlans := func(state cty.Value) (cty.Value, cty.Value) {
		plan := planVmChange(t, server, resource, state, configWithUnknown)
		finalPlan := planVmChange(t, server, resource, state, config)
		return plan.GetAttr("power_cycle_on_placement_policy_change"), finalPlan.GetAttr("power_cycle_on_placement_policy_change")
	}

	// Without a read, the plans disagree. If this fails, the SDK no longer drops the change and the
	// test no longer shows the problem that setVmDefaultsMissingFromState solves.
	inPlan, inFinalPlan := powerCycleInPlans(state)
	if inPlan.RawEquals(inFinalPlan) {
		t.Fatalf("expected the plans of the state without a value to disagree, both have %#v", inPlan)
	}

	instanceState, err := resource.ShimInstanceStateFromValue(state)
	if err != nil {
		t.Fatalf("error converting state: %s", err)
	}
	d := resource.Data(instanceState)
	setVmDefaultsMissingFromState(d)
	readState, err := d.State().AttrsAsObjectValue(ty)
	if err != nil {
		t.Fatalf("error converting state after read: %s", err)
	}

	if got := readState.GetAttr("power_cycle_on_placement_policy_change"); !got.RawEquals(cty.False) {
		t.Errorf("value after read = %#v, want false", got)
	}
	inPlan, inFinalPlan = powerCycleInPlans(readState)
	if !inPlan.RawEquals(cty.False) || !inFinalPlan.RawEquals(cty.False) {
		t.Errorf("value in plan = %#v and in final plan = %#v, want false in both", inPlan, inFinalPlan)
	}

	// A value that is set is kept
	stateAttrs["power_cycle_on_placement_policy_change"] = cty.True
	instanceState, err = resource.ShimInstanceStateFromValue(cty.ObjectVal(stateAttrs))
	if err != nil {
		t.Fatalf("error converting state: %s", err)
	}
	d = resource.Data(instanceState)
	setVmDefaultsMissingFromState(d)
	if !d.Get("power_cycle_on_placement_policy_change").(bool) {
		t.Errorf("value true was not kept by the read")
	}
}

// vmConfigValue returns the configuration of a VM resource with the given attributes, and all others null
func vmConfigValue(t *testing.T, resource *schema.Resource, attrs map[string]cty.Value) cty.Value {
	t.Helper()
	ty := resource.CoreConfigSchema().ImpliedType()
	values := map[string]cty.Value{}
	for name, attrType := range ty.AttributeTypes() {
		values[name] = cty.NullVal(attrType)
		if value, ok := attrs[name]; ok {
			values[name] = value
		}
	}
	return cty.ObjectVal(values)
}

// planVmChange returns the planned state of a VM resource, the way Terraform plans it through the
// provider protocol. The proposed new state takes computed values that the configuration leaves
// empty from the prior state, as Terraform does.
func planVmChange(t *testing.T, server *schema.GRPCProviderServer, resource *schema.Resource, prior, config cty.Value) cty.Value {
	t.Helper()
	ty := resource.CoreConfigSchema().ImpliedType()

	proposed := config
	if !prior.IsNull() {
		proposedAttrs := config.AsValueMap()
		priorAttrs := prior.AsValueMap()
		for name, value := range proposedAttrs {
			attrSchema, ok := resource.Schema[name]
			if value.IsNull() && (name == "id" || ok && attrSchema.Computed) {
				proposedAttrs[name] = priorAttrs[name]
			}
		}
		proposed = cty.ObjectVal(proposedAttrs)
	}

	encode := func(value cty.Value) *tfprotov5.DynamicValue {
		packed, err := msgpack.Marshal(value, ty)
		if err != nil {
			t.Fatalf("error encoding value: %s", err)
		}
		return &tfprotov5.DynamicValue{MsgPack: packed}
	}
	resp, err := server.PlanResourceChange(context.Background(), &tfprotov5.PlanResourceChangeRequest{
		TypeName:         "vcd_vapp_vm",
		PriorState:       encode(prior),
		ProposedNewState: encode(proposed),
		Config:           encode(config),
	})
	if err != nil {
		t.Fatalf("error planning: %s", err)
	}
	for _, diagnostic := range resp.Diagnostics {
		if diagnostic.Severity == tfprotov5.DiagnosticSeverityError {
			t.Fatalf("error planning: %s: %s", diagnostic.Summary, diagnostic.Detail)
		}
	}
	planned, err := msgpack.Unmarshal(resp.PlannedState.MsgPack, ty)
	if err != nil {
		t.Fatalf("error decoding planned state: %s", err)
	}
	return planned
}
