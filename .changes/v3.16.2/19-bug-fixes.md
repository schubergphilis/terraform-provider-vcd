* `vcd_vapp_vm` and `vcd_vm` no longer fail an apply with "Provider produced inconsistent final plan ...
  `.power_cycle_on_placement_policy_change`: was cty.False, but now null" for VMs created before v3.16.0.
  The state of such a VM had no value for the field added in v3.16.0, and it is now set to `false` when
  the VM is read ([#19](https://github.com/schubergphilis/terraform-provider-vcd/pull/19))
