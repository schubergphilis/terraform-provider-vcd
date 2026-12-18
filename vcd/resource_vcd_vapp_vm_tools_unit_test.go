//go:build unit || ALL

package vcd

import (
	"reflect"
	"testing"
)

// Test_previousDhcpNicIps checks that the IPs of DHCP NICs are only taken from the prior state when the
// NIC still has the same MAC address, network and IP allocation mode.
func Test_previousDhcpNicIps(t *testing.T) {
	nic := func(mac, name, mode, ip string) map[string]interface{} {
		return map[string]interface{}{
			"mac":                mac,
			"name":               name,
			"ip_allocation_mode": mode,
			"ip":                 ip,
		}
	}
	currentNics := []map[string]interface{}{
		nic("00:50:56:00:00:01", "net-a", "DHCP", ""),
		nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
		nic("00:50:56:00:00:03", "net-c", "DHCP", ""),
	}

	tests := []struct {
		name           string
		previousNics   []interface{}
		currentNics    []map[string]interface{}
		dhcpNicIndexes []int
		want           map[int]string
	}{
		{
			name: "same NICs",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "DHCP", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{0: "10.0.0.10", 2: "10.0.2.10"},
		},
		{
			name:           "no prior state",
			previousNics:   nil,
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{},
		},
		{
			name: "no IP in prior state",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "DHCP", ""),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{2: "10.0.2.10"},
		},
		{
			name: "MAC address changed",
			previousNics: []interface{}{
				nic("00:50:56:00:00:99", "net-a", "DHCP", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{2: "10.0.2.10"},
		},
		{
			name: "network changed",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-old", "DHCP", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{2: "10.0.2.10"},
		},
		{
			name: "IP allocation mode changed to DHCP",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "POOL", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{2: "10.0.2.10"},
		},
		{
			name: "NIC added",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "DHCP", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{0: "10.0.0.10"},
		},
		{
			name: "NIC removed",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "DHCP", "10.0.0.10"),
				nic("00:50:56:00:00:02", "net-b", "POOL", "10.0.1.10"),
				nic("00:50:56:00:00:03", "net-c", "DHCP", "10.0.2.10"),
			},
			currentNics:    currentNics[:1],
			dhcpNicIndexes: []int{0, 2},
			want:           map[int]string{0: "10.0.0.10"},
		},
		{
			name: "NIC without network",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "", "DHCP", "10.0.0.10"),
			},
			currentNics: []map[string]interface{}{
				// readNetworks does not set "name" for a NIC that is not connected to a network
				{"mac": "00:50:56:00:00:01", "ip_allocation_mode": "DHCP"},
			},
			dhcpNicIndexes: []int{0},
			want:           map[int]string{0: "10.0.0.10"},
		},
		{
			name: "invalid NIC index",
			previousNics: []interface{}{
				nic("00:50:56:00:00:01", "net-a", "DHCP", "10.0.0.10"),
			},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{-1, 5},
			want:           map[int]string{},
		},
		{
			name:           "unexpected prior state element",
			previousNics:   []interface{}{"not a map"},
			currentNics:    currentNics,
			dhcpNicIndexes: []int{0},
			want:           map[int]string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := previousDhcpNicIps(tt.previousNics, tt.currentNics, tt.dhcpNicIndexes)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("previousDhcpNicIps() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Test_allDhcpNicIpsKnown checks that the short DHCP wait is only used when every DHCP NIC has a known IP.
func Test_allDhcpNicIpsKnown(t *testing.T) {
	tests := []struct {
		name           string
		dhcpNicIndexes []int
		knownIps       map[int]string
		want           bool
	}{
		{
			name:           "all known",
			dhcpNicIndexes: []int{0, 2},
			knownIps:       map[int]string{0: "10.0.0.10", 2: "10.0.2.10"},
			want:           true,
		},
		{
			name:           "one missing",
			dhcpNicIndexes: []int{0, 2},
			knownIps:       map[int]string{0: "10.0.0.10"},
			want:           false,
		},
		{
			name:           "one empty",
			dhcpNicIndexes: []int{0, 2},
			knownIps:       map[int]string{0: "10.0.0.10", 2: ""},
			want:           false,
		},
		{
			name:           "none known",
			dhcpNicIndexes: []int{0},
			knownIps:       map[int]string{},
			want:           false,
		},
		{
			name:           "no DHCP NICs",
			dhcpNicIndexes: nil,
			knownIps:       map[int]string{},
			want:           true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := allDhcpNicIpsKnown(tt.dhcpNicIndexes, tt.knownIps); got != tt.want {
				t.Errorf("allDhcpNicIpsKnown() = %v, want %v", got, tt.want)
			}
		})
	}
}
