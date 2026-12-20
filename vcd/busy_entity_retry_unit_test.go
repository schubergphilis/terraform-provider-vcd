//go:build unit || ALL

package vcd

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vmware/go-vcloud-director/v2/types/v56"
)

// errBusyEntity is the error that go-vcloud-director returns when VCD rejects an NSX-T Application
// Port Profile create because another create is still running
var errBusyEntity = fmt.Errorf("error creating NSX-T Application Port Profile: %s", types.OpenApiError{
	MinorErrorCode: "BUSY_ENTITY",
	Message: "[ 15-2026-12-20-13-20-49-513--f92b4844-f3d0-4808-90e6-3909d79cf161 ] Unable to perform this action. " +
		"Contact your cloud administrator. APP_PORT_PROFILE_CREATE(com.vmware.vcloud.entity.task:bb6bbd3e-e04e-41cf-a06f-4ed74d690f1b)",
})

func Test_isBusyEntityError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "no error", err: nil, want: false},
		{name: "busy entity", err: errBusyEntity, want: true},
		{name: "other error", err: fmt.Errorf("error creating NSX-T Application Port Profile: %s", types.OpenApiError{
			MinorErrorCode: "BAD_REQUEST", Message: "Application Port Profile with name 'x' already exists"}), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBusyEntityError(tt.err); got != tt.want {
				t.Errorf("isBusyEntityError() = %t, want %t", got, tt.want)
			}
		})
	}
}

func Test_retryOnBusyEntity(t *testing.T) {
	someError := fmt.Errorf("HTTP 503 Service Unavailable")

	tests := []struct {
		name string
		// results are returned by consecutive calls of the operation, the last one is repeated
		results []error
		// cancelled runs the operation with a context that is already cancelled
		cancelled bool

		wantErr     string
		wantCalls   int
		wantRetries []int
	}{
		{
			name:      "success",
			results:   []error{nil},
			wantCalls: 1,
		},
		{
			name:        "busy entity is retried until it succeeds",
			results:     []error{errBusyEntity, errBusyEntity, nil},
			wantCalls:   3,
			wantRetries: []int{1, 2},
		},
		{
			name:      "other error is returned straight away",
			results:   []error{someError},
			wantErr:   "HTTP 503",
			wantCalls: 1,
		},
		{
			name:        "other error after busy entity is returned",
			results:     []error{errBusyEntity, someError},
			wantErr:     "HTTP 503",
			wantCalls:   2,
			wantRetries: []int{1},
		},
		{
			name:        "busy entity is returned when attempts run out",
			results:     []error{errBusyEntity},
			wantErr:     "VCD was still busy after 15 attempts: error creating NSX-T Application Port Profile: BUSY_ENTITY",
			wantCalls:   15,
			wantRetries: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14},
		},
		{
			name:        "cancelled context stops retrying",
			results:     []error{errBusyEntity},
			cancelled:   true,
			wantErr:     "stopped retrying after 1 attempts: context canceled: error creating NSX-T Application Port Profile: BUSY_ENTITY",
			wantCalls:   1,
			wantRetries: []int{1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			delay := time.Duration(0)
			if tt.cancelled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				// a delay that would make the test hang if the cancelled context were not honoured
				delay = time.Hour
			}
			var retries []int
			retryDelay := func(retry int) time.Duration {
				retries = append(retries, retry)
				return delay
			}
			calls := 0
			operation := func() error {
				calls++
				return tt.results[min(calls, len(tt.results))-1]
			}

			err := retryOnBusyEntityWithDelay(ctx, "test operation", retryDelay, operation)

			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want error containing %q", err, tt.wantErr)
			}
			if calls != tt.wantCalls {
				t.Errorf("calls = %d, want %d", calls, tt.wantCalls)
			}
			if !slices.Equal(retries, tt.wantRetries) {
				t.Errorf("retries = %v, want %v", retries, tt.wantRetries)
			}
		})
	}
}

// Test_busyEntityRetryDelay checks that the delay doubles up to the maximum, with jitter in its second half
func Test_busyEntityRetryDelay(t *testing.T) {
	wantMaxDelays := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second,
		10 * time.Second, 10 * time.Second, 10 * time.Second, 10 * time.Second}
	for i, wantMax := range wantMaxDelays {
		retry := i + 1
		for range 100 {
			got := busyEntityRetryDelay(retry)
			if got < wantMax/2 || got > wantMax {
				t.Fatalf("busyEntityRetryDelay(%d) = %s, want between %s and %s", retry, got, wantMax/2, wantMax)
			}
		}
	}
}
