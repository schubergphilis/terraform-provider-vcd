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

// busyEntityMessage is the message of the BUSY_ENTITY error that VCD returns when an NSX-T Application
// Port Profile is created while another create is still running
const busyEntityMessage = "[ 15-2026-12-20-13-20-49-513--f92b4844-f3d0-4808-90e6-3909d79cf161 ] Unable to perform this action. " +
	"Contact your cloud administrator. APP_PORT_PROFILE_CREATE(com.vmware.vcloud.entity.task:bb6bbd3e-e04e-41cf-a06f-4ed74d690f1b)"

// rejectedRequestError returns the error that go-vcloud-director returns when VCD rejects a request
// with the given error code: the types.OpenApiError of the response, wrapped twice with %s
func rejectedRequestError(operation, httpMethod, code, message string) error {
	return fmt.Errorf("error %s NSX-T Application Port Profile: %s", operation,
		fmt.Errorf("error in HTTP %s request: %s", httpMethod, &types.OpenApiError{MinorErrorCode: code, Message: message}))
}

// errBusyEntity is the error that go-vcloud-director returns when VCD rejects an NSX-T Application
// Port Profile create because another create is still running
var errBusyEntity = rejectedRequestError("creating", "POST", "BUSY_ENTITY", busyEntityMessage)

func Test_isBusyEntityError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "no error", err: nil, want: false},
		{name: "busy entity on create", err: errBusyEntity, want: true},
		{name: "busy entity on update", err: rejectedRequestError("updating", "PUT", "BUSY_ENTITY", busyEntityMessage), want: true},
		{name: "busy entity on delete", err: rejectedRequestError("deleting", "DELETE", "BUSY_ENTITY", busyEntityMessage), want: true},
		{name: "busy entity not wrapped", err: &types.OpenApiError{MinorErrorCode: "BUSY_ENTITY", Message: busyEntityMessage}, want: true},
		{name: "busy entity wrapped with %w", err: fmt.Errorf("error creating NSX-T Application Port Profile: %w",
			&types.OpenApiError{MinorErrorCode: "BUSY_ENTITY", Message: busyEntityMessage}), want: true},
		{name: "other error", err: rejectedRequestError("creating", "POST", "BAD_REQUEST",
			"Application Port Profile with name 'x' already exists"), want: false},
		{name: "other error naming BUSY_ENTITY", err: rejectedRequestError("creating", "POST", "BAD_REQUEST",
			"Application Port Profile with name 'BUSY_ENTITY' already exists"), want: false},
		{name: "other error with BUSY_ENTITY in its message", err: rejectedRequestError("creating", "POST", "BAD_REQUEST",
			"Application Port Profile name BUSY_ENTITY - 1 is invalid"), want: false},
		{name: "other error naming BUSY_ENTITY wrapped with %w", err: fmt.Errorf("error creating NSX-T Application Port Profile: %w",
			&types.OpenApiError{MinorErrorCode: "BAD_REQUEST", Message: "BUSY_ENTITY - is not a valid name"}), want: false},
		{name: "failed task", err: fmt.Errorf("error creating NSX-T Application Port Profile: %s",
			fmt.Errorf("error waiting completion of task (%s): %s", "https://vcd.example.com/api/task/bb6bbd3e",
				"task did not complete successfully:  [400:BUSY_ENTITY] - "+busyEntityMessage)), want: false},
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
			wantErr:     "VCD was still busy after 15 attempts: error creating NSX-T Application Port Profile: error in HTTP POST request: BUSY_ENTITY",
			wantCalls:   15,
			wantRetries: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14},
		},
		{
			name:        "cancelled context stops retrying",
			results:     []error{errBusyEntity},
			cancelled:   true,
			wantErr:     "stopped retrying after 1 attempts: context canceled: error creating NSX-T Application Port Profile: error in HTTP POST request: BUSY_ENTITY",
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
