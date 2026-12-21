package vcd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"regexp"
	"time"

	"github.com/vmware/go-vcloud-director/v2/types/v56"
)

// busyEntityRetryAttempts bounds how many times retryOnBusyEntity runs an operation that VCD keeps
// rejecting with BUSY_ENTITY
const busyEntityRetryAttempts = 15

// busyEntityRetryBaseDelay is the delay before the first retry. It doubles with every retry, up to
// busyEntityRetryMaxDelay.
const busyEntityRetryBaseDelay = 1 * time.Second

// busyEntityRetryMaxDelay caps the delay between attempts
const busyEntityRetryMaxDelay = 10 * time.Second

// busyEntityErrorCode is the minor error code of a request that VCD rejected because a task of another
// request still holds a lock on an entity that the request needs
const busyEntityErrorCode = "BUSY_ENTITY"

// reBusyEntityError matches busyEntityErrorCode where go-vcloud-director puts the minor error code
// of a rejected request: at the start of a types.OpenApiError, which prints as "<code> - <message>",
// either on its own or after the ": " of each message that wraps it as text.
var reBusyEntityError = regexp.MustCompile(`(^|: )` + busyEntityErrorCode + ` - `)

// isBusyEntityError reports whether VCD rejected a request with BUSY_ENTITY.
//
// Only the error code counts, not BUSY_ENTITY anywhere else in the message, such as a name that
// VCD quotes in a different error. go-vcloud-director wraps the types.OpenApiError of a rejected
// request with %s, so errors.AsType only finds it once that becomes %w. Until then the code is matched
// in the error text. A failed task is reported in another format, so it does not match and is not
// retried.
func isBusyEntityError(err error) bool {
	if err == nil {
		return false
	}
	if openApiError, ok := errors.AsType[*types.OpenApiError](err); ok {
		return openApiError.MinorErrorCode == busyEntityErrorCode
	}
	return reBusyEntityError.MatchString(err.Error())
}

// busyEntityRetryDelay returns the delay before the given retry, where 1 is the first retry. The
// delay grows exponentially up to busyEntityRetryMaxDelay, and a random part of its second half is
// left out, so that requests that were rejected together do not all come back at the same moment.
func busyEntityRetryDelay(retry int) time.Duration {
	delay := busyEntityRetryBaseDelay
	for i := 1; i < retry && delay < busyEntityRetryMaxDelay; i++ {
		delay *= 2
	}
	delay = min(delay, busyEntityRetryMaxDelay)
	// #nosec G404 -- the jitter between retries does not need a secure random source
	return delay/2 + rand.N(delay/2+1)
}

// retryOnBusyEntity runs operation, and runs it again while VCD rejects it with BUSY_ENTITY.
//
// VCD rejects some requests with HTTP 400 BUSY_ENTITY while a task of another request is still
// running, instead of queueing them. For example, when several NSX-T Application Port Profiles are
// created at the same time, VCD rejects all but one of them with "BUSY_ENTITY - ... Unable to perform
// this action. Contact your cloud administrator. APP_PORT_PROFILE_CREATE(<task of the other create>)".
// A rejected request has not changed anything, so it is safe to send it again.
//
// Terraform runs such operations in parallel. They are retried rather than serialized with a lock,
// because VCD is expected to stop rejecting them in a future version, and then the retry costs nothing.
//
// Any other error is returned straight away. When VCD is still busy after busyEntityRetryAttempts
// attempts, or the context is done while waiting, the last BUSY_ENTITY error is returned.
func retryOnBusyEntity(ctx context.Context, operationName string, operation func() error) error {
	return retryOnBusyEntityWithDelay(ctx, operationName, busyEntityRetryDelay, operation)
}

// retryOnBusyEntityWithDelay is retryOnBusyEntity with the delay before each retry given by retryDelay
func retryOnBusyEntityWithDelay(ctx context.Context, operationName string, retryDelay func(retry int) time.Duration,
	operation func() error) error {
	var err error
	for attempt := 1; attempt <= busyEntityRetryAttempts; attempt++ {
		if attempt > 1 {
			delay := retryDelay(attempt - 1)
			log.Printf("[DEBUG] %s: VCD is busy, attempt %d of %d in %s: %s", operationName, attempt,
				busyEntityRetryAttempts, delay, err)
			if sleepErr := sleepWithContext(ctx, delay); sleepErr != nil {
				return fmt.Errorf("stopped retrying after %d attempts: %s: %s", attempt-1, sleepErr, err)
			}
		}

		err = operation()
		if !isBusyEntityError(err) {
			return err
		}
	}
	return fmt.Errorf("VCD was still busy after %d attempts: %s", busyEntityRetryAttempts, err)
}
