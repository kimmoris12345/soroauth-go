package doccheck

import (
	"errors"
	"os/exec"
)

// asExitError reports whether err is an *exec.ExitError, assigning it to
// target. It exists so the advisory-policy test can tell a non-zero exit (a
// verdict it asserts on) from a failure to run the interpreter at all.
func asExitError(err error, target **exec.ExitError) bool {
	return errors.As(err, target)
}
