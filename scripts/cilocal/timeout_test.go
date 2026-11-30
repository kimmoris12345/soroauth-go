package main

import (
	"path/filepath"
	"testing"
)

// maxJobTimeoutMinutes bounds how long any one job may declare. A job that
// asks for more than this is almost always a hang rather than real work, and
// the point of the timeout is to stop a hung job from burning the whole CI
// budget.
const maxJobTimeoutMinutes = 120

// TestEveryWorkflowJobHasTimeoutMinutes asserts that every job in every
// workflow declares a job-level timeout-minutes. GitHub's default when a job
// omits it is the 6-hour runner maximum, so one hung job holds a runner for
// six hours and, on a queued repository, stalls every other check behind it.
//
// This runs against the real workflow directory through the same parser the
// rest of this package uses, so a workflow added without a timeout fails the
// build. It deliberately does not accept a step-level timeout-minutes: that
// bounds one step, while a job can hang in checkout, in a cache restore, or
// between steps, none of which a step timeout covers.
//
// A job that only delegates to a reusable workflow (uses:) is exempt, because
// the called workflow declares its own jobs' timeouts.
func TestEveryWorkflowJobHasTimeoutMinutes(t *testing.T) {
	workflows, err := LoadWorkflows(filepath.Join(repoRoot, ".github/workflows"))
	if err != nil {
		t.Fatal(err)
	}
	if len(workflows) == 0 {
		t.Fatal("no workflows parsed; the check would pass vacuously")
	}

	jobs := 0
	for _, wf := range workflows {
		for _, job := range wf.Jobs {
			if job.Uses != "" {
				continue
			}
			jobs++
			switch {
			case job.TimeoutMinutes == nil:
				t.Errorf("%s: job %q has no job-level timeout-minutes; without one GitHub allows it the 6-hour runner maximum", wf.File, job.ID)
			case *job.TimeoutMinutes <= 0:
				t.Errorf("%s: job %q sets timeout-minutes: %d; it must be positive", wf.File, job.ID, *job.TimeoutMinutes)
			case *job.TimeoutMinutes > maxJobTimeoutMinutes:
				t.Errorf("%s: job %q sets timeout-minutes: %d, above the %d-minute ceiling this repository allows", wf.File, job.ID, *job.TimeoutMinutes, maxJobTimeoutMinutes)
			}
		}
	}
	if jobs == 0 {
		t.Fatal("parsed workflows but found no runnable jobs; the check would pass vacuously")
	}
	t.Logf("checked %d jobs across %d workflows", jobs, len(workflows))
}
