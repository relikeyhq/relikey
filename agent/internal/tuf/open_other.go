// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package tuf

// openNonblock is a no-op where there are no FIFOs to swap in (the agent runs on Linux; tests also run elsewhere).
const openNonblock = 0
