// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package tuf

import "syscall"

// openNonblock opens a spool file without blocking: a FIFO the fetcher swapped in returns at once.
const openNonblock = syscall.O_NONBLOCK
