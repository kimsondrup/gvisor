// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"fmt"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/cmd/sandboxsetup"
)

// newRootPath is a directory that exists on each host with procfs. The new root
// is mounted there before it replaces the old one.
const newRootPath = "/proc/fs"

// enterEmptyRoot replaces the root filesystem with an empty, read-only one. The
// process must be in its own mount namespace.
func enterEmptyRoot() error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("making mounts private: %w", err)
	}
	const flags = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if err := unix.Mount("netgofer-root", newRootPath, "tmpfs", flags, "mode=0555"); err != nil {
		return fmt.Errorf("mounting tmpfs: %w", err)
	}
	if err := unix.Mount("", newRootPath, "", unix.MS_REMOUNT|unix.MS_RDONLY|flags, ""); err != nil {
		return fmt.Errorf("making the new root read-only: %w", err)
	}
	return sandboxsetup.PivotRoot(newRootPath)
}
