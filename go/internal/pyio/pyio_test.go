// SPDX-License-Identifier: GPL-2.0-or-later

package pyio

import "testing"

// The expected values follow shutil.get_terminal_size(), which uses
// int(os.environ["COLUMNS"]) when that is positive.
func TestTerminalColumnsEnv(t *testing.T) {
	for env, want := range map[string]int{
		"100":                     100,
		" +100 ":                  100,
		"1_00":                    100,
		"99999999999999999999999": 2147483647,
	} {
		t.Setenv("COLUMNS", env)
		if got := TerminalColumns(); got != want {
			t.Errorf("COLUMNS=%q: got %d, want %d", env, got, want)
		}
	}
}
