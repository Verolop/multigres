// Copyright 2026 Supabase, Inc.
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

package pgbuilder_test

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multigres/multigres/go/test/endtoend/pgbuilder"
	"github.com/multigres/multigres/go/test/utils"
	"github.com/multigres/multigres/go/tools/executil"
)

func TestStandaloneUsesPortPool(t *testing.T) {
	if testing.Short() || !utils.HasPostgreSQLBinaries() {
		t.Skip("requires PostgreSQL binaries")
	}
	if assigned := os.Getenv("PGBUILDER_TEST_ASSIGNED_PORT"); assigned != "" {
		server, err := pgbuilder.StartInstalledStandalone(t, t.Context(), "fixture-password", pgbuilder.StandaloneOptions{})
		require.NoError(t, err)
		defer func() { require.NoError(t, server.Stop()) }()
		require.Equal(t, assigned, strconv.Itoa(server.Port))
		cmd := executil.Command(t.Context(), "psql", "-h", "127.0.0.1", "-p", assigned, "-U", "postgres", "-d", "postgres", "-Atc", "SELECT 731")
		cmd.AddEnv("PGPASSWORD=fixture-password")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		require.Equal(t, "731", strings.TrimSpace(string(out)))
		return
	}

	// Hold the assigned port until allocation so a caller bypassing the pool
	// cannot coincidentally select it with its own ephemeral-port probe.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	assigned := probe.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { probe.Close() })
	socket := filepath.Join(t.TempDir(), "pool.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			switch {
			case scanner.Text() == "PING":
				fmt.Fprintln(conn, "PONG")
			case scanner.Text() == "ALLOC":
				probe.Close()
				fmt.Fprintf(conn, "PORT %d\n", assigned)
			case strings.HasPrefix(scanner.Text(), "RETURN "):
				fmt.Fprintln(conn, "OK")
				return
			default:
				fmt.Fprintln(conn, "ERR unexpected request")
			}
		}
	}()

	// The allocator caches its client process-wide. A subprocess isolates this
	// assignment from other tests and from repetitions with go test -count.
	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := executil.Command(t.Context(), executable, "-test.run=^TestStandaloneUsesPortPool$")
	cmd.AddEnv("MULTIGRES_PORT_POOL_ADDR="+socket, fmt.Sprintf("PGBUILDER_TEST_ASSIGNED_PORT=%d", assigned))
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
}
