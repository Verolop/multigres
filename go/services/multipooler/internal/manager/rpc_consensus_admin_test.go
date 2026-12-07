// Copyright 2026 Supabase, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package manager

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multigres/multigres/go/common/sqltypes"
	clustermetadatapb "github.com/multigres/multigres/go/pb/clustermetadata"
	"github.com/multigres/multigres/go/pb/multipoolermanagerdata"
	"github.com/multigres/multigres/go/services/multipooler/internal/connpoolmanager"
	"github.com/multigres/multigres/go/services/multipooler/internal/executor"
	"github.com/multigres/multigres/go/services/multipooler/internal/executor/mock"
	"github.com/multigres/multigres/go/services/multipooler/internal/poolerserver"
	"github.com/multigres/multigres/go/tools/viperutil"
)

type resignAdminQueries struct {
	*mock.QueryService
	real        executor.InternalQueryService
	beforeReset func()
}

func (q *resignAdminQueries) QueryAdmin(ctx context.Context, sql string) (*sqltypes.Result, error) {
	if strings.Contains(sql, "ALTER SYSTEM RESET restore_command") {
		q.beforeReset()
		return nil, errors.New("injected reset failure")
	}
	if strings.Contains(sql, "FROM pg_stat_activity") {
		return q.real.QueryAdmin(ctx, sql)
	}
	return q.QueryService.QueryAdmin(ctx, sql)
}

func (q *resignAdminQueries) QueryAdminArgs(ctx context.Context, sql string, args ...any) (*sqltypes.Result, error) {
	return q.real.QueryAdminArgs(ctx, sql, args...)
}

// Resignation must drain unfinished user writes without killing administrative
// reads. Inject a reset failure to inspect the drain before postgres restarts.
func TestResignLeadership_PreservesAdminConnections(t *testing.T) {
	t.Run("fresh", func(t *testing.T) { testResignAdminSurvival(t, false) })
	t.Run("reconnected", func(t *testing.T) { testResignAdminSurvival(t, true) })
}

func testResignAdminSurvival(t *testing.T, reconnect bool) {
	t.Helper()
	connect := startTestPostgres(t)
	observer := connect()
	r, err := observer.Query(t.Context(), "SHOW unix_socket_directories")
	require.NoError(t, err)
	sockets, err := executor.GetString(r[0].StructuredRows()[0], 0)
	require.NoError(t, err)
	_, err = observer.Query(t.Context(), "CREATE TABLE drain_owned(v int)")
	require.NoError(t, err)
	// The disposable fixture uses trust authentication.
	t.Setenv("CONNPOOL_ADMIN_PASSWORD", "unused-test-password")
	config := connpoolmanager.NewConfig(viperutil.NewRegistry())
	require.NoError(t, config.ResolvePgPassword())
	pools := config.NewManager(slog.Default())
	pools.Open(t.Context(), &connpoolmanager.ConnectionConfig{SocketFile: filepath.Join(sockets, ".s.PGSQL.5432"), Database: "postgres"})
	t.Cleanup(pools.Close)
	m := mock.NewQueryService()
	m.AddQueryPattern("SELECT pg_is_in_recovery", mock.MakeQueryResult([]string{"pg_is_in_recovery"}, [][]any{{"f"}}))
	m.AddQueryPattern("SELECT pg_current_wal_lsn", mock.MakeQueryResult([]string{"pg_current_wal_lsn"}, [][]any{{"0/3000000"}}))
	self := newLeaderAddress("test-pooler", "localhost", 5432)
	rules := &fakeRuleStore{pos: &clustermetadatapb.PoolerPosition{Position: &clustermetadatapb.RulePosition{Decision: ruleAtTermForLeader(self, 5)}, Lsn: "0/3000000"}}
	pm, _ := setupManagerWithMockDB(t, m, rules)
	pm.connPoolMgr = pools
	server := poolerserver.NewQueryPoolerServer(slog.Default(), pools, pm.serviceID, "default", "0", nil, 100*time.Millisecond, false, true)
	require.NoError(t, pm.stateManager.RegisterAndSync(t.Context(), server))
	t.Cleanup(func() { pm.stateManager.Unregister(server) })
	queries := &resignAdminQueries{QueryService: m, real: server.InternalQueryService()}
	pm.qsc = &sessionController{qs: queries}
	pgctld := &resignRecordingPgctldClient{pm: pm}
	pm.pgctldClient = pgctld
	adminConn, err := pools.GetAdminConn(t.Context())
	require.NoError(t, err)
	pidResult, err := adminConn.Conn.StatelessQuery(t.Context(), "SELECT pg_backend_pid()")
	require.NoError(t, err)
	adminPID, err := executor.GetInt32(pidResult[0].StructuredRows()[0], 0)
	require.NoError(t, err)
	if reconnect {
		_, err := observer.QueryArgs(t.Context(), "SELECT pg_terminate_backend($1, 1000)", adminPID)
		require.NoError(t, err)
		oldPID := adminPID
		pidResult, err = adminConn.Conn.StatelessQuery(t.Context(), "SELECT pg_backend_pid()")
		require.NoError(t, err)
		adminPID, err = executor.GetInt32(pidResult[0].StructuredRows()[0], 0)
		require.NoError(t, err)
		require.NotEqual(t, oldPID, adminPID, "must exercise in-place reconnection")
	}
	userConn, err := pools.GetRegularConn(t.Context(), "postgres", nil, nil)
	require.NoError(t, err)
	userPID := userConn.Conn.ProcessID()
	adminDone, userDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := adminConn.Conn.StatelessQuery(t.Context(), "\n /* manager read */ SELECT pg_sleep(60)")
		adminConn.Recycle()
		adminDone <- err
	}()
	go func() {
		_, err := userConn.Conn.Query(t.Context(), "INSERT INTO drain_owned SELECT 7 FROM pg_sleep(60)")
		userConn.Recycle()
		userDone <- err
	}()
	t.Cleanup(func() {
		_, _ = observer.QueryArgs(context.Background(), "SELECT pg_cancel_backend($1), pg_cancel_backend($2)", adminPID, userPID)
		select {
		case <-adminDone:
		case <-time.After(2 * time.Second):
			t.Error("admin did not finish")
		}
	})
	require.Eventually(t, func() bool {
		r, err := observer.QueryArgs(t.Context(), "SELECT pid FROM pg_stat_activity WHERE pid IN ($1,$2) AND wait_event='PgSleep'", adminPID, userPID)
		return err == nil && len(r[0].Rows) == 2
	}, 3*time.Second, 10*time.Millisecond)
	checked := false
	queries.beforeReset = func() {
		checked = true
		r, err := observer.QueryArgs(t.Context(), "SELECT pid FROM pg_stat_activity WHERE pid=$1", adminPID)
		require.NoError(t, err)
		assert.Len(t, r[0].Rows, 1, "internal admin query must survive user drain until postgres restart")
		r, err = observer.QueryArgs(t.Context(), "SELECT pid FROM pg_stat_activity WHERE pid=$1", userPID)
		require.NoError(t, err)
		assert.Empty(t, r[0].Rows, "unfinished user backend must be gone before restart")
		r, err = observer.Query(t.Context(), "SELECT count(*) FROM drain_owned")
		require.NoError(t, err)
		assert.Equal(t, "0", string(r[0].StructuredRows()[0].Values[0]), "terminated write must not commit")
	}
	_, err = pm.ResignLeadership(t.Context(), &multipoolermanagerdata.ResignLeadershipRequest{})
	require.ErrorContains(t, err, "injected reset failure")
	assert.True(t, checked)
	assert.False(t, pgctld.restartCalled)
	select {
	case err := <-userDone:
		assert.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("user query did not finish")
	}
}
