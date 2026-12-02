package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// The P: keys are [P][shard_count 2B][shard_id 2B][lane 1B]..., and the runtime uses one
// shard (shard_count 1, shard_id 0), so the prefix of every key is 50 00 01 00 00 and
// [prefix][lane] .. [prefix][lane+1] is one contiguous range per lane (see
// scripts/set_p_lanes.sh, which does the same through fdbcli rangeconfig).
var lanePrefix = []byte{0x50, 0x00, 0x01, 0x00, 0x00}

func laneKey(lane int) string {
	var sb strings.Builder
	for _, b := range append(append([]byte{}, lanePrefix...), byte(lane)) {
		fmt.Fprintf(&sb, `\x%02x`, b)
	}
	return sb.String()
}

// parseLaneRanges extracts the lane numbers of the [P] lane ranges from `rangeconfig show`
// output. fdbcli emits arbitrary bytes, so the output is read as latin-1.
func parseLaneRanges(out []byte) ([]int, error) {
	i := bytes.IndexByte(out, '{')
	if i < 0 {
		return nil, fmt.Errorf("no JSON in rangeconfig show output: %q", truncate(string(out), 200))
	}
	var sb strings.Builder
	for _, b := range out[i:] {
		sb.WriteRune(rune(b))
	}
	var doc struct {
		Ranges []struct {
			Begin string `json:"begin"`
			End   string `json:"end"`
		} `json:"ranges"`
	}
	if err := json.Unmarshal([]byte(sb.String()), &doc); err != nil {
		return nil, fmt.Errorf("parsing rangeconfig show: %w", err)
	}
	toBytes := func(s string) []byte {
		b := make([]byte, 0, len(s))
		for _, r := range s {
			if r > 0xff {
				return nil
			}
			b = append(b, byte(r))
		}
		return b
	}
	var lanes []int
	for _, r := range doc.Ranges {
		b, e := toBytes(r.Begin), toBytes(r.End)
		if len(b) == 6 && len(e) == 6 && bytes.HasPrefix(b, lanePrefix) && bytes.HasPrefix(e, lanePrefix) {
			lanes = append(lanes, int(b[5]))
		}
	}
	sort.Ints(lanes)
	return lanes, nil
}

// planLanes returns the rangeconfig commands that turn the existing lane ranges into exactly
// lanes 0..want-1: lanes >= want are reset to default, missing lanes are added. Lanes that
// already exist are left alone, so scaling does not disturb the ranges that stay.
func planLanes(existing []int, want int) []string {
	have := map[int]bool{}
	var cmds []string
	for _, l := range existing {
		have[l] = true
		if l >= want {
			cmds = append(cmds, fmt.Sprintf("rangeconfig set %s %s default", laneKey(l), laneKey(l+1)))
		}
	}
	for l := 0; l < want; l++ {
		if !have[l] {
			cmds = append(cmds, fmt.Sprintf("rangeconfig set %s %s teamID %d", laneKey(l), laneKey(l+1), l))
		}
	}
	return cmds
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ensureLanes makes the cluster's [P] lane ranges match lane_count, scaling in or out if they
// differ. Entries still pending in lanes that are scaled away are no longer swept, so
// scaling in is only clean on a cluster with no pending P: entries.
func (v *invocation) ensureLanes(ctx context.Context) error {
	cfg := v.o.Cfg
	want := cfg.Kvrgw.LaneCount
	run := func(cmd string) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		args := []string{}
		if cfg.FdbClusterFile != "" {
			args = append(args, "-C", cfg.FdbClusterFile)
		}
		args = append(args, "--exec", cmd)
		out, err := exec.CommandContext(cctx, cfg.FdbcliPath, args...).CombinedOutput()
		if err != nil {
			return out, fmt.Errorf("fdbcli %q: %v: %s", truncate(cmd, 80), err, truncate(strings.TrimSpace(string(out)), 300))
		}
		return out, nil
	}
	read := func() ([]int, error) {
		out, err := run("rangeconfig show")
		if err != nil {
			return nil, err
		}
		return parseLaneRanges(out)
	}

	existing, err := read()
	if err != nil {
		return err
	}
	cmds := planLanes(existing, want)
	if len(cmds) == 0 {
		fmt.Fprintf(v.out, "P: lanes: %d lane range(s) already configured\n", want)
		return nil
	}
	if len(existing) > 0 {
		v.warn("changing the P: lane count of the cluster from %d to %d lane range(s); "+
			"pending P: entries in removed lanes are no longer swept", len(existing), want)
	}
	fmt.Fprintf(v.out, "P: lanes: applying %d rangeconfig command(s) for %d lane(s) (each re-initialises data distribution)...\n", len(cmds), want)
	for _, c := range cmds {
		if _, err := run(c); err != nil {
			return err
		}
	}
	after, err := read()
	if err != nil {
		return err
	}
	if len(planLanes(after, want)) != 0 || len(after) != want {
		return fmt.Errorf("configured [P] lanes differ from 0..%d after rangeconfig (found %d lane range(s))", want-1, len(after))
	}
	return v.waitDataSettled(ctx, run)
}

// settleTimeout bounds how long the run waits for data distribution to finish after the lane
// ranges changed.
const settleTimeout = 30 * time.Minute

// dataSettled reports whether `status json` shows the cluster healthy with no data being
// moved or queued to move.
func dataSettled(status []byte) (bool, string, error) {
	i := bytes.IndexByte(status, '{')
	if i < 0 {
		return false, "", fmt.Errorf("no JSON in status output")
	}
	var doc struct {
		Cluster struct {
			Data struct {
				MovingData struct {
					InFlight int64 `json:"in_flight_bytes"`
					InQueue  int64 `json:"in_queue_bytes"`
				} `json:"moving_data"`
				State struct {
					Healthy bool   `json:"healthy"`
					Name    string `json:"name"`
				} `json:"state"`
			} `json:"data"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(status[i:], &doc); err != nil {
		return false, "", err
	}
	d := doc.Cluster.Data
	msg := fmt.Sprintf("state=%s in_flight=%dB in_queue=%dB", d.State.Name, d.MovingData.InFlight, d.MovingData.InQueue)
	return d.State.Healthy && d.MovingData.InFlight == 0 && d.MovingData.InQueue == 0, msg, nil
}

// waitDataSettled blocks until data distribution has finished reacting to the new lane
// ranges. Starting the load while it is still moving data makes storage servers fall behind
// (FDB_PROCESS_BEHIND).
func (v *invocation) waitDataSettled(ctx context.Context, run func(string) ([]byte, error)) error {
	deadline := time.Now().Add(settleTimeout)
	var last time.Time
	stable := 0
	for {
		out, err := run("status json")
		if err == nil {
			var ok bool
			var msg string
			if ok, msg, err = dataSettled(out); err == nil {
				if ok {
					stable++
					if stable >= 3 { // moving_data can read zero between two relocations
						fmt.Fprintf(v.out, "P: lanes: data distribution settled (%s)\n", msg)
						return nil
					}
				} else {
					stable = 0
					if time.Since(last) >= 30*time.Second {
						fmt.Fprintf(v.out, "P: lanes: waiting for data distribution to settle (%s)...\n", msg)
						last = time.Now()
					}
				}
			}
		}
		if err != nil {
			stable = 0
			v.lg.Printf("lane settle: %v", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("data distribution did not settle within %s after changing the lane ranges", settleTimeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
