package controller

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseLaneRanges(t *testing.T) {
	out := []byte("Range configuration:\n{\"ranges\":[" +
		`{"begin":"P\u0000\u0001\u0000\u0000\u0003","end":"P\u0000\u0001\u0000\u0000\u0004"},` +
		`{"begin":"P\u0000\u0001\u0000\u0000\u0000","end":"P\u0000\u0001\u0000\u0000\u0001"},` +
		`{"begin":"a","end":"b"}]}`)
	got, err := parseLaneRanges(out)
	if err != nil || !reflect.DeepEqual(got, []int{0, 3}) {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPlanLanes(t *testing.T) {
	if c := planLanes([]int{0, 1, 2}, 3); len(c) != 0 {
		t.Fatalf("matching count must be a no-op: %v", c)
	}
	out := planLanes([]int{0, 1}, 4) // scale out
	if len(out) != 2 || !strings.HasSuffix(out[0], "teamID 2") || !strings.HasSuffix(out[1], "teamID 3") {
		t.Fatalf("%v", out)
	}
	in := planLanes([]int{0, 1, 2, 3}, 2) // scale in
	if len(in) != 2 || !strings.HasSuffix(in[0], " default") || !strings.Contains(in[0], `\x02`) {
		t.Fatalf("%v", in)
	}
	if got := laneKey(5); got != `\x50\x00\x01\x00\x00\x05` {
		t.Fatal(got)
	}
}

func TestDataSettled(t *testing.T) {
	mk := func(flight, queue int, healthy string) []byte {
		return []byte(fmt.Sprintf(`{"cluster":{"data":{"moving_data":{"in_flight_bytes":%d,"in_queue_bytes":%d},"state":{"healthy":%s,"name":"x"}}}}`, flight, queue, healthy))
	}
	for _, c := range []struct {
		out  []byte
		want bool
	}{{mk(0, 0, "true"), true}, {mk(5, 0, "true"), false}, {mk(0, 7, "true"), false}, {mk(0, 0, "false"), false}} {
		if got, _, err := dataSettled(c.out); err != nil || got != c.want {
			t.Fatalf("%s: got %v, %v", c.out, got, err)
		}
	}
}
