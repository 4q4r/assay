#!/usr/bin/env bash
# F7 window runner (design.md §14.1, QUIC end-to-end row): 5 interleaved
# rounds of the four benchmarks, one benchmark per process, 2 s each.
# mean_us is the framework mean ns/op converted for every case, so the column
# keeps one estimator across all four; the two distribution benchmarks' sample
# mean (mean-us) is deliberately not mixed in.
set -euo pipefail
export LC_ALL=C

cd "$(dirname "$0")/.."

benchmarks=(
	BenchmarkDirectUDP
	BenchmarkBareQUICEcho
	BenchmarkQUICFlowRunnerBareQUIC
	BenchmarkQUICDatagramRoundTrip
)

for round in 1 2 3 4 5; do
	for bench in "${benchmarks[@]}"; do
		if ! out=$(go test -run '^$' -bench "^${bench}$" -benchtime=2s -count=1 ./internal/quic); then
			echo "f7-window: ${bench} failed in round ${round}" >&2
			printf '%s\n' "$out" >&2
			exit 1
		fi
		if ! line=$(printf '%s\n' "$out" | grep -E "^${bench}-[0-9]+[[:space:]]"); then
			echo "f7-window: no benchmark line for ${bench} in round ${round}" >&2
			printf '%s\n' "$out" >&2
			exit 1
		fi
		printf '%s\n' "$line" | awk -v round="$round" -v bench="$bench" '
			{
				for (i = 2; i <= NF; i++) {
					if ($i == "ns/op") mean = $(i-1) / 1000
					else if ($i == "p50-ms") p50 = $(i-1)
					else if ($i == "p99-ms") p99 = $(i-1)
					else if ($i == "samples") samples = $(i-1)
				}
				if (p50 == "" || p99 == "" || mean == "" || samples == "") {
					print "f7-window: incomplete metrics for " bench " in round " round ": " $0 > "/dev/stderr"
					exit 1
				}
				printf "round=%d benchmark=%s p50_ms=%s p99_ms=%s mean_us=%s samples=%s\n", round, bench, p50, p99, mean, samples
			}'
	done
done
