# Spectra memory measurements

The Windows [recorder](../tools/memory.py) runs one case per process. The [raw records](memory-results.jsonl) contain the measured peaks, times, findings counts and output digests. These are local measurements on a 16 GB laptop, with one timed run per case in each complete pass. Timing is sensitive to other work on the laptop.

| Case | Tree MiB before | Tree MiB after | Sampled RSS MiB before | Sampled RSS MiB after | Seconds before | Seconds after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 67.5 | 67.5 | 84.8 | 74.9 | 1.171 | 1.474 |
| medium | 157.1 | 63.6 | 183.1 | 76.1 | 8.932 | 7.224 |
| large | 633.7 | 66.8 | 695.5 | 83.6 | 29.397 | 38.992 |
| limits | 147.5 | 108.7 | 173.3 | 134.3 | 4.934 | 5.092 |
| pr | 109.7 | 73.2 | 78.3 | 61.3 | 5.451 | 6.131 |
| audit1 | 134.8 | 118.8 | 189.7 | 160.9 | 9.247 | 9.603 |
| audit2 | 223.9 | 118.9 | 306.9 | 160.9 | 4.901 | 9.973 |
| audit4 | 401.5 | 119.1 | 541.3 | 161 | 3.153 | 9.898 |
| harbor | 67.2 | 66.9 | 77.1 | 74.8 | 0.827 | 0.855 |
| relay | 66.9 | 66.8 | 78 | 75.9 | 0.933 | 0.948 |

The 5,000-file peak fell by 89.5% in committed memory and 88.0% in sampled working sets. With two scan workers still enabled, releasing syntax trees alone brought the peak to 143.9 MiB in 27.923 seconds. The automatic low-memory limit reduced that to one scan worker on this machine. The small, large, audit2 and audit4 cases missed the 20% time target. All three final audit cases ran the same four hunt units one session at a time. Each session starts a fresh MCP server. The servers accounted for about 308 MiB together at four-way concurrency, and a single server still used about 77 MiB.

## Follow-up with more memory available

I reran the four cases that missed the time target when Windows reported 3.66 to 3.84 GiB available. The recorder now samples the number of worker and MCP processes. Spectra chose the concurrency in each case. All four output digests matched the original baseline again.

| Case | Available MiB at start | Observed concurrency | Tree MiB | Seconds | Time change from baseline |
| --- | ---: | --- | ---: | ---: | ---: |
| 100 files | 3,933 | Main process | 63.1 | 2.181 | +86.3% |
| 5,000 files | 3,749 | 2 scan workers | 135.9 | 33.462 | +13.8% |
| 2 sessions requested | 3,816 | 2 MCP servers | 207.4 | 9.728 | +98.5% |
| 4 sessions requested | 3,928 | 2 MCP servers | 208.1 | 5.949 | +88.7% |

The large scan met both goals in the two-worker run, using 78.6% less peak memory. Running it with a single worker saved more memory but missed the speed target. Both repeat audits ran the same workload at concurrency two. Their different times show substantial timing variation on the laptop. These are individual measurements, so they cannot establish a stable speedup or isolate the cost of scheduling alone.

## Reproduction

Use Windows, Git, Python 3.14, the installed development package and psutil. On this machine `PYTHON_CPU_COUNT=2` capped baseline scan parallelism and `PYTHONHASHSEED=1` made ordering repeatable. Run each command in a fresh interpreter. For example, in PowerShell from the checkout root, with the development environment active, run the following loop.

```powershell
$env:PYTHON_CPU_COUNT = '2'
$env:PYTHONHASHSEED = '1'
foreach ($case in 'small','medium','large','limits','pr','audit1','audit2','audit4','harbor','relay') {
    python tools/memory.py $case
    if ($LASTEXITCODE -ne 0) { break }
}
```

Each run is assigned to a low-priority Windows job with a hard 2 GiB shared memory limit. Tree peak is the job's peak private commit, including short-lived descendants. The recorder also samples process working sets and sums private bytes by role approximately every 50 ms. The RSS sum can double-count shared pages and miss brief spikes. Peaks for different roles need not occur together. The recorder and setup are within the job. The timer starts after project generation and includes imports, the offline scan and, where applicable, planning, fake sessions and loading the report. The memory guard stops work below 768 MiB of available physical memory.

The generated Python projects have 100, 1,000 and 5,000 files, each with a checked cross-file flow. The limits case spans the 600,000-byte parsing and 1,500,000-byte inventory thresholds. The PR changes 200 files with about 24 MB of old content, using a temporary Git tree without a commit. Audit cases use `tests/fake_agent.py` and real stdio MCP servers. Harbor and Relay use only the open source directories in offline scans.

For each case the digest covers the sorted full finding records, including fingerprints, plus the ordered notes. Synthetic audit IDs are omitted because parallel completion order determines their numbering. All ten digests matched. The limits case retained its two notes. A match here establishes equivalence on these inputs only.

## What remains in memory

Spectra retains the inventory, symbols, findings and report state. A flow group still spans up to 6 MB of source so a caller and its callee keep the original resolution context. Within that group the tracker keeps declarations and source bytes, reconstructing one syntax tree at a time. Groups and file counts are different limits. Very many tiny files, many declarations or a large result set can still increase memory use. The results do not demonstrate a fixed ceiling for every repository.

An isolated repeated-read test with 96 files of 11,000 lines reduced peak commit from 122.2 to 35.8 MiB with bounded caches. A separate MCP entry point saved less than 1 MiB per server and was removed. A separate file metadata experiment had no reliable speed benefit during memory pressure and was also removed.
