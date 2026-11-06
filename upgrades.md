# Proposed improvements to CS-TOOL

Date: October 28, 2026. State reviewed: `3e251e3`.

**Status as of November 1, 2026 (`72f744a`): all 12 items are fixed; the commit with the fix is given under each item, each came with its own regression tests, and CI checked them on Linux, macOS and Windows.** The `file:line` references below, like the closing section about the checks, describe the state of `3e251e3`, before the fixes.

This is a review of the project as a whole, not of the regressions of a single diff. The scope is the CLI, the Python API, the pipeline core, the adapters, plugins, tool installation and reports. The Telegram bot is out of scope.

Below are specific problems confirmed by reading the calling code and by local reproductions. P1 — fix first; P2 — fix in due course.

## 1. [P1] Apply excludes to the takeover check — cyberfw/core/steps.py:94

**Status:** fixed in `7b4a75c` (takeover) and `775bcc6` (VirusTotal).

The engine keeps found hosts in `result.records` even when it excludes them from the inputs of the next stages. Then `check_takeover()` collects candidates again from all those records, without `settings.exclude`. So `--exclude private.example.com` does not prevent a DNS check of that host and an HTTP request to it if the CNAME matches a known provider. In a local reproduction the excluded host was present both in `result.excluded` and in the list passed to `takeovercheck.scan()`.

**Proposal:** pass the scan scope rules to the extra network checks and filter candidates through the shared `in_scope()` before any requests. The discovery records can stay in the report.

**Acceptance check:** an excluded subdomain stays in the discovery results, but neither the resolver nor the HTTP fetcher of the takeover check is called for it.

## 2. [P1] Do not substitute the seed when the previous stage's result is empty — cyberfw/pipeline/engine.py:337

**Status:** fixed in `56c7bb8`.

`_run_in_graph()` passes the original `seed` to every node. If the upstream finished successfully with no results, `_dispatch()` and `_fan_out()` take the empty `inputs` for a missing input list and fall back to `ctx.target`. For example, after naabu finds no ports, httpx runs on the original target; after an empty httpx, nuclei can get the seed too. The same happens if all discovered inputs are filtered out by excludes. A reproduction of two nodes with an empty first result showed `target=seed.example.com` for both.

**Proposal:** pass the seed only to the root node; for a dependent node, tell a missing source apart from an empty source result. An empty list should finish the stage without running the tool.

**Acceptance check:** test an empty upstream and a fully excluded upstream for a regular and a `per_target` adapter. No next process should run on the seed. The existing `test_an_empty_but_successful_source_still_runs_the_next_stage` checks only `skipped`, so it does not catch this bug.

## 3. [P1] Stop the process tree on cancellation and timeout — cyberfw/pipeline/executor.py:435

**Status:** fixed in `b6a7ad4` and `72f744a`.

`_stop()` and `_kill_if_running()` end only the direct child process. The processes it started keep running: this matters for gowitness with Chrome, wrappers and third-party plugins. Confirmed on Windows: an artificial tool spawned a child Python process, got a timeout after 0.25 seconds, but the descendant later wrote a marker file. A scan that ended with an error can thus stay active.

**Proposal:** run tools in a managed process group; on POSIX end the group, on Windows use a Job Object that ends all its members. Keep the grace period where it is supported.

**Acceptance check:** after a timeout, a cancellation and a callback exception, neither the tool nor its descendants remain. Check this with a separate descendant process, not only with the state of the main PID.

## 4. [P2] Bound the whole process lifetime by the timeout — cyberfw/pipeline/executor.py:361

**Status:** fixed in `695b50b`.

`asyncio.wait_for()` bounds only the reading of stdout/stderr. The following `await proc.wait()` is outside that bound. A tool that closed both streams and keeps running can hang regardless of `stage_timeout`; a cancellation at that point also bypasses the regular `_stop()`. A reproduction with a substituted process and an immediate EOF finished successfully after about 0.21 seconds with a 0.01 second timeout.

**Proposal:** put reading the streams and waiting for exit into one timeout and cancellation scope. Use a shared deadline so that separate waits do not double the allowed time.

**Acceptance check:** a process closes stdout/stderr and stays alive; the stage returns `ExecutionError` in time and the process is ended. Cancellation during `proc.wait()` needs checks too.

## 5. [P2] Take the registry and lock from an explicitly set workspace — cyberfw/core/workspace.py:43

**Status:** fixed in `60a6354`.

`open_manager(settings)` calls `registry_path()` without the settings. The lookup uses the current directory, the source directory and the installed package's data, but not `settings.root_dir`. As a result `CYBERFW_ROOT_DIR` or `Settings(root_dir=...)` change the report and tool directories, while the registry and lock can stay from another workspace. A local check with a separate root and a unique tool showed that its registry was not loaded and `manager.lock_path` pointed outside that root.

**Proposal:** consider `<settings.root_dir>/registry.yaml` first when choosing the workspace; tie `tools.lock` to the chosen registry. Define the fallback for a wheel install explicitly when there is no user registry.

**Acceptance check:** from project directory A, open workspace B through the settings and through the environment variable; the tool list and the lock being changed must belong to B.

## 6. [P2] Install updates keeping the previous version until success — cyberfw/manager/installer.py:163

**Status:** fixed in `7035dcb` and `72f744a`.

After the SHA-256 check the installer deletes the working binaries and clears the directory before unpacking and finding the new executable. A matching hash does not guarantee a usable archive: a corrupted archive, an exceeded unpack limit or a missing binary destroy the previous install. A reproduction with an invalid ZIP and a lock hash correct for it ended with `DownloadError`, and the old executable was already gone. Also, `ToolManager.install()` deletes the install metadata even before downloading (`cyberfw/manager/__init__.py:320`), so even a network failure loses the record of the old version.

**Proposal:** download, unpack and check the new install in a temporary directory; replace the working version and metadata after success, with a way to roll back. Write the metadata through a temporary file and `replace()`.

**Acceptance check:** a network failure, a wrong hash, a corrupted archive, a missing executable and a failure during the replacement leave the previous tool and its metadata usable.

## 7. [P2] Keep usable buffered output when a tool fails — cyberfw/pipeline/executor.py:362

**Status:** fixed in `695b50b`.

For `buffered` adapters the lines are first collected in `buffer_lines`. But a non-zero exit code is checked before `parse_buffer()`: even a fully formed report is lost, and `ExecutionError.partial_records` stays empty. This applies to nmap, Gitleaks and plugins with a single output document. A local process printed a valid JSON document and exited with code 1; the parser was not called, and no partial records were left.

**Proposal:** when the process fails, try to parse the document already received and attach the usable records to the error, keeping the stage's failed status. A parse error of an incomplete document must not replace the original cause of the failure.

**Acceptance check:** a valid report plus a non-zero exit keeps the records; a truncated report reports the original process error and diagnoses the parse problem.

## 8. [P2] Restrict stage names to a safe path segment — cyberfw/pipeline/engine.py:568

**Status:** fixed in `8ee181e`.

`Node.__post_init__()` keeps `/`, `\`, `:` and dots in `stage_id`, and `_materialize()` appends it directly to the session directory. The YAML loader requires only a non-empty string for `stage`. So the currently allowed name `../outside` writes `outside.input` outside the session; an absolute name can also change where the file goes. A reproduction of `_materialize()` confirmed the escape from `session_dir`. The guard in `SessionContext._stage_path()` does not help: it applies to JSONL but not to `.input`.

**Proposal:** reject unsafe names when loading YAML and creating nodes, or use a separate safe file identifier and check the resulting path. Check that identifiers stay unique after normalization.

**Acceptance check:** `../x`, absolute paths, backslashes, Windows drive paths and collisions after normalization are rejected before any files are written.

## 9. [P2] Do not treat a tool as fully run because of one successful stage — cyberfw/report/diff.py:260

**Status:** fixed in `0c0f035`.

`coverage()` adds a tool to the coverage set if at least one of its stages has `ok=True`. YAML allows several stages of one tool, for example nuclei with different tags. If one of them fails, the successful neighbour lets `compare()` declare the missing results of the failed stage fixed. A reproduction with two nuclei stages, one successful and one failed, returned `removed` for a previously found vulnerability.

**Proposal:** count coverage per stage and keep the origin of records in the final report. As a conservative first step, do not trust the absence of a tool's results if any of its stages failed or was skipped.

**Acceptance check:** a failure of one of two nuclei stages creates no false `finding gone`; the report explains which part of the results was not compared.

## 10. [P2] Tell URL targets apart when choosing a baseline automatically — cyberfw/report/diff.py:433

**Status:** fixed in `35e9996`.

`_seed_key()` reduces the seed to a hostname, dropping the scheme, port and path. For a custom YAML pipeline starting with nuclei or another URL adapter, `https://example.com:8443/admin` and `http://example.com:8080/other` are different inputs. Still, `find_baseline()` treats them as one scan. This was reproduced on the metadata of two runs: a report for another port and path was chosen as the baseline. The comparison can then show that problems disappeared on a service that was not checked at all in the new run.

**Proposal:** keep an identifier of the actual scan scope. For URL tools take the significant parts of the URL into account; keep domain normalization for pipelines that really take only a domain.

**Acceptance check:** different non-standard ports and paths of a URL pipeline do not choose each other as a baseline; equivalent domain seeds for subfinder keep matching.

## 11. [P2] Handle a list of Gitleaks directories or reject it explicitly — cyberfw/tools/gitleaks.py:38

**Status:** fixed in `fb63d87`.

The shared `run --list` and `api.run_tool(inputs=...)` accept a list for Gitleaks. But the adapter declares no `per_target`, has no `input_flag` and reads only `ctx.target`. With a non-empty list the engine resets `target`, so all the given directories vanish from the command. Checking `build_cmd(ToolContext(inputs=['repo-one', 'repo-two']))` returned `gitleaks dir` with flags but without both paths. The directory existence check is bypassed too, since `check_tool()` validates only a single target.

**Proposal:** add a run and validation for each directory, or declare that lists are not supported and return a clear error before the run.

**Acceptance check:** two directories from `--list` are either both really scanned, or the command is rejected. A silent run without the requested paths is not acceptable.

## 12. [P2] Resolve a local tool's relative path in the workspace context — cyberfw/manager/__init__.py:244

**Status:** fixed in `049651d`.

For `source: local` the path is taken as `Path(spec.path)`, that is, relative to the process's CWD. When one workspace is run from another directory, the entry `path: local/probe.exe` stops finding an existing file; the returned relative executable also depends on the CWD. A reproduction with the file `<settings.root_dir>/local/probe.exe` and a different current directory ended with `ToolNotFoundError`.

**Proposal:** define and document the base of a relative `path` — preferably the workspace or the registry directory — and return an absolute path. Use the same rule when checking whether the tool is ready.

**Acceptance check:** one local tool is found and runs the same way from the workspace, from an unrelated directory and on a schedule.

## Overall assessment and checks

The split into the CLI, the public API, orchestration and adapters already gives convenient points for the fixes. Most of the problems found are about boundaries: an empty or incomplete result, stopping processes, choosing the workspace and the reliability of run comparison. It is worth starting with honoring `--exclude`, passing targets and ending the process tree, then fixing the coverage accounting and safe tool updates.

Checks of the existing code (at `3e251e3`, before the fixes):

- The main `tests/` suite passed without errors. A separate collection of the main suite confirmed 1242 selected tests, with 8 more integration tests excluded by the standard settings.
- `python -m ruff check cyberfw tests` — no findings.
- `python -m mypy cyberfw` — no errors, 79 source files checked.
- The extra local reproductions used temporary directories, artificial processes and a substituted takeover network call. The timeout after EOF was checked with a substituted process; the descendant that survived the timeout, with a real process on Windows. No permanent test files were added to the project.

The real external security tools were deliberately not run; behavior on Linux/macOS and the fixes from this list still had to be checked separately. A passing test suite does not confirm the correctness of the edge cases described: each item above gives a separate criterion for a future regression test.
