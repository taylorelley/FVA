#!/bin/sh
# Stand-in for safety-analysis-toolkit's `safety` CLI in tests: records its
# argv and prints a run record shaped like the toolkit's (schema_version 1).
printf '%s\n' "$@" > "${FAKE_SAFETY_ARGV:-/dev/null}"
case "$1" in
  usage) echo '{"error":"bad usage"}'; exit 2 ;;
  prove)
    cat <<'JSON'
{"schema_version":1,"id":"run-fake-prove","operation":"prove","status":"FINDINGS","complete":true,
 "toolkit":{"version":"0.0.0-fake","executable_sha256":"00"},"inputs":{"engine":"esbmc"},
 "executions":[{"executable":"/fake/esbmc","executable_sha256":"feedfacecafebeef"}],
 "findings":[],
 "properties":[
  {"id":"P1","description":"assertion ok","outcome":"PROVEN","scope":"main","assumptions":[],"unwind_bound":4,"completeness_established":false,"native_references":[]},
  {"id":"P2","description":"bounds in f","outcome":"VIOLATED","scope":"f","assumptions":[],"unwind_bound":4,"completeness_established":false,"native_references":["step 2"]}],
 "limitations":[]}
JSON
    exit 1 ;;
  *)
    cat <<'JSON'
{"schema_version":1,"id":"run-fake-scan","operation":"scan","status":"FINDINGS","complete":false,
 "toolkit":{"version":"0.0.0-fake","executable_sha256":"00"},"inputs":{},"executions":[],
 "findings":[{"rule_id":"misra-c2012-10.4","message":"a"},{"rule_id":"misra-c2012-10.4","message":"b"}],
 "properties":[],"limitations":["partial MISRA mapping"]}
JSON
    exit 3 ;;
esac
