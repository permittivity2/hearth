#!/bin/sh
# The sentry analyst's last fence (a PreToolUse hook, matcher ".*"): the tool call's JSON arrives on stdin; anything
# but Read, Glob or Grep is refused with exit 2, whatever the settings or the mode say.
in=$(cat)
printf '%s' "$in" | grep -Eq '"tool_name"[[:space:]]*:[[:space:]]*"(Read|Glob|Grep)"' && exit 0
echo "sentry guard: only Read, Glob and Grep are allowed here" >&2; exit 2
