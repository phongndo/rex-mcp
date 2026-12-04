#!/bin/sh
# A stand-in for a coding agent's TUI, for the live tests: it reports its status to the
# terminal with OSC 7501 (the Program Status Protocol) and reads prompts the way a TUI with
# bracketed paste does.
#
#   a prompt          -> working, then prints "REPLY: <prompt>" and reports done
#   a prompt with ask -> working, then blocked (permission) until a line arrives:
#                        an empty line (Enter) approves, "n" denies
#   a prompt with twice -> as with ask, then a second permission prompt right after the first
#   a prompt with late -> reports done, animates a spinner for a moment, then prints its reply,
#                        as Claude Code does while its hooks run
#   /new              -> prints "NEW CONVERSATION" and changes no state, as a slash command can
#   /reset            -> reports working, then idle, as Claude Code's /clear does: a turn that
#                        never reports done
#   /review           -> starts a turn like a prompt does
#   /slow             -> starts a turn, but reports working only after a second
#   /exit             -> exits 0

report() { # state [kind] [msg]
  body="state=$1:app=fake-agent"
  [ -n "${2:-}" ] && body="$body:kind=$2"
  [ -n "${3:-}" ] && body="$body:msg=$(printf %s "$3" | base64 | tr -d '\n')"
  printf '\033]7501;%s\033\\' "$body"
}

esc=$(printf '\033')
printf '\033[?2004h' # bracketed paste on
report idle
while IFS= read -r line; do
  # A paste arrives wrapped in ESC [200~ ... ESC [201~.
  line=$(printf %s "$line" | sed "s/${esc}\[20[01]~//g")
  case $line in
    /exit) report done; printf '\033[?2004l'; exit 0 ;;
    /new) echo "NEW CONVERSATION"; continue ;;
    /reset) report working; sleep 0.2; echo "CLEARED"; report idle; continue ;;
    /slow) sleep 1 ;;
    '') continue ;;
  esac
  report working '' "thinking about it"
  sleep 0.3
  case $line in
    *ask*|*twice*)
      report blocked permission "approve: rm -rf build"
      IFS= read -r answer
      if [ "$answer" = n ]; then
        echo "DENIED"
        report idle
        continue
      fi
      echo "APPROVED"
      case $line in
        *twice*)
          report blocked permission "approve: rm -rf dist"
          IFS= read -r answer
          echo "APPROVED AGAIN"
          ;;
      esac
      report working '' "removing build"
      sleep 0.2
      ;;
  esac
  case $line in
    *late*)
      report done '' "replied"
      for frame in - '\' '|' / - '\' '|' /; do printf '\r%s' "$frame"; sleep 0.1; done
      printf '\r'
      echo "REPLY: $line"
      continue
      ;;
  esac
  echo "REPLY: $line"
  report done '' "replied"
done
