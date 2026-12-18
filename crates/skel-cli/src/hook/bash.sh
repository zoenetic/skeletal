# Skeletal shell hook for bash, from `skel hook bash`. Put this line in
# ~/.bashrc:  eval "$(skel hook bash)"
# At each prompt it asks skel what this folder's repo loads, reads the
# answer as NUL-separated records, and sets each with `export`. Nothing
# from a repo or a vault is ever run as shell code.
if [[ $- == *i* ]] && [[ ";${PROMPT_COMMAND[*]:-};" != *";__skel_hook;"* ]]; then
  __skel_have=""
  declare -ga __skel_names=()
  declare -gA __skel_prev=()
  __skel_hook() {
    local s=$? n v i
    local -a r=()
    mapfile -d '' -t r < <(command skel __hook-env --have "$__skel_have" 2>/dev/null)
    if (( ${#r[@]} < 2 )); then return $s; fi
    __skel_have=${r[0]}
    for n in "${__skel_names[@]}"; do
      if [[ -v __skel_prev[$n] ]]; then
        export -- "$n=${__skel_prev[$n]}"
      else
        unset -v -- "$n"
      fi
    done
    __skel_names=()
    __skel_prev=()
    for (( i = 2; i + 1 < ${#r[@]}; i += 2 )); do
      n=${r[i]} v=${r[i+1]}
      [[ $n =~ ^[A-Z_][A-Z0-9_]*$ ]] || continue
      if [[ -v $n ]]; then __skel_prev[$n]=${!n}; fi
      export -- "$n=$v" 2>/dev/null || continue
      __skel_names+=("$n")
    done
    if [[ -n ${r[1]} ]]; then printf 'skel: %s\n' "${r[1]}" >&2; fi
    return $s
  }
  PROMPT_COMMAND="__skel_hook${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
fi
