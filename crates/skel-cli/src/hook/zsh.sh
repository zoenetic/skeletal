# Skeletal shell hook for zsh, from `skel hook zsh`. Put this line in
# ~/.zshrc:  eval "$(skel hook zsh)"
# At each prompt it asks skel what this folder's repo loads, reads the
# answer as NUL-separated records, and sets each with `export`. Nothing
# from a repo or a vault is ever run as shell code.
if [[ -o interactive ]] && (( ! ${+functions[__skel_hook]} )); then
  typeset -g __skel_have=""
  typeset -ga __skel_names=()
  typeset -gA __skel_prev=()
  __skel_hook() {
    emulate -L zsh
    local n v i x
    local -a r=()
    while IFS= read -r -d '' x; do r+=("$x"); done \
      < <(command skel __hook-env --have "$__skel_have" 2>/dev/null)
    (( ${#r} < 2 )) && return 0
    __skel_have=${r[1]}
    for n in "${__skel_names[@]}"; do
      if (( ${+__skel_prev[$n]} )); then
        export -- "$n=${__skel_prev[$n]}"
      else
        unset -- "$n"
      fi
    done
    __skel_names=()
    __skel_prev=()
    for (( i = 3; i + 1 <= ${#r}; i += 2 )); do
      n=${r[i]} v=${r[i+1]}
      [[ $n =~ '^[A-Z_][A-Z0-9_]*$' ]] || continue
      if (( ${+parameters[$n]} )); then __skel_prev[$n]=${(P)n}; fi
      export -- "$n=$v" 2>/dev/null || continue
      __skel_names+=("$n")
    done
    [[ -n ${r[2]} ]] && print -r -- "skel: ${r[2]}" >&2
    return 0
  }
  autoload -Uz add-zsh-hook
  add-zsh-hook precmd __skel_hook
fi
