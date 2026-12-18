# Skeletal shell hook for fish, from `skel hook fish`. Put this line in
# ~/.config/fish/config.fish:  skel hook fish | source
# At each prompt it asks skel what this folder's repo loads, reads the
# answer as NUL-separated records, and sets each with `set -gx`. Nothing
# from a repo or a vault is ever run as shell code.
if status is-interactive; and not functions -q __skel_hook
    set -g __skel_have ""
    set -g __skel_names
    function __skel_hook --on-event fish_prompt
        set -l r (command skel __hook-env --have "$__skel_have" 2>/dev/null | string split0)
        test (count $r) -ge 2; or return 0
        set -g __skel_have $r[1]
        for n in $__skel_names
            set -l p __skel_prev_$n
            if set -q $p
                set -gx $n $$p
                set -eg $p
            else
                set -eg $n
            end
        end
        set -g __skel_names
        set -l i 3
        while test $i -lt (count $r)
            set -l n $r[$i]
            set -l v $r[(math $i + 1)]
            set i (math $i + 2)
            string match -qr '^[A-Z_][A-Z0-9_]*$' -- $n; or continue
            if set -q $n
                set -g __skel_prev_$n $$n
            end
            set -gx $n $v; or continue
            set -a __skel_names $n
        end
        if test -n "$r[2]"
            printf 'skel: %s\n' $r[2] >&2
        end
    end
end
