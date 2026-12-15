#!/usr/bin/env bash
# Invoked via exec by Make's parse-time shell. Make supplies the literal
# selection that recipes will inherit, plus any fixed role requirements.
set -e
prod=false
choices=()
forward=()
has_mode=false
append_override=false
nested_append=false
replace_overrides=false
new_overrides=false
override_mode=false
assignment='^[[:space:]]*(GOALERT_API_ONLY|GOALERT_UP|GOALERT_DOWN|MAKECMDGOALS|PROD_CY_PROC|SIZE|MAKEFLAGS|GNUMAKEFLAGS|MFLAGS|MAKEOVERRIDES)[[:blank:]]*[:+?!]*=[[:space:]]*(.*)$'

# GNU Make separates flag words at unescaped blanks. Do not expand
# indirect names or flag lists that could change after the first check.
flag_words() {
    local text=$1
    # Make escapes each dollar when exporting ordinary assignments. A
    # literal price or filename must survive the next invocation.
    if [[ ${2-} == inherited ]]; then text=${text//\$\$/}; fi
    [[ $text != *'$'* ]] || exit 1
    # shellcheck disable=SC2162
    IFS=$' \t' read -d '' -a words < <(printf '%s\0' "$1")
}

# GNU Make reads GNUMAKEFLAGS first. It can replace the MAKEFLAGS
# used in the second pass. A conditional assignment to either an
# existing flag list or the existing default goal has no effect.
resolve_flags() {
    local pass word key op value
    local -a words
    first_pass=()
    second_pass=$2
    target=
    flag_words "$1"
    for pass in 1 2; do
        if [[ $pass == 2 ]]; then
            flag_words "$second_pass"
            forwarded=$second_pass
        fi
        for word in "${words[@]}"; do
            if [[ $word =~ ^[[:space:]]*MAKEOVERRIDES[[:blank:]]*:*= ]]; then
                new_overrides=true
            fi
            if [[ $word =~ ^[[:space:]]*(\.DEFAULT_GOAL|MAKEFLAGS)[[:blank:]]*([:+]*)=[[:space:]]*(.*)$ ]]; then
                key=${BASH_REMATCH[1]}
                op=${BASH_REMATCH[2]}
                value=${BASH_REMATCH[3]}
                if [[ $key == .DEFAULT_GOAL ]]; then
                    if [[ $op == + ]]; then target+=" $value"; else target=$value; fi
                elif [[ $pass == 1 ]]; then
                    if [[ $op == + ]]; then second_pass+=" $value"; else second_pass=$value; fi
                else
                    # A second-pass assignment changes the list exported
                    # to children, not the words currently being read.
                    if [[ $op == + ]]; then forwarded+=" $value"; else forwarded=$value; fi
                fi
            elif [[ $pass == 1 && ! $word =~ ^[[:space:]]*MAKEFLAGS[[:blank:]]*\?= ]]; then
                first_pass+=("$word")
            fi
        done
    done
}

if [[ ${1-} == --default ]]; then
    resolve_flags "$2" "$3"
    printf 'ok %s' "$target"
    exit
fi

# MFLAGS used to be interpolated as shell text by three recipes. Decode
# only quoting and escaped blanks. Keep ordinary assignment values intact.
legacy_flags() {
    local text=$1 ch quote='' word='' escaped=false i
    for ((i=0; i<${#text}; i++)); do
        ch=${text:i:1}
        if $escaped; then
            word+=$ch
            escaped=false
        elif [[ $ch == \\ && $quote != "'" ]]; then
            escaped=true
        elif [[ $quote ]]; then
            if [[ $ch == "$quote" ]]; then quote=''; else word+=$ch; fi
        elif [[ $ch == "'" || $ch == '"' ]]; then
            quote=$ch
        elif [[ $ch == ' ' || $ch == $'\t' ]]; then
            collect "$word" "$2"
            word=''
        else
            word+=$ch
        fi
    done
    if $escaped || [[ $quote ]]; then exit 1; fi
    collect "$word" "$2"
}

# A final append can concatenate two valid values into an invalid one
# or even select a different task file. MAKEFLAGS is also replayed on
# recursive invocations. Check the resulting scalar as well as each
# declaration. A subsequent replacement cancels an earlier append.
check_appends() {
    local source=$1 context=$2 name word state
    shift 2
    for name in GOALERT_API_ONLY PROD_CY_PROC SIZE; do
        if [[ $name == PROD_CY_PROC ]] && ! $prod; then continue; fi
        state=
        for word in "$@"; do
            [[ $word =~ ^[[:space:]]*$name[[:blank:]]*([:+?!]*)= ]] || continue
            case ${BASH_REMATCH[1]} in
                '+')
                    if [[ $state || $name != GOALERT_API_ONLY ||
                        ( $source == MAKEFLAGS && $context != env ) ]]; then
                        state=combined
                    else
                        state=append
                    fi ;;
                '?') state=${state:-single} ;;
                *) state=single ;;
            esac
        done
        if [[ $state == combined ]]; then exit 1; fi
        if [[ $name != GOALERT_API_ONLY || ! $state ]]; then continue; fi
        case $context:$source in
            effective:MAKEOVERRIDES)
                if [[ $state == append ]]; then append_override=true; else override_mode=true; fi ;;
            nested:MAKEOVERRIDES)
                if [[ $state == append ]]; then nested_append=true; fi ;;
            effective:*|nested:*) has_mode=true ;;
        esac
    done
}

# Preserve each declaration before Make can merge it with later ones.
# Only the two supported Cypress settings can become recursive arguments.
collect() {
    local key value word child=flags
    local -a words
    if [[ $2 == legacy || $2 == cy ]]; then
        case $1 in ''|-*|*=*|[0-9]*) ;; *) exit 1 ;; esac
    fi
    if [[ ${1%%=*} == *'$'* ]]; then exit 1; fi
    [[ $1 =~ $assignment ]] || return 0
    key=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    case $key in
        GOALERT_API_ONLY) choices+=("-check-api-only=$value") ;;
        GOALERT_UP|GOALERT_DOWN|MAKECMDGOALS) exit 1 ;;
        PROD_CY_PROC)
            if $prod && [[ $2 != argv && $2 != env ]]; then choices+=("-check-procfile=$value"); fi ;;
        SIZE)
            if [[ $2 == flags ]]; then go tool resetdb -check "-mult=$value"; fi ;;
        MFLAGS) legacy_flags "$value" legacy; return 0 ;;
        *)
            # GNU Make exports this exact built-in reference to submakes.
            if [[ $key == MAKEOVERRIDES && $value == '${-*-command-variables-*-}' ]]; then return 0; fi
            if [[ $key == MAKEFLAGS && $2 == env ]]; then
                # With -e Make can export the reference itself. Its
                # declarations are checked separately in MAKEOVERRIDES.
                if [[ $value == *'-- $(MAKEOVERRIDES)' ]]; then
                    value=${value%'$(MAKEOVERRIDES)'}
                fi
                flag_words "$value" inherited
            else
                flag_words "$value"
            fi
            check_appends "$key" "$2" "${words[@]}"
            if [[ $2 == effective || $2 == nested ]]; then child=nested; fi
            for word in "${words[@]}"; do collect "$word" "$child"; done
            return 0 ;;
    esac
    if [[ $2 == cy && $key != SIZE ]]; then forward+=("$key=$value"); fi
}

# Use the same parser and the same frozen bytes as the early check.
if [[ ${1-} == --recursive ]]; then
    legacy_flags "$2" cy
    shift 2
    exec "$@" "${forward[@]}"
fi
shell_export=false
while (( $# )); do
    case $1 in
        production) prod=true ;;
        explicit-mode) has_mode=true ;;
        --effective)
            resolve_flags "$2" "$3"
            check_appends GNUMAKEFLAGS effective "${first_pass[@]}"
            for word in "${first_pass[@]}"; do collect "$word" nested; done
            collect "MAKEFLAGS=$second_pass" effective
            if ! $new_overrides; then collect "MAKEOVERRIDES=$4" effective; fi
            # Only assignments reaching the child create a fresh list
            # there. Options alone can leave an old append for later.
            flag_words "$forwarded"
            for word in "${words[@]}"; do
                if [[ $word != -* && $word == *=* ]]; then replace_overrides=true; fi
            done
            shift 3 ;;
        shell-export) shell_export=true ;;
        --cy-flags) shift; legacy_flags "$1" cy ;;
        *) choices+=("$1") ;;
    esac
    shift
done

# GNU Make 4.4 can export an override to the parse-time shell as well.
# Recover the original inputs of this Make invocation where available.
if $shell_export && [[ -r /proc/$PPID/environ ]]; then
    while IFS= read -r -d '' entry; do
        collect "$entry" env
    done < "/proc/$PPID/environ"
    unset entry
else
    if [[ -n ${MAKECMDGOALS+x} ]]; then exit 1; fi
    collect "MAKEFLAGS=${MAKEFLAGS-}" env
    collect "GNUMAKEFLAGS=${GNUMAKEFLAGS-}" env
    collect "MFLAGS=${MFLAGS-}" env
    collect "MAKEOVERRIDES=${MAKEOVERRIDES-}" env
fi

# MAKEOVERRIDES contains only the last assignment to a given key.
if [[ -r /proc/$PPID/cmdline ]]; then
    while IFS= read -r -d '' arg; do
        collect "$arg" argv
    done < "/proc/$PPID/cmdline"
    unset arg
fi

# An appended mode needs a previously unset value. Check this after
# collecting every source, independently of argument order.
if $append_override && $has_mode && ! $replace_overrides; then exit 1; fi
if $nested_append && { $has_mode || $override_mode; }; then exit 1; fi
go tool goalert-migrate -check "${choices[@]}"
printf ok
