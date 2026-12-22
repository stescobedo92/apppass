# Completion of apppass for bash. Load it in this shell with
#   eval "$(apppass completions bash)"
# or in every new one by adding that line to ~/.bashrc.

_apppass() {
    local candidate word=${COMP_WORDS[COMP_CWORD]}
    COMPREPLY=()
    while IFS= read -r candidate; do
        if [[ $candidate == ":files" ]]; then
            # Nothing is offered, and `-o default` completes a file.
            return
        fi
        if [[ $candidate != *[!A-Za-z0-9_.@/=+-]* ]]; then
            COMPREPLY+=("$candidate")
        elif [[ $word != *[\"\']* ]]; then
            # Quoted: a name is text, whatever it holds.
            COMPREPLY+=("$(printf '%q' "$candidate")")
        fi
        # After an open quote that way of quoting means something else, and what a name
        # holds could be run: only names that need no quoting are offered there.
    done < <(command apppass __complete ":$word" "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null)
}
complete -o default -F _apppass apppass
