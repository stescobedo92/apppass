#compdef apppass
# Completion of apppass for zsh. Load it in this shell with
#   source <(apppass completions zsh)
# or in every new one by adding that line to ~/.zshrc, after `compinit`.

_apppass() {
    local -a candidates
    candidates=("${(@f)$(command apppass __complete ":${(Q)words[CURRENT]}" "${(@Q)words[2,CURRENT-1]}" 2>/dev/null)}")
    if [[ $candidates[1] == ":files" ]]; then
        _files
    elif [[ -n $candidates[1] ]]; then
        # compadd quotes what it inserts: a name is text, whatever it holds.
        compadd -a candidates
    fi
}

if [[ $funcstack[1] == _apppass ]]; then
    _apppass "$@"
else
    compdef _apppass apppass
fi
